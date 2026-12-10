//! Established-state loop of a BGP session.

use super::End;
use super::export::ExportCtx;
use super::import::ImportCtx;
use super::listen::Incoming;
use super::open::Negotiated;
use super::session::{GrState, Rx, S, err_end};
use super::sexport::{AdjOut, Exporter};
use crate::conf::BgpConf;
use crate::msg::*;
use crate::net::{Afi, Prefix, fmt_quad};
use crate::proto::channel::{Channel, LimitHit};
use crate::proto::{Cmd, State};
use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

fn limit_end(h: LimitHit) -> Option<(End, ProtoError)> {
    let e = ProtoError::new(6, 1, "route limit exceeded");
    match h {
        LimitHit::Restart => Some((err_end(e.to_string(), false, false), e)),
        LimitHit::Disable => Some((End::Cmd(Cmd::Disable), e)),
        _ => None,
    }
}

fn details(c: &BgpConf, n: &Negotiated, peer: IpAddr, local: IpAddr) -> Vec<String> {
    let mut d = vec![
        "BGP state:          Established".to_string(),
        format!("  Neighbor address: {peer}"),
        format!("  Neighbor AS:      {}", n.peer_as),
        format!("  Local AS:         {}", c.local_as),
        format!("  Neighbor ID:      {}", fmt_quad(n.peer_id)),
    ];
    d.push("  Local capabilities".into());
    d.extend(crate::msg::caps::describe(&n.local_caps).into_iter().map(|l| format!("    {l}")));
    d.push("  Neighbor capabilities".into());
    d.extend(crate::msg::caps::describe(&n.peer_caps).into_iter().map(|l| format!("    {l}")));
    if let Some(h) = &n.peer_hostname {
        d.push(format!("  Neighbor hostname: {h}"));
    }
    let typ = if n.ibgp { "internal" } else { "external" };
    let mut flags = vec![typ.to_string()];
    if c.multihop.is_some() {
        flags.push("multihop".into());
    }
    if n.as4 {
        flags.push("AS4".into());
    }
    if c.rr_client {
        flags.push("route-reflector".into());
    }
    d.push(format!("  Session:          {}", flags.join(" ")));
    d.push(format!("  Source address:   {local}"));
    d.push(format!("  Hold timer:       {}", n.hold));
    d.push(format!("  Keepalive timer:  {}", n.keepalive));
    d
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn established(
    s: &mut S<'_>,
    c: &BgpConf,
    n: Negotiated,
    chans: &[Arc<Channel>],
    rx: &mut mpsc::UnboundedReceiver<Rx>,
    incoming: &mut mpsc::UnboundedReceiver<Incoming>,
    gr: &mut GrState,
    (peer, local, router_id): (IpAddr, IpAddr, u32),
    tap: Option<Arc<crate::mrt::bgp4mp::Tap>>,
) -> End {
    let hold = Duration::from_secs(n.hold as u64);
    let ka = Duration::from_secs(n.keepalive.max(1) as u64);
    let gr_ok = n.peer_gr.is_some();
    let mut last_rx = Instant::now();
    let mut confirmed = false;
    let cluster_id = c.rr_cluster_id.unwrap_or(router_id);
    let active: Vec<Arc<Channel>> = chans.iter().filter(|ch| n.afs.contains(&ch.conf.afi)).cloned().collect();
    // Stale routes from a previous session (graceful restart)
    let mut stale: HashSet<(Afi, Nlri)> = HashSet::new();
    if gr.active() {
        for ch in chans {
            for r in ch.adj_in_routes() {
                stale.insert((ch.conf.afi, Nlri { prefix: r.net, path_id: r.path_id }));
            }
        }
        gr.deadline = None;
    }
    let imp = ImportCtx {
        c,
        n: &n,
        peer_addr: peer,
        router_id,
        cluster_id,
        chans,
        proto_id: s.env.id,
        proto_name: &s.env.conf.name.clone(),
    };
    let ex = Exporter {
        x: ExportCtx { c, n: &n, local_addr: local, router_id, cluster_id },
        ctx: n.ctx(),
        chans: active.clone(),
    };
    let mut adj = AdjOut::default();
    // Merge table change streams
    let (ctx_tx, mut ch_rx) = mpsc::unbounded_channel::<(usize, Prefix)>();
    for (i, ch) in active.iter().enumerate() {
        let mut r = ch.subscribe();
        let t = ctx_tx.clone();
        tokio::spawn(async move {
            while let Some(c) = r.recv().await {
                if t.send((i, c.net)).is_err() {
                    return;
                }
            }
        });
    }
    // BFD: drop the session when the BFD session goes from Up to Down
    let mut bfd_req = c.bfd.then(|| {
        if !crate::bfd::is_configured() {
            log::warn!("{}: `bfd on` but no `protocol bfd` configured; using default BFD timers", s.env.conf.name);
            crate::bfd::configure(Default::default(), Default::default(), None, Default::default());
        }
        crate::bfd::request(crate::bfd::Key { peer, local: c.local_ip, multihop: c.multihop.is_some() }, &s.env.conf.name.clone())
    });
    let mut bfd_was_up = false;
    let mut ka_timer = tokio::time::interval(ka);
    ka_timer.tick().await;
    let mut synced = false;
    let mut up = false;
    // Our own graceful restart: channels the peer will not send End-of-RIB for are ready now
    {
        let name = s.env.conf.name.clone();
        for ch in chans {
            if n.peer_gr.is_none() || !n.afs.contains(&ch.conf.afi) {
                crate::gr::ready(&name, Some(ch.conf.afi));
            }
        }
    }
    let result: End = 'main: loop {
        if confirmed && !up {
            up = true;
            s.env.set_state(State::Up, "Established");
            if let Some(t) = &tap {
                t.state(crate::mrt::bgp4mp::ESTABLISHED);
            }
            s.env.status.lock().unwrap().details = details(c, &n, peer, local);
        }
        // RFC 4724 4.1: while we are restarting, defer the initial export until recovery ends
        if confirmed && !synced && !crate::gr::recovering() {
            synced = true;
            for ch in &active {
                let (msgs, h) = ex.full(&mut adj, ch);
                if let Err(e) = s.send_raw(msgs).await {
                    break 'main err_end(e, false, gr_ok);
                }
                if let Some((end, e)) = limit_end(h) {
                    s.notify(&e).await;
                    break 'main end;
                }
                let _ = s.send(&Message::Update(Update::end_of_rib(ch.conf.afi))).await;
            }
        }
        tokio::select! {
            _ = crate::gr::done(), if confirmed && !synced => {}
            m = rx.recv() => {
                let f = match m {
                    Some(Rx::Frame(f)) => f,
                    Some(Rx::Err(e)) => { s.notify(&e).await; break err_end(e.to_string(), false, false); }
                    Some(Rx::Closed(m)) => break err_end(m, false, gr_ok),
                    None => break err_end("reader stopped".into(), false, gr_ok),
                };
                last_rx = Instant::now();
                if f.len() > s.ctx.max_len() {
                    let e = ProtoError::new(1, 2, "message too long");
                    s.notify(&e).await;
                    break err_end(e.to_string(), false, false);
                }
                match Message::decode(&f, &s.ctx) {
                    Ok(Message::Keepalive) => confirmed = true,
                    Ok(Message::Update(u)) if confirmed => {
                        let (h, eor) = imp.update(u, &mut stale);
                        if let Some(afi) = eor {
                            log::debug!("{}: End-of-RIB received for {afi:?}", s.env.conf.name);
                            crate::gr::ready(&s.env.conf.name.clone(), Some(afi));
                            let old: Vec<(Afi, Nlri)> = stale.iter().filter(|x| x.0 == afi).cloned().collect();
                            for (a, nl) in old {
                                stale.remove(&(a, nl));
                                if let Some(ch) = chans.iter().find(|c| c.conf.afi == a) {
                                    ch.withdraw(&nl.prefix, nl.path_id);
                                }
                            }
                        }
                        if let Some((end, e)) = limit_end(h) {
                            s.notify(&e).await;
                            break end;
                        }
                    }
                    Ok(Message::RouteRefresh(rr)) if confirmed => {
                        let Some(afi) = Afi::from_code(rr.afi) else { continue };
                        if rr.subtype != 0 { continue; }
                        if let Some(ch) = active.iter().find(|c| c.conf.afi == afi) {
                            if n.enhanced_rr {
                                let _ = s.send(&Message::RouteRefresh(RouteRefresh { afi: rr.afi, subtype: 1, safi: rr.safi })).await;
                            }
                            adj.routes.retain(|k, _| k.0 != afi);
                            adj.count[if afi == Afi::Ipv4 { 0 } else { 1 }] = 0;
                            let (msgs, _) = ex.full(&mut adj, ch);
                            let _ = s.send_raw(msgs).await;
                            let fin = if n.enhanced_rr { RouteRefresh { afi: rr.afi, subtype: 2, safi: rr.safi } } else { continue };
                            let _ = s.send(&Message::RouteRefresh(fin)).await;
                        }
                    }
                    Ok(Message::Notification(nt)) => {
                        let m = format!("Received: {}", notif_name(nt.code, nt.subcode));
                        // RFC 8538: GR applies to notifications except Hard Reset
                        let keep = gr_ok && nt.code == 6 && nt.subcode != 9;
                        break err_end(m, true, keep);
                    }
                    Ok(_) => {
                        let e = ProtoError::new(5, 3, "unexpected message");
                        s.notify(&e).await;
                        break err_end(e.to_string(), false, false);
                    }
                    Err(e) => {
                        s.notify(&e).await;
                        break err_end(e.to_string(), false, false);
                    }
                }
            }
            Some((i, net)) = ch_rx.recv(), if synced => {
                let mut nets = BTreeSet::from([net]);
                let mut more = Vec::new();
                while let Ok((j, n2)) = ch_rx.try_recv() {
                    if j == i { nets.insert(n2); } else { more.push((j, n2)); }
                }
                let (msgs, h) = ex.changes(&mut adj, &active[i], &nets);
                let mut fail = s.send_raw(msgs).await.err();
                for (j, n2) in more {
                    let (m2, _) = ex.changes(&mut adj, &active[j], &BTreeSet::from([n2]));
                    if let Err(e) = s.send_raw(m2).await { fail = Some(e); }
                }
                if let Some(e) = fail { break err_end(e, false, gr_ok); }
                if let Some((end, e)) = limit_end(h) {
                    s.notify(&e).await;
                    break end;
                }
            }
            _ = ka_timer.tick(), if n.hold > 0 => {
                if last_rx.elapsed() > hold {
                    let e = ProtoError::new(4, 0, "hold timer expired");
                    s.notify(&e).await;
                    break err_end(e.to_string(), false, gr_ok);
                }
                if let Err(e) = s.send(&Message::Keepalive).await { break err_end(e, false, gr_ok); }
            }
            Some((mut sock, from)) = incoming.recv() => {
                // Collision: we already have an established session
                log::debug!("{}: rejecting colliding connection from {from}", s.env.conf.name);
                let b = Message::Notification(Notification { code: 6, subcode: 7, data: vec![] }).encode(&Ctx::default());
                tokio::spawn(async move { use tokio::io::AsyncWriteExt; let _ = sock.write_all(&b).await; });
            }
            r = async { bfd_req.as_mut().unwrap().state.changed().await }, if bfd_req.is_some() => {
                if r.is_err() { bfd_req = None; continue; }
                let st = *bfd_req.as_ref().unwrap().state.borrow();
                if st == crate::bfd::packet::BState::Up {
                    bfd_was_up = true;
                } else if bfd_was_up {
                    let e = ProtoError::new(6, 10, "BFD session down");
                    s.notify(&e).await;
                    break 'main err_end("BFD session down".into(), false, c.bfd_graceful);
                }
            }
            cmd = crate::proto::next_cmd(&mut s.env.cmd) => match cmd {
                Cmd::Reload(imp_r, exp_r) => {
                    if imp_r {
                        if n.route_refresh {
                            for ch in &active {
                                let _ = s.send(&Message::RouteRefresh(RouteRefresh { afi: ch.conf.afi.code(), subtype: 0, safi: SAFI_UNICAST })).await;
                            }
                        } else {
                            for ch in &active { ch.reload_import(); }
                        }
                    }
                    if exp_r {
                        for ch in &active {
                            let (msgs, _) = ex.full(&mut adj, ch);
                            let _ = s.send_raw(msgs).await;
                        }
                    }
                }
                Cmd::Enable => {}
                cmd => {
                    // Restart: admin reset (peer may keep routes via GR);
                    // disable/shutdown: Hard Reset wrapping admin shutdown (RFC 8538)
                    let e = match cmd {
                        Cmd::Restart => ProtoError::new(6, 4, ""),
                        _ => ProtoError::new(6, 9, "").with_data(vec![6, 2]),
                    };
                    if cmd == Cmd::Shutdown && crate::gr::stopping() {
                        // our graceful restart: close without NOTIFICATION so the peer keeps our routes
                        use tokio::io::AsyncWriteExt;
                        let _ = s.w.shutdown().await;
                    } else {
                        s.notify(&e).await;
                    }
                    break End::Cmd(cmd);
                }
            }
        }
    };
    for ch in &active {
        ch.table.unsubscribe(s.env.id);
    }
    if let End::Error { gr_ok: true, .. } = &result
        && let Some((t, _)) = &n.peer_gr
    {
        let t = (*t).max(1) as u64;
        log::info!("{}: neighbor graceful restart, keeping routes for {t} s", s.env.conf.name);
        gr.deadline = Some(Instant::now() + Duration::from_secs(t));
        s.env.status.lock().unwrap().details = vec!["BGP state: graceful restart".into()];
    } else {
        s.env.status.lock().unwrap().details.clear();
    }
    result
}
