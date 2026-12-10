//! BGP protocol: lifecycle (connect / retry / error backoff / graceful restart).

pub mod dynamic;
pub mod export;
pub mod import;
pub mod listen;
pub mod open;
pub mod session;
pub mod session2;
pub mod sexport;

use crate::conf::{BgpConf, NeighborAs, ProtoKind};
use crate::proto::{Cmd, ProtoEnv, State};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// Why a session ended.
#[derive(Debug)]
pub enum End {
    /// Administrative command (stop/restart/...)
    Cmd(Cmd),
    /// Error (we sent or received a NOTIFICATION, or TCP failure)
    Error { msg: String, notif_rcvd: bool, gr_ok: bool },
    /// Connection collision in OpenSent won by the peer's connection (RFC 4271 6.8):
    /// continue the session on this incoming stream.
    Takeover(tokio::net::TcpStream),
}

pub fn conf_of(env: &ProtoEnv) -> BgpConf {
    match &env.conf.kind {
        ProtoKind::Bgp(b) => (**b).clone(),
        _ => unreachable!(),
    }
}

/// Is this an iBGP session (given the remote AS)?
pub fn is_ibgp(c: &BgpConf, peer_as: u32) -> bool {
    peer_as == c.local_as || (c.confederation_member && c.confederation.is_some())
}

async fn connect(c: &BgpConf) -> std::io::Result<TcpStream> {
    let ip = c.neighbor_ip.ok_or_else(|| std::io::Error::other("no neighbor address"))?;
    let addr = SocketAddr::new(ip, c.neighbor_port);
    let sock = match ip {
        IpAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        IpAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    if let Some(l) = c.local_ip {
        sock.bind(SocketAddr::new(l, 0))?;
    }
    if let Some(pw) = &c.password {
        crate::os::set_md5(crate::os::raw(&sock), ip, Some(pw))?;
    }
    ttl_opts(crate::os::raw(&sock), ip.is_ipv6(), c);
    let s = tokio::time::timeout(Duration::from_secs(c.connect_retry_time.max(5) as u64), sock.connect(addr))
        .await
        .map_err(|_| std::io::Error::other("connect timeout"))??;
    s.set_nodelay(true)?;
    Ok(s)
}

/// TTL handling: GTSM (`ttl security`) or multihop TTL. Failures are logged, not fatal.
pub fn ttl_opts(fd: crate::os::RawSock, v6: bool, c: &BgpConf) {
    let hops = c.multihop.unwrap_or(1).max(1);
    let r = if c.ttl_security {
        crate::os::set_ttl(fd, v6, 255).and_then(|_| crate::os::set_min_ttl(fd, v6, 256u16.saturating_sub(hops as u16) as u8))
    } else if c.multihop.is_some() {
        crate::os::set_ttl(fd, v6, hops)
    } else {
        Ok(())
    };
    if let Err(e) = r {
        log::warn!("BGP: TTL option for {:?}: {e}", c.neighbor_ip);
    }
}

pub async fn run(mut env: ProtoEnv) {
    let c = conf_of(&env);
    if c.local_as == 0 || c.neighbor_as.is_none() || (c.neighbor_ip.is_none() && c.neighbor_range.is_none()) {
        env.set_error("Local AS / neighbor not configured");
        env.set_state(State::Down, "Error: incomplete configuration");
        while !matches!(crate::proto::next_cmd(&mut env.cmd).await, Cmd::Shutdown) {}
        return;
    }
    if let Some(NeighborAs::Asn(a)) = c.neighbor_as {
        env.status.lock().unwrap().details = vec![format!("Neighbor AS: {a}")];
    }
    let mut incoming = listen::register(c.local_port, env.id, c.neighbor_ip, c.neighbor_range);
    if let (Some(pw), Some(ip)) = (&c.password, c.neighbor_ip) {
        listen::set_key(c.local_port, ip, Some(pw.clone()));
    }
    if c.neighbor_ip.is_none() {
        return dynamic::run_parent(env, incoming, c.local_port).await;
    }
    let dynamic = c.dyn_parent.is_some();
    let mut enabled = !env.conf.disabled;
    let mut err_wait = c.error_wait_time.0;
    let mut last_err: Option<Instant> = None;
    let mut gr = session::GrState::default();
    if enabled && c.graceful_restart != crate::conf::GrMode::Off {
        for ch in &env.conf.channels {
            crate::gr::wait_for(&env.conf.name, ch.afi);
        }
    }
    loop {
        if !enabled {
            crate::gr::ready(&env.conf.name, None);
            env.set_state(State::Down, "");
            env.close_channels();
            gr = session::GrState::default();
            match crate::proto::next_cmd(&mut env.cmd).await {
                Cmd::Enable | Cmd::Restart => enabled = true,
                Cmd::Shutdown => break,
                _ => {}
            }
            continue;
        }
        env.set_state(State::Start, if c.passive { "Passive" } else { "Connect" });
        // Establish TCP: active connect (after delay) or passive accept
        let delay = Duration::from_secs(c.connect_delay_time as u64);
        let st = env.status.clone();
        let pname = env.conf.name.clone();
        let stream = tokio::select! {
            r = async {
                if c.passive || c.neighbor_ip.is_none() { std::future::pending::<()>().await; }
                tokio::time::sleep(delay).await;
                loop {
                    st.lock().unwrap().info = "Connect".into();
                    match connect(&c).await {
                        Ok(s) => return s,
                        Err(e) => {
                            {
                                let mut g = st.lock().unwrap();
                                g.info = "Active".into();
                                g.last_error = Some(format!("Socket: {e}"));
                            }
                            log::info!("{pname}: connect failed: {e}");
                            tokio::time::sleep(Duration::from_secs(c.connect_retry_time as u64)).await;
                        }
                    }
                }
            } => Some(r),
            Some((s, _)) = incoming.recv() => {
                let _ = s.set_nodelay(true);
                ttl_opts(crate::os::raw(&s), s.peer_addr().map(|a| a.is_ipv6()).unwrap_or(false), &c);
                Some(s)
            },
            _ = tokio::time::sleep(Duration::from_secs(30)), if dynamic => break,
            cmd = crate::proto::next_cmd(&mut env.cmd) => {
                match cmd {
                    Cmd::Disable => enabled = false,
                    Cmd::Shutdown => break,
                    _ => {}
                }
                None
            }
            _ = gr.timer() => {
                log::info!("{}: graceful restart timer expired", env.conf.name);
                gr = session::GrState::default();
                env.close_channels();
                None
            }
        };
        let Some(mut stream) = stream else { continue };
        let end = loop {
            match session::run(&mut env, &c, stream, &mut incoming, &mut gr).await {
                End::Takeover(s) => {
                    log::info!("{}: connection collision, continuing on the incoming connection", env.conf.name);
                    let _ = s.set_nodelay(true);
                    ttl_opts(crate::os::raw(&s), s.peer_addr().map(|a| a.is_ipv6()).unwrap_or(false), &c);
                    stream = s;
                }
                e => break e,
            }
        };
        if dynamic {
            // Dynamic instances live only as long as their session
            if let End::Error { msg, .. } = &end {
                log::info!("{}: session ended ({msg}), removing dynamic instance", env.conf.name);
            }
            break;
        }
        match end {
            End::Cmd(Cmd::Disable) => {
                enabled = false;
            }
            End::Cmd(Cmd::Shutdown) => break,
            End::Takeover(_) => unreachable!("handled above"),
            End::Cmd(_) => {
                env.close_channels();
                gr = session::GrState::default();
            }
            End::Error { msg, notif_rcvd, gr_ok } => {
                log::warn!("{}: session error: {msg}", env.conf.name);
                env.set_error(&msg);
                if !gr_ok {
                    env.close_channels();
                    gr = session::GrState::default();
                }
                if c.disable_after_error || (notif_rcvd && c.disable_after_cease && msg.contains("Cease")) {
                    enabled = false;
                    continue;
                }
                // Neighbor is restarting gracefully: be ready for its reconnect right away
                if gr.active() {
                    continue;
                }
                // Error wait time with exponential backoff, reset after error_forget_time
                if last_err.is_some_and(|t| t.elapsed().as_secs() > c.error_forget_time as u64) {
                    err_wait = c.error_wait_time.0;
                }
                last_err = Some(Instant::now());
                env.set_state(State::Start, "Idle");
                let wait = Duration::from_secs(err_wait as u64);
                err_wait = (err_wait * 2).min(c.error_wait_time.1.max(c.error_wait_time.0));
                let until = tokio::time::Instant::now() + wait;
                let mut quit = false;
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep_until(until) => break,
                        cmd = crate::proto::next_cmd(&mut env.cmd) => match cmd {
                            Cmd::Disable => { enabled = false; break; }
                            Cmd::Shutdown => { quit = true; break; }
                            Cmd::Enable | Cmd::Restart => break,
                            Cmd::Reload(..) => {}
                        }
                    }
                }
                if quit {
                    break;
                }
            }
        }
    }
    listen::unregister(env.id);
    if let (Some(_), Some(ip)) = (&c.password, c.neighbor_ip) {
        listen::set_key(c.local_port, ip, None);
    }
    env.close_channels();
    env.set_state(State::Down, "");
}
