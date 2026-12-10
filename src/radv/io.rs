//! RAdv engine: per-interface raw ICMPv6 sockets, RA timers (RFC 4861 6.2.4-6.2.6), solicitations.

use super::packet::{ICMP6_RS, parse_rs};
use super::{RaInput, RaRoute, build_ra, ra_route_of};
use crate::conf::{RadvConf, RadvIfConf};
use crate::net::Prefix;
use crate::os::kroute::{self, Iface};
use crate::os::sock::{Raw, SockOpts};
use crate::proto::channel::Channel;
use crate::rib::Change;
use crate::proto::{Cmd, ProtoEnv, State, next_cmd};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
const MAX_INITIAL_RAS: u8 = 3;
const MAX_INITIAL_INTERVAL: u64 = 16;
const MAX_RA_DELAY_MS: u64 = 500;

struct If {
    name: String,
    conf: RadvIfConf,
    addrs: Vec<(IpAddr, u8)>,
    mtu: u32,
    sock: Arc<Raw>,
    task: tokio::task::JoinHandle<()>,
    next_ra: Instant,
    last_mcast: Option<Instant>,
    initial_left: u8,
    /// pending unicast replies to solicitations: (due, destination)
    unicast: Vec<(Instant, Ipv6Addr)>,
    sent: u64,
    solicits: u64,
}

impl Drop for If {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl If {
    /// Schedule the next unsolicited RA: uniform in [min, max], at most 16 s while initial.
    fn schedule(&mut self, now: Instant) {
        let (lo, hi) = (self.conf.min_int() as u64 * 1000, self.conf.max_ra_int as u64 * 1000);
        let mut ms = lo + rand::random::<u64>() % (hi - lo + 1);
        if self.initial_left > 0 {
            ms = ms.min(MAX_INITIAL_INTERVAL * 1000);
        }
        self.next_ra = now + Duration::from_millis(ms);
    }

    /// Earliest time a multicast RA may go out (MIN_DELAY_BETWEEN_RAS).
    fn earliest(&self, now: Instant) -> Instant {
        self.last_mcast.map(|l| (l + Duration::from_secs(self.conf.min_delay as u64)).max(now)).unwrap_or(now)
    }
}

struct Rx {
    ifindex: u32,
    src: IpAddr,
    data: Vec<u8>,
}

pub(super) struct Engine {
    conf: RadvConf,
    ch: Option<Arc<Channel>>,
    ifs: HashMap<u32, If>,
    tx: mpsc::UnboundedSender<Rx>,
    rx: mpsc::UnboundedReceiver<Rx>,
    active: bool,
    routes: Vec<RaRoute>,
}

async fn recv_change(sub: &mut Option<mpsc::UnboundedReceiver<Change>>) -> Option<Change> {
    match sub {
        Some(s) => s.recv().await,
        None => std::future::pending().await,
    }
}

impl Engine {
    pub fn new(c: &RadvConf, ch: Option<Arc<Channel>>) -> Engine {
        let (tx, rx) = mpsc::unbounded_channel();
        Engine { conf: c.clone(), ch, ifs: HashMap::new(), tx, rx, active: true, routes: vec![] }
    }

    fn trigger_active(&self) -> bool {
        match (&self.conf.trigger, &self.ch) {
            (Some(t), Some(ch)) => !ch.export_net(t, false).is_empty(),
            (Some(_), None) => false,
            (None, _) => true,
        }
    }

    /// Re-evaluate one exported net. Returns true if the advertisement content changed.
    fn net_changed(&mut self, net: &Prefix) -> bool {
        if self.conf.trigger.as_ref() == Some(net) {
            let a = self.trigger_active();
            return std::mem::replace(&mut self.active, a) != a;
        }
        let Some(ch) = &self.ch else { return false };
        if !self.conf.propagate_routes || !net.addr.is_ipv6() {
            return false;
        }
        let new = ch.export_net(net, false).first().map(ra_route_of);
        let pos = self.routes.iter().position(|r| r.net == *net);
        match (pos, new) {
            (Some(i), Some(n)) if self.routes[i] == n => false,
            (Some(i), Some(n)) => {
                self.routes[i] = n;
                true
            }
            (Some(i), None) => {
                self.routes.remove(i);
                true
            }
            (None, Some(n)) => {
                self.routes.push(n);
                true
            }
            (None, None) => false,
        }
    }

    pub async fn run(mut self, env: &mut ProtoEnv) -> Cmd {
        self.active = self.trigger_active();
        if let Some(ch) = self.ch.clone() {
            for net in ch.table.nets() {
                self.net_changed(&net);
            }
        }
        env.set_state(State::Up, "");
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        let mut scan = tokio::time::interval(Duration::from_secs(5));
        let mut sub = self.ch.as_ref().map(|c| c.subscribe());
        loop {
            tokio::select! {
                _ = scan.tick() => { self.scan_ifaces(env); self.status(env); }
                _ = tick.tick() => self.on_tick().await,
                Some(p) = self.rx.recv() => self.handle(p),
                Some(c) = recv_change(&mut sub) => {
                    if self.net_changed(&c.net) {
                        self.content_changed();
                    }
                }
                cmd = next_cmd(&mut env.cmd) => match cmd {
                    Cmd::Reload(..) => {
                        if let Some(ch) = self.ch.clone() {
                            self.routes.clear();
                            for net in ch.table.nets() {
                                self.net_changed(&net);
                            }
                        }
                        self.active = self.trigger_active();
                        self.content_changed();
                    }
                    c => {
                        // final RA: we are no longer a default router (RFC 4861 6.2.5)
                        let ids: Vec<u32> = self.ifs.keys().copied().collect();
                        for i in ids {
                            self.send(i, IpAddr::V6(ALL_NODES), true).await;
                        }
                        return c;
                    }
                },
            }
        }
    }

    /// Advertised information changed: send fresh RAs soon (as initial RAs, RFC 4861 6.2.4).
    fn content_changed(&mut self) {
        let now = Instant::now();
        for i in self.ifs.values_mut() {
            i.initial_left = MAX_INITIAL_RAS;
            i.next_ra = i.earliest(now);
        }
    }

    fn if_conf(&self, name: &str) -> Option<RadvIfConf> {
        self.conf.ifaces.iter().find(|c| crate::proto::iface::iface_match(&c.patterns, name)).cloned()
    }

    fn usable(i: &Iface) -> bool {
        i.up && !i.loopback && i.addrs.iter().any(|(a, _)| matches!(a, IpAddr::V6(v) if v.is_unicast_link_local()))
    }

    fn scan_ifaces(&mut self, env: &ProtoEnv) {
        let list = match kroute::interfaces() {
            Ok(l) => l,
            Err(e) => {
                log::warn!("{}: cannot list interfaces: {e}", env.conf.name);
                return;
            }
        };
        self.ifs.retain(|k, i| {
            let keep = list.iter().any(|l| l.index == *k && Self::usable(l));
            if !keep {
                log::info!("{}: interface {} down", env.conf.name, i.name);
            }
            keep
        });
        let now = Instant::now();
        for l in &list {
            if !Self::usable(l) {
                continue;
            }
            if let Some(cur) = self.ifs.get_mut(&l.index) {
                if cur.addrs != l.addrs || cur.mtu != l.mtu {
                    cur.addrs = l.addrs.clone();
                    cur.mtu = l.mtu;
                    cur.initial_left = MAX_INITIAL_RAS;
                    cur.next_ra = cur.earliest(now);
                }
                continue;
            }
            let Some(conf) = self.if_conf(&l.name) else { continue };
            let o = SockOpts { ifname: l.name.clone(), ifindex: l.index, v6: true, groups: vec![IpAddr::V6(ALL_ROUTERS)], ttl: 255, tos: 0 };
            let s = match Raw::new(&o, 58, None) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    log::error!("{}: cannot open ICMPv6 socket on {}: {e}", env.conf.name, l.name);
                    continue;
                }
            };
            let (tx, rs, idx) = (self.tx.clone(), s.clone(), l.index);
            let task = tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                while let Ok((n, src)) = rs.recv(&mut buf).await {
                    if n > 0 && buf[0] == ICMP6_RS && tx.send(Rx { ifindex: idx, src, data: buf[..n].to_vec() }).is_err() {
                        return;
                    }
                }
            });
            log::info!("{}: interface {} up", env.conf.name, l.name);
            let mut i = If {
                name: l.name.clone(),
                conf,
                addrs: l.addrs.clone(),
                mtu: l.mtu,
                sock: s,
                task,
                next_ra: now,
                last_mcast: None,
                initial_left: MAX_INITIAL_RAS,
                unicast: vec![],
                sent: 0,
                solicits: 0,
            };
            i.next_ra = now + Duration::from_millis(rand::random::<u64>() % MAX_RA_DELAY_MS);
            self.ifs.insert(l.index, i);
        }
    }

    /// Router Solicitation (RFC 4861 6.2.6): reply after a random delay of up to 500 ms.
    fn handle(&mut self, p: Rx) {
        let Some(i) = self.ifs.get_mut(&p.ifindex) else { return };
        let Some(_mac) = parse_rs(&p.data) else { return };
        let IpAddr::V6(src) = p.src else { return };
        i.solicits += 1;
        let now = Instant::now();
        let due = now + Duration::from_millis(rand::random::<u64>() % MAX_RA_DELAY_MS);
        if i.conf.solicited_unicast && !src.is_unspecified() {
            if !i.unicast.iter().any(|(_, d)| *d == src) {
                i.unicast.push((due, src));
            }
            return;
        }
        let t = due.max(i.earliest(now));
        if t < i.next_ra {
            i.next_ra = t;
        }
    }

    async fn on_tick(&mut self) {
        let now = Instant::now();
        let ids: Vec<u32> = self.ifs.keys().copied().collect();
        for idx in ids {
            let Some(i) = self.ifs.get_mut(&idx) else { continue };
            let (ready, rest): (Vec<_>, Vec<_>) = i.unicast.drain(..).partition(|(t, _)| *t <= now);
            i.unicast = rest;
            let due = i.next_ra <= now;
            for (_, dst) in ready {
                self.send(idx, IpAddr::V6(dst), false).await;
            }
            if due {
                self.send(idx, IpAddr::V6(ALL_NODES), false).await;
                let i = self.ifs.get_mut(&idx).unwrap();
                i.last_mcast = Some(now);
                i.initial_left = i.initial_left.saturating_sub(1);
                i.schedule(now);
            }
        }
    }

    async fn send(&mut self, idx: u32, dst: IpAddr, shutdown: bool) {
        let Some(i) = self.ifs.get_mut(&idx) else { return };
        let ra = build_ra(&RaInput { conf: &self.conf, ic: &i.conf, addrs: &i.addrs, iface_mtu: i.mtu, active: self.active, routes: &self.routes, shutdown });
        match i.sock.send(&ra.encode(), dst).await {
            Ok(_) => i.sent += 1,
            Err(e) => log::warn!("radv: send on {} to {dst} failed: {e}", i.name),
        }
    }

    fn status(&self, env: &ProtoEnv) {
        let now = Instant::now();
        let mut d: Vec<String> = self
            .ifs
            .values()
            .map(|i| format!("Interface {}: {} RAs sent, {} solicitations, next in {} s", i.name, i.sent, i.solicits, i.next_ra.saturating_duration_since(now).as_secs()))
            .collect();
        d.sort();
        if let Some(t) = &self.conf.trigger {
            d.push(format!("Trigger {t}: {}", if self.active { "active" } else { "inactive" }));
        }
        if self.conf.propagate_routes {
            d.push(format!("Propagated routes: {}", self.routes.len()));
        }
        env.status.lock().unwrap().details = d;
    }
}
