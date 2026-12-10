//! RIP engine: interfaces, sockets, timers and packet handling.

use super::db::Db;
use super::packet::{Auth, CMD_REQUEST, CMD_RESPONSE, Packet, Rte};
use super::{Neighbors, Rx, is_request_all, process_response, request_all, response, sync_table};
use crate::conf::{RipConf, RipIfConf};
use crate::os::kroute::{self, Iface};
use crate::os::sock::{self, SockOpts};
use crate::proto::channel::Channel;
use crate::proto::{Cmd, ProtoEnv, State, next_cmd};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const GROUP4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 9);
const GROUP6: &str = "ff02::9";

struct If {
    name: String,
    conf: RipIfConf,
    addrs: Vec<(IpAddr, u8)>,
    mtu: u32,
    sock: Arc<UdpSocket>,
    task: tokio::task::JoinHandle<()>,
    next_update: Instant,
}

impl Drop for If {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) struct Engine {
    ng: bool,
    conf: RipConf,
    ch: Arc<Channel>,
    db: Db,
    ifs: HashMap<u32, If>,
    tx: mpsc::UnboundedSender<Rx>,
    rx: mpsc::UnboundedReceiver<Rx>,
    seq: u32,
    neighbors: Neighbors,
    last_trig: Instant,
}

fn jitter(base: u32) -> Duration {
    // 85..100 % of the interval, so neighbors do not synchronize
    let ms = base as u64 * 1000;
    Duration::from_millis(ms - ms * (rand::random::<u64>() % 16) / 100)
}

impl Engine {
    pub fn new(_env: &ProtoEnv, c: &RipConf, ch: Arc<Channel>) -> Engine {
        let (tx, rx) = mpsc::unbounded_channel();
        let seq = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as u32).unwrap_or(1);
        Engine { ng: c.ng, conf: c.clone(), ch, db: Db::new(c.infinity), ifs: HashMap::new(), tx, rx, seq, neighbors: HashMap::new(), last_trig: Instant::now() }
    }

    fn port(&self, c: &RipIfConf) -> u16 {
        c.port.unwrap_or(if self.ng { 521 } else { 520 })
    }

    fn if_conf(&self, name: &str) -> Option<RipIfConf> {
        self.conf.ifaces.iter().find(|c| crate::proto::iface::iface_match(&c.patterns, name)).cloned()
    }

    fn usable(&self, i: &Iface) -> bool {
        i.up && !i.loopback && i.addrs.iter().any(|(a, _)| if self.ng { matches!(a, IpAddr::V6(v) if v.is_unicast_link_local()) } else { a.is_ipv4() })
    }

    pub async fn run(mut self, env: &mut ProtoEnv) -> Cmd {
        for net in self.ch.table.nets() {
            self.export_changed(&net);
        }
        self.db.clear_changed();
        env.set_state(State::Up, "");
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut scan = tokio::time::interval(Duration::from_secs(5));
        let mut sub = self.ch.subscribe();
        loop {
            tokio::select! {
                _ = scan.tick() => { self.scan_ifaces(env).await; self.status(env); }
                _ = tick.tick() => self.on_tick(env).await,
                Some(p) = self.rx.recv() => self.handle(env, p).await,
                Some(c) = sub.recv() => self.export_changed(&c.net),
                cmd = next_cmd(&mut env.cmd) => match cmd {
                    Cmd::Reload(..) => {
                        for net in self.ch.table.nets() {
                            self.export_changed(&net);
                        }
                    }
                    c => {
                        // tell neighbors our routes are gone (RFC 2453 3.10.1 style shutdown)
                        for n in self.db.nets.values_mut() {
                            n.local = None;
                            n.learned.clear();
                            n.tombstone = Some(Instant::now());
                            n.changed = true;
                        }
                        let ids: Vec<u32> = self.ifs.keys().copied().collect();
                        for i in ids {
                            self.send_update(i, true, None).await;
                        }
                        return c;
                    }
                },
            }
        }
    }

    fn export_changed(&mut self, net: &crate::net::Prefix) {
        if net.addr.is_ipv6() != self.ng {
            return;
        }
        let v = self.ch.export_net(net, false).first().and_then(|r| super::local_of(r, self.conf.infinity));
        let was = self.db.set_local(*net, v);
        if was || v.is_some() {
            crate::proto::channel::count_export(&self.ch, was, v.is_some());
        }
    }

    async fn scan_ifaces(&mut self, env: &ProtoEnv) {
        let list = match kroute::interfaces() {
            Ok(l) => l,
            Err(e) => {
                log::warn!("{}: cannot list interfaces: {e}", env.conf.name);
                return;
            }
        };
        let gone: Vec<u32> = self.ifs.keys().copied().filter(|k| !list.iter().any(|i| i.index == *k && self.usable(i))).collect();
        for idx in gone {
            let i = self.ifs.remove(&idx).unwrap();
            log::info!("{}: interface {} down", env.conf.name, i.name);
            for net in self.db.flush_iface(idx) {
                sync_table(env, &self.ch, &self.db, &net);
            }
        }
        for i in &list {
            if !self.usable(i) {
                continue;
            }
            if let Some(cur) = self.ifs.get_mut(&i.index) {
                cur.addrs = i.addrs.clone();
                cur.mtu = i.mtu;
                continue;
            }
            let Some(conf) = self.if_conf(&i.name) else { continue };
            let o = SockOpts {
                ifname: i.name.clone(),
                ifindex: i.index,
                v6: self.ng,
                groups: if self.ng { vec![GROUP6.parse().unwrap()] } else { vec![IpAddr::V4(GROUP4)] },
                ttl: if self.ng { 255 } else { 1 },
                tos: 0xc0,
            };
            let s = match sock::udp(&o, self.port(&conf)) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    log::error!("{}: cannot open socket on {}: {e}", env.conf.name, i.name);
                    continue;
                }
            };
            let (tx, rs, idx) = (self.tx.clone(), s.clone(), i.index);
            let task = tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok((n, src)) = rs.recv_from(&mut buf).await {
                    if tx.send(Rx { ifindex: idx, src, data: buf[..n].to_vec() }).is_err() {
                        return;
                    }
                }
            });
            log::info!("{}: interface {} up", env.conf.name, i.name);
            let passive = conf.passive;
            self.ifs.insert(i.index, If { name: i.name.clone(), conf, addrs: i.addrs.clone(), mtu: i.mtu, sock: s, task, next_update: Instant::now() + Duration::from_secs(1) });
            // ask neighbors for their full table (RFC 2453 3.9.1)
            if !passive {
                let p = request_all(self.ng);
                self.send(i.index, &p, None).await;
            }
        }
    }

    async fn on_tick(&mut self, env: &ProtoEnv) {
        let now = Instant::now();
        for net in self.db.tick(now) {
            sync_table(env, &self.ch, &self.db, &net);
        }
        self.neighbors.retain(|_, n| now.duration_since(n.1) < Duration::from_secs(600));
        let due: Vec<u32> = self.ifs.iter().filter(|(_, i)| !i.conf.passive && i.next_update <= now).map(|(k, _)| *k).collect();
        for idx in due {
            self.send_update(idx, false, None).await;
            let i = self.ifs.get_mut(&idx).unwrap();
            i.next_update = now + jitter(i.conf.update_time);
        }
        // triggered updates, rate limited to one per 1-5 s (RFC 2453 3.10.1)
        let gap = Duration::from_millis(1000 + rand::random::<u64>() % 4000);
        if self.db.any_changed() && now.duration_since(self.last_trig) >= gap {
            let ids: Vec<u32> = self.ifs.iter().filter(|(_, i)| !i.conf.passive).map(|(k, _)| *k).collect();
            for idx in ids {
                self.send_update(idx, true, None).await;
            }
            self.db.clear_changed();
            self.last_trig = now;
        }
    }

    /// Send our routes on an interface (or unicast to `dst` in reply to a request).
    async fn send_update(&mut self, idx: u32, changed_only: bool, dst: Option<SocketAddr>) {
        let Some(i) = self.ifs.get(&idx) else { return };
        let rtes = self.db.adverts(idx, i.conf.split_horizon, i.conf.poison_reverse, changed_only);
        let per = if self.ng {
            ((i.mtu.max(1280) as usize - 40 - 8 - 4) / 20).max(1)
        } else {
            match i.conf.auth {
                Auth::None => 25,
                Auth::Plain(_) => 24,
                Auth::Md5(_) => 23,
            }
        };
        let version = if self.ng { 1 } else { i.conf.version };
        for chunk in rtes.chunks(per) {
            let p = response(version, chunk.to_vec());
            self.send(idx, &p, dst).await;
        }
    }

    async fn send(&mut self, idx: u32, p: &Packet, dst: Option<SocketAddr>) {
        let Some(i) = self.ifs.get(&idx) else { return };
        let port = self.port(&i.conf);
        let data = if self.ng {
            p.encode_ng()
        } else {
            self.seq = self.seq.wrapping_add(1);
            p.encode_v4(&i.conf.auth, self.seq)
        };
        let to = dst.unwrap_or_else(|| {
            if self.ng {
                SocketAddr::V6(SocketAddrV6::new(GROUP6.parse().unwrap(), port, 0, idx))
            } else if i.conf.broadcast || i.conf.version == 1 {
                let b = i.addrs.iter().find_map(|(a, l)| match a {
                    IpAddr::V4(a) if *l < 31 => Some(Ipv4Addr::from(u32::from(*a) | (u32::MAX >> *l))),
                    _ => None,
                });
                SocketAddr::new(IpAddr::V4(b.unwrap_or(Ipv4Addr::BROADCAST)), port)
            } else {
                SocketAddr::new(IpAddr::V4(GROUP4), port)
            }
        });
        if let Err(e) = i.sock.send_to(&data, to).await {
            log::debug!("rip: send on {} to {to}: {e}", i.name);
        }
    }

    fn on_link(i: &If, a: IpAddr) -> bool {
        i.addrs.iter().any(|(ia, l)| *ia != a && crate::net::Prefix::new(*ia, *l).contains_ip(&a))
    }

    async fn handle(&mut self, env: &ProtoEnv, p: Rx) {
        let Some(i) = self.ifs.get(&p.ifindex) else { return };
        let src = p.src.ip().to_canonical();
        if i.addrs.iter().any(|(a, _)| *a == src) {
            return; // our own packet
        }
        let ok_src = if self.ng { matches!(src, IpAddr::V6(v) if v.is_unicast_link_local()) } else { Self::on_link(i, src) };
        let decoded = if self.ng { Packet::decode_ng(&p.data).map(|x| (x, None)) } else { Packet::decode_v4(&p.data, &i.conf.auth) };
        let (pkt, seq) = match decoded {
            Ok(x) => x,
            Err(e) => {
                log::debug!("{}: bad packet from {src} on {}: {e}", env.conf.name, i.name);
                return;
            }
        };
        if !self.ng && i.conf.version_only && pkt.version != i.conf.version {
            return;
        }
        if let Some(s) = seq {
            // RFC 4822: crypto sequence numbers must not decrease
            if self.neighbors.get(&src).and_then(|n| n.2).is_some_and(|last| s < last) {
                log::debug!("{}: replayed packet from {src}", env.conf.name);
                return;
            }
        }
        match pkt.cmd {
            CMD_REQUEST => {
                if is_request_all(&pkt) {
                    self.send_update(p.ifindex, false, Some(p.src)).await;
                } else {
                    let inf = self.db.infinity;
                    let rtes: Vec<Rte> = pkt
                        .rtes
                        .iter()
                        .filter_map(|r| r.net)
                        .map(|n| Rte { net: Some(n), tag: 0, metric: self.db.best(&n).map(|l| l.metric).unwrap_or(inf), next_hop: None })
                        .collect();
                    let v = if self.ng { 1 } else { i.conf.version };
                    self.send(p.ifindex, &response(v, rtes), Some(p.src)).await;
                }
            }
            CMD_RESPONSE => {
                let port = self.port(&i.conf);
                if !ok_src || p.src.port() != port {
                    log::debug!("{}: response from invalid source {}", env.conf.name, p.src);
                    return;
                }
                self.neighbors.insert(src, (p.ifindex, Instant::now(), seq));
                let (name, c) = (i.name.clone(), i.conf.clone());
                let ng = self.ng;
                let nh_ok = |n: IpAddr| ng || Self::on_link(i, n);
                let changed = process_response(&mut self.db, &pkt, src, p.ifindex, &name, c.metric, c.timeout_time, c.garbage_time, nh_ok);
                for net in changed {
                    sync_table(env, &self.ch, &self.db, &net);
                }
            }
            _ => {}
        }
    }

    fn status(&self, env: &ProtoEnv) {
        let mut d: Vec<String> = self.ifs.values().map(|i| format!("Interface {}: metric {}{}", i.name, i.conf.metric, if i.conf.passive { ", passive" } else { "" })).collect();
        d.sort();
        d.push(format!("Neighbors: {}, networks: {}", self.neighbors.len(), self.db.nets.len()));
        env.status.lock().unwrap().details = d;
    }
}
