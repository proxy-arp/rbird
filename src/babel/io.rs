//! Babel engine: interfaces, sockets and the main loop. Packet handling lives in `proc.rs`.

use super::db::{Db, NKey};
use super::neigh::{LinkKind, Neigh};
use super::{Chans, local_metric, sync_table, valid_net};
use crate::conf::{BabelConf, BabelIfConf};
use crate::net::Prefix;
use crate::os::kroute;
use crate::os::sock::{self, SockOpts};
use crate::proto::{Cmd, ProtoEnv, State, next_cmd};
use crate::rib::Change;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

pub(super) const GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 6);

pub(super) struct If {
    pub name: String,
    pub conf: BabelIfConf,
    pub kind: LinkKind,
    pub mtu: u32,
    pub ll: Ipv6Addr,
    pub v4: Option<Ipv4Addr>,
    pub sock: Arc<UdpSocket>,
    pub task: tokio::task::JoinHandle<()>,
    pub hello_seqno: u16,
    pub next_hello: Instant,
    pub next_update: Instant,
}

impl Drop for If {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) struct Rx {
    pub ifindex: u32,
    pub src: SocketAddr,
    pub data: Vec<u8>,
}

pub(super) struct Engine {
    pub conf: BabelConf,
    pub ch: Chans,
    pub db: Db,
    pub neighs: HashMap<NKey, Neigh>,
    pub costs: HashMap<NKey, u16>,
    pub ifs: HashMap<u32, If>,
    pub tx: mpsc::UnboundedSender<Rx>,
    pub rx: mpsc::UnboundedReceiver<Rx>,
    pub trig_at: Option<Instant>,
}

async fn recv_change(sub: &mut Option<mpsc::UnboundedReceiver<Change>>) -> Option<Change> {
    match sub {
        Some(s) => s.recv().await,
        None => std::future::pending().await,
    }
}

impl Engine {
    pub fn new(c: &BabelConf, ch: Chans, rid: u64) -> Engine {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut db = Db::new(rid);
        db.seqno = rand::random::<u16>();
        Engine { conf: c.clone(), ch, db, neighs: HashMap::new(), costs: HashMap::new(), ifs: HashMap::new(), tx, rx, trig_at: None }
    }

    /// Current link cost of a neighbor (infinity if unknown).
    pub fn cost_fn(&self) -> impl Fn(NKey) -> u16 + '_ {
        move |k: NKey| self.costs.get(&k).copied().unwrap_or(super::packet::INFINITY)
    }

    pub fn reselect(&mut self, env: &ProtoEnv, p: &Prefix) {
        let costs = self.costs.clone();
        let cost = move |k: NKey| costs.get(&k).copied().unwrap_or(super::packet::INFINITY);
        let (changed, starving) = self.db.select(p, &cost);
        if changed {
            let names: HashMap<u32, String> = self.ifs.iter().map(|(k, i)| (*k, i.name.clone())).collect();
            sync_table(env, &self.ch, &self.db, p, &cost, &|i| names.get(&i).cloned().unwrap_or_default());
            self.trigger();
        }
        if let Some((rid, seqno)) = starving {
            self.seqno_request_all(p, seqno, rid);
        }
    }

    /// Schedule a triggered update soon (coalescing bursts).
    pub fn trigger(&mut self) {
        if self.trig_at.is_none() {
            self.trig_at = Some(Instant::now() + Duration::from_millis(100));
        }
    }

    fn export_changed(&mut self, env: &ProtoEnv, net: &Prefix) {
        if !valid_net(net) {
            return;
        }
        let Some(c) = self.ch.of(net) else { return };
        let m = c.export_net(net, false).first().map(local_metric);
        let prev = self.db.set_local(*net, m);
        if prev != m {
            crate::proto::channel::count_export(c, prev.is_some(), m.is_some());
        }
        self.reselect(env, net);
    }

    pub async fn run(mut self, env: &mut ProtoEnv) -> Cmd {
        for c in [self.ch.v4.clone(), self.ch.v6.clone()].into_iter().flatten() {
            for net in c.table.nets() {
                self.export_changed(env, &net);
            }
        }
        env.set_state(State::Up, "");
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        let mut scan = tokio::time::interval(Duration::from_secs(5));
        let mut sub4 = self.ch.v4.as_ref().map(|c| c.subscribe());
        let mut sub6 = self.ch.v6.as_ref().map(|c| c.subscribe());
        loop {
            tokio::select! {
                _ = scan.tick() => { self.scan_ifaces(env); self.status(env); }
                _ = tick.tick() => self.on_tick(env).await,
                Some(p) = self.rx.recv() => self.handle(env, p).await,
                Some(c) = recv_change(&mut sub4) => self.export_changed(env, &c.net),
                Some(c) = recv_change(&mut sub6) => self.export_changed(env, &c.net),
                cmd = next_cmd(&mut env.cmd) => match cmd {
                    Cmd::Reload(..) => {
                        for c in [self.ch.v4.clone(), self.ch.v6.clone()].into_iter().flatten() {
                            for net in c.table.nets() {
                                self.export_changed(env, &net);
                            }
                        }
                    }
                    c => {
                        self.shutdown().await;
                        return c;
                    }
                },
            }
        }
    }

    fn scan_ifaces(&mut self, env: &ProtoEnv) {
        let list = match kroute::interfaces() {
            Ok(l) => l,
            Err(e) => {
                log::warn!("{}: cannot list interfaces: {e}", env.conf.name);
                return;
            }
        };
        let ll_of = |i: &kroute::Iface| i.addrs.iter().find_map(|(a, _)| match a {
            IpAddr::V6(v) if v.is_unicast_link_local() => Some(*v),
            _ => None,
        });
        let gone: Vec<u32> = self.ifs.keys().copied().filter(|k| !list.iter().any(|i| i.index == *k && i.up && ll_of(i).is_some())).collect();
        for idx in gone {
            let i = self.ifs.remove(&idx).unwrap();
            log::info!("{}: interface {} down", env.conf.name, i.name);
            let keys: Vec<NKey> = self.neighs.keys().copied().filter(|k| k.0 == idx).collect();
            for k in keys {
                self.drop_neighbor(env, k);
            }
        }
        for l in &list {
            let Some(ll) = ll_of(l) else { continue };
            if !l.up || l.loopback {
                continue;
            }
            let v4 = l.addrs.iter().find_map(|(a, _)| match a {
                IpAddr::V4(v) => Some(*v),
                _ => None,
            });
            if let Some(cur) = self.ifs.get_mut(&l.index) {
                cur.mtu = l.mtu;
                cur.ll = ll;
                cur.v4 = cur.conf.next_hop_v4.or(v4);
                continue;
            }
            let Some(conf) = self.conf.ifaces.iter().find(|c| crate::proto::iface::iface_match(&c.patterns, &l.name)).cloned() else { continue };
            let o = SockOpts { ifname: l.name.clone(), ifindex: l.index, v6: true, groups: vec![IpAddr::V6(GROUP)], ttl: 1, tos: 0xc0 };
            let s = match sock::udp(&o, conf.port) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    log::error!("{}: cannot open socket on {}: {e}", env.conf.name, l.name);
                    continue;
                }
            };
            let (tx, rs, idx) = (self.tx.clone(), s.clone(), l.index);
            let task = tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok((n, src)) = rs.recv_from(&mut buf).await {
                    if tx.send(Rx { ifindex: idx, src, data: buf[..n].to_vec() }).is_err() {
                        return;
                    }
                }
            });
            log::info!("{}: interface {} up", env.conf.name, l.name);
            let now = Instant::now();
            let kind = if conf.wireless { LinkKind::Wireless } else { LinkKind::Wired };
            let v4 = conf.next_hop_v4.or(v4);
            self.ifs.insert(l.index, If { name: l.name.clone(), conf, kind, mtu: l.mtu, ll, v4, sock: s, task, hello_seqno: rand::random(), next_hello: now, next_update: now + Duration::from_millis(500) });
        }
    }

    pub fn drop_neighbor(&mut self, env: &ProtoEnv, k: NKey) {
        self.neighs.remove(&k);
        self.costs.remove(&k);
        for p in self.db.retract_neighbor(k) {
            self.reselect(env, &p);
        }
    }

    fn status(&self, env: &ProtoEnv) {
        let mut d: Vec<String> = self.ifs.values().map(|i| format!("Interface {}: {}, rxcost {}", i.name, if i.conf.wireless { "wireless" } else { "wired" }, i.conf.rxcost())).collect();
        d.sort();
        let mut n: Vec<String> = self
            .neighs
            .iter()
            .map(|(k, v)| format!("Neighbor {} on {}: cost {}, hellos {:016b}", k.1, self.ifs.get(&k.0).map(|i| i.name.as_str()).unwrap_or("?"), self.costs.get(k).copied().unwrap_or(0xffff), v.hist))
            .collect();
        n.sort();
        d.extend(n);
        d.push(format!("Router ID {:016x}, seqno {}, entries {}, sources {}", self.db.router_id, self.db.seqno, self.db.entries.len(), self.db.sources.len()));
        env.status.lock().unwrap().details = d;
    }
}
