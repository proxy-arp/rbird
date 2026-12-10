//! OSPF engine state, interfaces, sockets and the main loop.

use super::iface::{IfState, IfType};
use super::lsdb::Lsdb;
use super::nbr::Nbr;
use super::packet::{self, Body, Packet};
use crate::conf::{OspfAreaConf, OspfConf, OspfIfConf};
use crate::os::kroute;
use crate::os::sock::{Raw, SockOpts};
use crate::proto::channel::Channel;
use crate::proto::{Cmd, ProtoEnv, State, next_cmd};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

pub const ALL_SPF: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 5);
pub const ALL_DR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 6);

pub struct Iface {
    pub name: String,
    pub index: u32,
    pub area: u32,
    pub conf: OspfIfConf,
    pub typ: IfType,
    pub addr: Ipv4Addr,
    pub len: u8,
    pub mtu: u32,
    pub state: IfState,
    pub dr: Ipv4Addr,
    pub bdr: Ipv4Addr,
    pub sock: Arc<Raw>,
    pub task: tokio::task::JoinHandle<()>,
    pub next_hello: Instant,
    pub wait_until: Option<Instant>,
    pub nbrs: BTreeMap<u32, Nbr>,
    pub crypto_seq: u32,
}

impl Drop for Iface {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Iface {
    pub fn mask(&self) -> u32 {
        if self.len == 0 { 0 } else { u32::MAX << (32 - self.len) }
    }
    pub fn net(&self) -> u32 {
        u32::from(self.addr) & self.mask()
    }
    pub fn is_dr_or_bdr(&self) -> bool {
        matches!(self.state, IfState::Dr | IfState::Backup)
    }
}

pub struct Area {
    pub conf: OspfAreaConf,
    pub db: Lsdb,
}

pub struct Rx {
    pub ifindex: u32,
    pub src: Ipv4Addr,
    pub data: Vec<u8>,
}

pub struct Engine {
    pub conf: OspfConf,
    pub ch: Arc<Channel>,
    pub rid: u32,
    pub areas: BTreeMap<u32, Area>,
    /// AS-external LSAs (flooded into all non-stub areas)
    pub ext: Lsdb,
    pub ifs: HashMap<u32, Iface>,
    pub tx: mpsc::UnboundedSender<Rx>,
    pub rx: mpsc::UnboundedReceiver<Rx>,
    pub spf_at: Option<Instant>,
    pub orig_at: Option<Instant>,
    /// last origination time per self-originated LSA (MinLSInterval)
    pub last_orig: HashMap<(u32, super::lsa::LsaKey), Instant>,
    pub table: super::spf::Table,
    /// force re-origination of every self-originated LSA on the next pass
    pub refresh_all: bool,
    /// exported routes: (net, len) -> (E2, metric, tag)
    pub exports: BTreeMap<(u32, u8), (bool, u32, u32)>,
    /// ASBRs reachable per area: (area, router id, distance)
    pub asbrs: Vec<(u32, u32, u32)>,
}

impl Engine {
    pub fn new(c: &OspfConf, ch: Arc<Channel>, rid: u32) -> Engine {
        let (tx, rx) = mpsc::unbounded_channel();
        let areas = c.areas.iter().map(|a| (a.id, Area { conf: a.clone(), db: Lsdb::default() })).collect();
        Engine {
            conf: c.clone(),
            ch,
            rid,
            areas,
            ext: Lsdb::default(),
            ifs: HashMap::new(),
            tx,
            rx,
            spf_at: None,
            orig_at: None,
            last_orig: HashMap::new(),
            table: Default::default(),
            refresh_all: false,
            exports: BTreeMap::new(),
            asbrs: vec![],
        }
    }

    pub fn schedule_spf(&mut self) {
        if self.spf_at.is_none() {
            self.spf_at = Some(Instant::now() + Duration::from_millis(500));
        }
    }

    pub fn schedule_orig(&mut self) {
        if self.orig_at.is_none() {
            self.orig_at = Some(Instant::now() + Duration::from_millis(200));
        }
    }

    pub fn is_abr(&self) -> bool {
        let active: Vec<u32> = self.areas.keys().copied().filter(|a| self.ifs.values().any(|i| i.area == *a)).collect();
        active.len() > 1
    }

    /// Send a packet on an interface to `dst`.
    pub async fn send(&mut self, idx: u32, dst: Ipv4Addr, body: Body) {
        let Some(i) = self.ifs.get_mut(&idx) else { return };
        i.crypto_seq = i.crypto_seq.wrapping_add(1);
        let p = Packet { router_id: self.rid, area: i.area, body };
        let data = p.encode(&i.conf.auth, i.crypto_seq);
        if let Err(e) = i.sock.send(&data, IpAddr::V4(dst)).await {
            log::debug!("ospf: send on {} to {dst} failed: {e}", i.name);
        }
    }

    pub async fn run(mut self, env: &mut ProtoEnv) -> Cmd {
        env.set_state(State::Up, "");
        self.export_all();
        let mut tick = tokio::time::interval(Duration::from_millis(200));
        let mut scan = tokio::time::interval(Duration::from_secs(5));
        let mut sub = self.ch.subscribe();
        let mut publish = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = publish.tick() => self.publish(&env.conf.name),
                _ = scan.tick() => { self.scan_ifaces(env); self.status(env); }
                _ = tick.tick() => self.on_tick(env).await,
                Some(p) = self.rx.recv() => self.handle(env, p).await,
                Some(c) = sub.recv() => self.export_changed(&c.net),
                cmd = next_cmd(&mut env.cmd) => match cmd {
                    Cmd::Reload(..) => self.export_all(),
                    c => {
                        self.shutdown().await;
                        super::show::remove(&env.conf.name);
                        return c;
                    }
                },
            }
        }
    }

    fn if_conf(&self, name: &str) -> Option<(u32, OspfIfConf)> {
        self.conf.areas.iter().find_map(|a| a.ifaces.iter().find(|c| crate::proto::iface::iface_match(&c.patterns, name)).map(|c| (a.id, c.clone())))
    }

    fn scan_ifaces(&mut self, env: &ProtoEnv) {
        let list = match kroute::interfaces() {
            Ok(l) => l,
            Err(e) => {
                log::warn!("{}: cannot list interfaces: {e}", env.conf.name);
                return;
            }
        };
        let v4 = |i: &kroute::Iface| i.addrs.iter().find_map(|(a, l)| match a {
            IpAddr::V4(v) => Some((*v, *l)),
            _ => None,
        });
        let gone: Vec<u32> = self.ifs.keys().copied().filter(|k| !list.iter().any(|i| i.index == *k && i.up && v4(i).is_some())).collect();
        for idx in gone {
            let i = self.ifs.remove(&idx).unwrap();
            log::info!("{}: interface {} down", env.conf.name, i.name);
            self.schedule_orig();
        }
        for l in &list {
            let Some((addr, len)) = v4(l) else { continue };
            if !l.up {
                continue;
            }
            if let Some(cur) = self.ifs.get_mut(&l.index) {
                let moved = cur.addr != addr || cur.len != len;
                cur.addr = addr;
                cur.len = len;
                cur.mtu = l.mtu;
                if moved {
                    self.schedule_orig();
                }
                continue;
            }
            let Some((area, conf)) = self.if_conf(&l.name) else { continue };
            let typ = conf.typ.unwrap_or(if l.loopback || len == 32 { IfType::PtP } else { IfType::Broadcast });
            let o = sock_opts(&l.name, l.index);
            let s = match Raw::new(&o, 89, None) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    log::error!("{}: cannot open OSPF socket on {}: {e}", env.conf.name, l.name);
                    continue;
                }
            };
            let (tx, rs, idx) = (self.tx.clone(), s.clone(), l.index);
            let task = tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                while let Ok((n, src)) = rs.recv(&mut buf).await {
                    if let IpAddr::V4(src) = src {
                        if tx.send(Rx { ifindex: idx, src, data: buf[..n].to_vec() }).is_err() {
                            return;
                        }
                    }
                }
            });
            let now = Instant::now();
            let passive = conf.stub || l.loopback;
            let state = if l.loopback {
                IfState::Loopback
            } else if typ != IfType::Broadcast {
                IfState::PtP
            } else if conf.priority == 0 || passive {
                IfState::DrOther
            } else {
                IfState::Waiting
            };
            let wait_until = (state == IfState::Waiting).then(|| now + Duration::from_secs(conf.wait_time() as u64));
            log::info!("{}: interface {} up ({}, area {})", env.conf.name, l.name, state.name(), Ipv4Addr::from(area));
            self.ifs.insert(
                l.index,
                Iface {
                    name: l.name.clone(),
                    index: l.index,
                    area,
                    conf,
                    typ,
                    addr,
                    len,
                    mtu: l.mtu,
                    state,
                    dr: Ipv4Addr::UNSPECIFIED,
                    bdr: Ipv4Addr::UNSPECIFIED,
                    sock: s,
                    task,
                    next_hello: now,
                    wait_until,
                    nbrs: BTreeMap::new(),
                    crypto_seq: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as u32).unwrap_or(1),
                },
            );
            self.schedule_orig();
        }
    }

    pub fn status(&self, env: &ProtoEnv) {
        let mut d = vec![format!("Router ID {}, {} area(s){}", Ipv4Addr::from(self.rid), self.areas.len(), if self.is_abr() { ", ABR" } else { "" })];
        let mut ifs: Vec<&Iface> = self.ifs.values().collect();
        ifs.sort_by(|a, b| a.name.cmp(&b.name));
        for i in ifs {
            d.push(format!("Interface {} ({}/{}): area {}, {}, cost {}, DR {}, BDR {}", i.name, i.addr, i.len, Ipv4Addr::from(i.area), i.state.name(), i.conf.cost, i.dr, i.bdr));
            for n in i.nbrs.values() {
                d.push(format!("  Neighbor {} ({}): {}, priority {}", Ipv4Addr::from(n.rid), n.addr, n.state.name(), n.prio));
            }
        }
        for (id, a) in &self.areas {
            d.push(format!("Area {}: {} LSAs", Ipv4Addr::from(*id), a.db.lsas.len()));
        }
        d.push(format!("External LSAs: {}, routes: {}", self.ext.lsas.len(), self.table.len()));
        env.status.lock().unwrap().details = d;
    }
}

fn sock_opts(name: &str, index: u32) -> SockOpts {
    SockOpts { ifname: name.to_string(), ifindex: index, v6: false, groups: vec![IpAddr::V4(ALL_SPF), IpAddr::V4(ALL_DR)], ttl: 1, tos: 0xc0 }
}

pub fn parse(data: &[u8], auth: &packet::Auth, last: Option<u32>) -> Result<(Packet, u32), &'static str> {
    packet::parse(data, auth, last)
}
