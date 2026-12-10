//! OSPF packet dispatch, Hello protocol, DR election and adjacency decisions (RFC 2328 9-10).

use super::iface::{Candidate, IfState, IfType, elect, state_after};
use super::io::{ALL_SPF, Engine, Rx};
use super::lsa::OPT_E;
use super::nbr::{NState, Nbr};
use super::packet::{Body, DBD_I, DBD_M, DBD_MS, Dbd, Hello};
use crate::proto::ProtoEnv;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const NONE: Ipv4Addr = Ipv4Addr::UNSPECIFIED;

impl Engine {
    pub fn area_options(&self, area: u32) -> u8 {
        match self.areas.get(&area) {
            Some(a) if a.conf.stub || a.conf.nssa => 0,
            _ => OPT_E,
        }
    }

    pub async fn handle(&mut self, env: &ProtoEnv, rx: Rx) {
        let Some(i) = self.ifs.get(&rx.ifindex) else { return };
        if rx.src == i.addr {
            return;
        }
        let rid_hint = (rx.data.len() >= 8).then(|| u32::from_be_bytes(rx.data[4..8].try_into().unwrap()));
        let last = rid_hint.and_then(|r| i.nbrs.get(&r)).and_then(|n| n.crypto_seq);
        let (p, seq) = match super::packet::parse(&rx.data, &i.conf.auth, last) {
            Ok(x) => x,
            Err(e) => {
                log::debug!("{}: bad packet from {} on {}: {e}", env.conf.name, rx.src, i.name);
                return;
            }
        };
        if p.area != i.area || p.router_id == self.rid || i.conf.stub {
            return;
        }
        if let Some(n) = self.ifs.get_mut(&rx.ifindex).unwrap().nbrs.get_mut(&p.router_id) {
            n.crypto_seq = Some(seq);
        }
        match p.body {
            Body::Hello(h) => self.rx_hello(env, rx.ifindex, rx.src, p.router_id, h).await,
            body => {
                let ok = self.ifs[&rx.ifindex].nbrs.get(&p.router_id).is_some_and(|n| n.state >= NState::TwoWay || matches!(body, Body::Dbd(_)) && n.state >= NState::Init);
                if !ok {
                    return;
                }
                match body {
                    Body::Dbd(d) => self.rx_dbd(env, rx.ifindex, p.router_id, d).await,
                    Body::Lsr(v) => self.rx_lsr(env, rx.ifindex, p.router_id, v).await,
                    Body::Lsu(v) => self.rx_lsu(env, rx.ifindex, p.router_id, v).await,
                    Body::LsAck(v) => self.rx_ack(rx.ifindex, p.router_id, v),
                    Body::Hello(_) => {}
                }
            }
        }
    }

    async fn rx_hello(&mut self, env: &ProtoEnv, idx: u32, src: Ipv4Addr, rid: u32, h: Hello) {
        let now = Instant::now();
        let opts = self.area_options(self.ifs[&idx].area);
        let i = self.ifs.get_mut(&idx).unwrap();
        // RFC 2328 10.5: parameters must match
        let mask_ok = i.typ != IfType::Broadcast || u32::from(h.mask) == i.mask();
        if !mask_ok || h.hello_interval != i.conf.hello || h.dead_interval != i.conf.dead_interval() || (h.options & OPT_E) != opts {
            log::debug!("{}: hello parameter mismatch from {src} on {}", env.conf.name, i.name);
            return;
        }
        let n = i.nbrs.entry(rid).or_insert_with(|| Nbr::new(rid, src, now));
        n.addr = src;
        n.dead_at = now + Duration::from_secs(h.dead_interval as u64);
        n.options = h.options;
        let changed_role = (n.prio, n.dr, n.bdr) != (h.priority, h.dr, h.bdr);
        let (was_dr, was_bdr) = (n.is_dr(), n.is_bdr());
        n.prio = h.priority;
        n.dr = h.dr;
        n.bdr = h.bdr;
        if n.state == NState::Down {
            n.set_state(NState::Init, now);
            log::info!("{}: neighbor {} on {} is Init", env.conf.name, Ipv4Addr::from(rid), i.name);
        }
        let two_way = h.neighbors.contains(&self.rid);
        let mut elect_needed = false;
        if two_way {
            if n.state == NState::Init {
                n.set_state(NState::TwoWay, now);
                elect_needed = true;
            }
        } else if n.state >= NState::TwoWay {
            n.set_state(NState::Init, now);
            n.reset_adjacency();
            elect_needed = true;
        }
        if i.state == IfState::Waiting && (n.is_bdr() || (n.is_dr() && h.bdr == NONE)) && two_way {
            // BackupSeen
            i.wait_until = Some(now);
        } else if changed_role && (was_dr != n.is_dr() || was_bdr != n.is_bdr() || n.state >= NState::TwoWay) {
            elect_needed = true;
        }
        if elect_needed && i.state != IfState::Waiting {
            self.elect(env, idx);
        }
        self.eval_adjacencies(env, idx).await;
        // answer quickly to new neighbors so 2-Way comes up within one RTT
        if !two_way {
            let i = self.ifs.get_mut(&idx).unwrap();
            i.next_hello = i.next_hello.min(now + Duration::from_millis(200));
        }
    }

    /// Run the DR election on a broadcast interface (RFC 2328 9.4).
    pub fn elect(&mut self, env: &ProtoEnv, idx: u32) {
        let rid = self.rid;
        let i = self.ifs.get_mut(&idx).unwrap();
        if i.typ != IfType::Broadcast || matches!(i.state, IfState::Down | IfState::Loopback) {
            return;
        }
        let mut c = vec![Candidate { rid, addr: i.addr, prio: i.conf.priority, dr: i.dr, bdr: i.bdr }];
        c.extend(i.nbrs.values().filter(|n| n.state >= NState::TwoWay).map(|n| Candidate { rid: n.rid, addr: n.addr, prio: n.prio, dr: n.dr, bdr: n.bdr }));
        let (dr, bdr) = elect(rid, &c);
        let st = state_after(i.addr, dr, bdr);
        if (dr, bdr, st) != (i.dr, i.bdr, i.state) {
            log::info!("{}: {} is {} (DR {dr}, BDR {bdr})", env.conf.name, i.name, st.name());
            i.dr = dr;
            i.bdr = bdr;
            i.state = st;
            self.schedule_orig();
        }
    }

    fn should_adj(i: &super::io::Iface, n: &Nbr) -> bool {
        i.typ != IfType::Broadcast || i.is_dr_or_bdr() || n.addr == i.dr || n.addr == i.bdr
    }

    /// Bring up or tear down adjacencies after state changes (AdjOK?).
    pub async fn eval_adjacencies(&mut self, env: &ProtoEnv, idx: u32) {
        let now = Instant::now();
        let mut start = vec![];
        let i = self.ifs.get_mut(&idx).unwrap();
        if i.state == IfState::Waiting {
            return;
        }
        let keys: Vec<u32> = i.nbrs.keys().copied().collect();
        for k in keys {
            let should = Self::should_adj(i, &i.nbrs[&k]);
            let n = i.nbrs.get_mut(&k).unwrap();
            if n.state == NState::TwoWay && should {
                n.set_state(NState::ExStart, now);
                n.reset_adjacency();
                n.dd_seq = rand::random::<u32>() >> 1;
                n.master = true;
                start.push(k);
                log::info!("{}: neighbor {} on {}: ExStart", env.conf.name, Ipv4Addr::from(k), i.name);
            } else if n.state >= NState::ExStart && !should {
                n.set_state(NState::TwoWay, now);
                n.reset_adjacency();
                self.orig_at.get_or_insert(now);
            }
        }
        for k in start {
            self.send_dbd_init(idx, k).await;
        }
    }

    /// First (empty) DBD of ExStart: I|M|MS.
    pub async fn send_dbd_init(&mut self, idx: u32, rid: u32) {
        let opts = self.area_options(self.ifs[&idx].area);
        let i = self.ifs.get_mut(&idx).unwrap();
        let mtu = i.mtu.min(65535) as u16;
        let Some(n) = i.nbrs.get_mut(&rid) else { return };
        n.last_dbd = Some((DBD_I | DBD_M | DBD_MS, vec![]));
        n.dd_rxmt_at = Instant::now() + Duration::from_secs(i.conf.retransmit as u64);
        let (dst, seq) = (n.addr, n.dd_seq);
        self.send(idx, dst, Body::Dbd(Dbd { mtu, options: opts, flags: DBD_I | DBD_M | DBD_MS, seq, lsas: vec![] })).await;
    }

    async fn send_hello(&mut self, idx: u32) {
        let opts = self.area_options(self.ifs[&idx].area);
        let i = &self.ifs[&idx];
        let h = Hello {
            mask: Ipv4Addr::from(if i.typ == IfType::PtP { 0 } else { i.mask() }),
            hello_interval: i.conf.hello,
            options: opts,
            priority: i.conf.priority,
            dead_interval: i.conf.dead_interval(),
            dr: i.dr,
            bdr: i.bdr,
            neighbors: i.nbrs.values().filter(|n| n.state >= NState::Init).map(|n| n.rid).collect(),
        };
        self.send(idx, ALL_SPF, Body::Hello(h)).await;
    }

    pub async fn on_tick(&mut self, env: &ProtoEnv) {
        let now = Instant::now();
        let ids: Vec<u32> = self.ifs.keys().copied().collect();
        for idx in ids {
            // inactivity timer
            let i = self.ifs.get_mut(&idx).unwrap();
            let dead: Vec<u32> = i.nbrs.values().filter(|n| n.dead_at <= now).map(|n| n.rid).collect();
            for r in &dead {
                let n = i.nbrs.remove(r).unwrap();
                log::info!("{}: neighbor {} on {} down (was {})", env.conf.name, Ipv4Addr::from(*r), i.name, n.state.name());
            }
            if !dead.is_empty() {
                self.elect(env, idx);
                self.eval_adjacencies(env, idx).await;
                self.schedule_orig();
            }
            // wait timer
            let i = self.ifs.get_mut(&idx).unwrap();
            if i.wait_until.is_some_and(|t| t <= now) {
                i.wait_until = None;
                i.state = super::iface::IfState::DrOther;
                self.elect(env, idx);
                self.eval_adjacencies(env, idx).await;
            }
            let i = self.ifs.get_mut(&idx).unwrap();
            if i.next_hello <= now && !i.conf.stub && i.state != IfState::Loopback {
                i.next_hello = now + Duration::from_secs(i.conf.hello as u64);
                self.send_hello(idx).await;
            }
            self.retransmit(idx).await;
        }
        self.age_tick(env).await;
        if self.orig_at.is_some_and(|t| t <= now) {
            self.orig_at = None;
            self.originate(env).await;
        }
        if self.spf_at.is_some_and(|t| t <= now) {
            self.spf_at = None;
            self.run_spf(env);
            // summaries and externals depend on the routing table
            self.originate(env).await;
        }
    }
}
