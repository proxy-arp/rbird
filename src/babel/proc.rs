//! Babel packet processing and transmission.

use super::db::{Learn, NKey};
use super::encode::Builder;
use super::io::{Engine, GROUP, Rx};
use super::neigh::{Neigh, cs};
use super::packet::{self, INFINITY, Tlv, seqno_lt};
use super::valid_net;
use crate::net::Prefix;
use crate::proto::ProtoEnv;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::{Duration, Instant};

fn cs_of(ms: u32) -> u16 {
    (ms / 10).min(u16::MAX as u32) as u16
}

impl Engine {
    async fn send(&self, idx: u32, dst: Option<Ipv6Addr>, pkts: Vec<Vec<u8>>) {
        let Some(i) = self.ifs.get(&idx) else { return };
        let to = SocketAddr::V6(SocketAddrV6::new(dst.unwrap_or(GROUP), i.conf.port, 0, idx));
        for p in pkts {
            if let Err(e) = i.sock.send_to(&p, to).await {
                log::warn!("babel: send on {} to {to} failed: {e}", i.name);
            }
        }
    }

    fn mtu(&self, idx: u32) -> u32 {
        self.ifs.get(&idx).map(|i| i.mtu).unwrap_or(1280)
    }

    /// Recompute a neighbor's link cost; reselect routes through it if it changed.
    fn update_cost(&mut self, env: &ProtoEnv, k: NKey) {
        let (Some(n), Some(i)) = (self.neighs.get(&k), self.ifs.get(&k.0)) else { return };
        let c = n.cost(i.kind, i.conf.rxcost());
        if self.costs.insert(k, c) != Some(c) {
            let ps: Vec<Prefix> = self.db.entries.iter().filter(|(_, e)| e.routes.iter().any(|r| r.from == k)).map(|(p, _)| *p).collect();
            for p in ps {
                self.reselect(env, &p);
            }
        }
    }

    fn mark_changed(&mut self, p: &Prefix) {
        if let Some(e) = self.db.entries.get_mut(p) {
            e.changed = true;
            self.trigger();
        }
    }

    pub async fn handle(&mut self, env: &ProtoEnv, rx: Rx) {
        let IpAddr::V6(src) = rx.src.ip() else { return };
        let Some(i) = self.ifs.get(&rx.ifindex) else { return };
        if !src.is_unicast_link_local() || src == i.ll {
            return;
        }
        let Some(tlvs) = packet::parse(&rx.data, IpAddr::V6(src)) else { return };
        let k: NKey = (rx.ifindex, src);
        let now = Instant::now();
        self.neighs.entry(k).or_insert_with(|| Neigh::new(src, now));
        let mut reply = Builder::new(self.mtu(rx.ifindex));
        let mut forward: Vec<(NKey, Prefix, u16, u8, u64)> = vec![];
        for t in tlvs {
            match t {
                Tlv::AckReq { nonce, .. } => reply.ack(nonce),
                Tlv::Ack { .. } => {}
                Tlv::Hello { unicast: false, seqno, interval } => {
                    self.neighs.get_mut(&k).unwrap().hello(seqno, interval, now);
                    self.update_cost(env, k);
                }
                Tlv::Hello { .. } => {}
                Tlv::Ihu { rxcost, interval, addr } => {
                    let ours = self.ifs.get(&rx.ifindex).map(|i| i.ll);
                    if addr.is_none() || addr == ours.map(IpAddr::V6) {
                        self.neighs.get_mut(&k).unwrap().ihu(rxcost, interval, now);
                        self.update_cost(env, k);
                    }
                }
                Tlv::Update { prefix: None, .. } => {
                    for p in self.db.retract_neighbor(k) {
                        self.reselect(env, &p);
                    }
                }
                Tlv::Update { interval, seqno, metric, prefix: Some(p), router_id, next_hop } => {
                    if !valid_net(&p) || self.ch.of(&p).is_none() || router_id == self.db.router_id {
                        continue;
                    }
                    let nh = next_hop.unwrap_or(IpAddr::V6(src));
                    match self.db.learn(p, k, router_id, seqno, metric, nh, cs(interval) * 7 / 2, now) {
                        Learn::Ignored => {}
                        Learn::Changed => self.reselect(env, &p),
                        Learn::Unfeasible { router_id, seqno } => {
                            self.reselect(env, &p);
                            reply.seqno_req(&p, seqno, 64, router_id);
                        }
                    }
                }
                Tlv::RouteReq { prefix: None } => {
                    if let Some(i) = self.ifs.get_mut(&rx.ifindex) {
                        i.next_update = now;
                    }
                }
                Tlv::RouteReq { prefix: Some(p) } => self.mark_changed(&p),
                Tlv::SeqnoReq { seqno, hop_count, router_id, prefix } => {
                    let Some(e) = self.db.entries.get(&prefix) else { continue };
                    if e.local.is_some() && router_id == self.db.router_id {
                        if seqno_lt(self.db.seqno, seqno) {
                            self.db.seqno = seqno;
                            let locals: Vec<Prefix> = self.db.entries.iter().filter(|(_, e)| e.local.is_some()).map(|(p, _)| *p).collect();
                            for p in locals {
                                self.reselect(env, &p);
                            }
                        }
                        self.mark_changed(&prefix);
                    } else if e.adv.is_some_and(|a| a.0 == router_id && !seqno_lt(a.1, seqno)) {
                        self.mark_changed(&prefix);
                    } else if hop_count > 1 {
                        let cost = self.cost_fn();
                        if let Some((r, _)) = self.db.best(&prefix, &cost) {
                            if r.from != k {
                                forward.push((r.from, prefix, seqno, hop_count - 1, router_id));
                            }
                        }
                    }
                }
            }
        }
        if !reply.is_empty() {
            self.send(rx.ifindex, Some(src), reply.finish()).await;
        }
        for (to, p, seqno, hops, rid) in forward {
            let mut b = Builder::new(self.mtu(to.0));
            b.seqno_req(&p, seqno, hops, rid);
            self.send(to.0, Some(to.1), b.finish()).await;
        }
    }

    pub fn seqno_request_all(&mut self, p: &Prefix, seqno: u16, rid: u64) {
        let mut b = Builder::new(1280);
        b.seqno_req(p, seqno, 64, rid);
        let pkts = b.finish();
        let ids: Vec<u32> = self.ifs.keys().copied().collect();
        for (idx, i) in ids.into_iter().filter_map(|k| self.ifs.get(&k).map(|i| (k, i))) {
            let to = SocketAddr::V6(SocketAddrV6::new(GROUP, i.conf.port, 0, idx));
            for pk in &pkts {
                let _ = i.sock.try_send_to(pk, to);
            }
        }
    }

    /// Entries to advertise: everything (full) or only changed ones (triggered, including retractions).
    fn pending(&mut self, full: bool) -> Vec<(Prefix, u64, u16, u16)> {
        let rid = self.db.router_id;
        let mut v = vec![];
        for (p, e) in self.db.entries.iter_mut() {
            if full || e.changed {
                match e.adv {
                    Some((r, s, m)) => v.push((*p, r, s, m)),
                    None if e.changed => v.push((*p, rid, 0, INFINITY)),
                    None => {}
                }
            }
            if !full {
                e.changed = false;
            }
        }
        v
    }

    async fn send_updates(&mut self, ids: &[u32], list: &[(Prefix, u64, u16, u16)]) {
        let now = Instant::now();
        for &idx in ids {
            let Some(i) = self.ifs.get(&idx) else { continue };
            let mut b = Builder::new(i.mtu);
            let ivl = cs_of(i.conf.update_ms());
            for (p, rid, seqno, metric) in list {
                let nh4 = if p.addr.is_ipv4() { i.v4 } else { None };
                if p.addr.is_ipv4() && nh4.is_none() && !i.conf.extended_next_hop {
                    continue;
                }
                b.update(p, *metric, *seqno, ivl, *rid, nh4);
            }
            if !b.is_empty() {
                self.send(idx, None, b.finish()).await;
            }
        }
        for (p, rid, seqno, metric) in list {
            self.db.note_sent(p, *rid, *seqno, *metric, now);
        }
    }

    pub async fn on_tick(&mut self, env: &ProtoEnv) {
        let now = Instant::now();
        let keys: Vec<NKey> = self.neighs.keys().copied().collect();
        for k in keys {
            if !self.neighs.get_mut(&k).unwrap().tick(now) {
                log::info!("{}: neighbor {} lost", env.conf.name, k.1);
                self.drop_neighbor(env, k);
            } else {
                self.update_cost(env, k);
            }
        }
        for p in self.db.expire(now) {
            self.reselect(env, &p);
        }
        let ids: Vec<u32> = self.ifs.keys().copied().collect();
        for idx in ids {
            let i = self.ifs.get_mut(&idx).unwrap();
            if i.next_hello <= now {
                i.hello_seqno = i.hello_seqno.wrapping_add(1);
                i.next_hello = now + Duration::from_millis(i.conf.hello_interval as u64);
                let (ivl, kind, nominal, seq, mtu) = (cs_of(i.conf.hello_interval), i.kind, i.conf.rxcost(), i.hello_seqno, i.mtu);
                let mut b = Builder::new(mtu);
                b.hello(false, seq, ivl);
                for (k, n) in self.neighs.iter().filter(|(k, _)| k.0 == idx) {
                    b.ihu(n.rxcost(kind, nominal), ivl, k.1);
                }
                self.send(idx, None, b.finish()).await;
            }
            let i = self.ifs.get_mut(&idx).unwrap();
            if i.next_update <= now {
                i.next_update = now + Duration::from_millis(i.conf.update_ms() as u64);
                let list = self.pending(true);
                self.send_updates(&[idx], &list).await;
            }
        }
        if self.trig_at.is_some_and(|t| t <= now) {
            self.trig_at = None;
            let list = self.pending(false);
            let ids: Vec<u32> = self.ifs.keys().copied().collect();
            self.send_updates(&ids, &list).await;
        }
    }

    /// Retract everything we advertise before going down.
    pub async fn shutdown(&mut self) {
        let rid = self.db.router_id;
        let list: Vec<(Prefix, u64, u16, u16)> = self.db.entries.iter().filter_map(|(p, e)| e.adv.map(|(_, s, _)| (*p, rid, s, INFINITY))).collect();
        let ids: Vec<u32> = self.ifs.keys().copied().collect();
        self.send_updates(&ids, &list).await;
    }
}
