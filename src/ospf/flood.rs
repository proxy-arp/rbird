//! OSPF flooding (RFC 2328 13): LSU reception, flooding scope, acks, retransmission and aging.

use super::io::{ALL_DR, ALL_SPF, Engine};
use super::iface::{IfState, IfType};
use super::lsa::{Lsa, LsaHdr, MAX_AGE, MAX_SEQ, T_EXTERNAL, T_NETWORK, T_ROUTER};
use super::lsdb::MIN_LS_ARRIVAL;
use super::nbr::NState;
use super::packet::Body;
use crate::proto::ProtoEnv;
use std::cmp::Ordering;
use std::time::{Duration, Instant};

impl Engine {
    /// Is this LSA one of ours (13.4)?
    pub fn is_self(&self, l: &LsaHdr) -> bool {
        l.key.adv == self.rid || (l.key.typ == T_NETWORK && self.ifs.values().any(|i| u32::from(i.addr) == l.key.id))
    }

    /// Install into the right database; schedules SPF when the content changed.
    pub fn install(&mut self, area: u32, l: Lsa, now: Instant) {
        let key = l.hdr.key;
        let changed = if key.typ == T_EXTERNAL {
            self.ext.install(l, now)
        } else if let Some(a) = self.areas.get_mut(&area) {
            a.db.install(l, now)
        } else {
            false
        };
        // the old instance is no longer awaiting acknowledgement anywhere
        for i in self.ifs.values_mut() {
            for n in i.nbrs.values_mut() {
                n.rxmt.remove(&key);
            }
        }
        if changed {
            self.schedule_spf();
        }
    }

    /// Flood an LSA (13.3). `from` = (ifindex, neighbor rid) it was received from. Returns true
    /// if it was flooded back out the receiving interface (no separate ack needed then).
    pub async fn flood(&mut self, area: u32, l: &Lsa, from: Option<(u32, u32)>) -> bool {
        let ext = l.hdr.key.typ == T_EXTERNAL;
        let mut back = false;
        let ids: Vec<u32> = self.ifs.keys().copied().collect();
        for idx in ids {
            let iarea = self.ifs[&idx].area;
            if (ext && self.is_stub_area(iarea)) || (!ext && iarea != area) {
                continue;
            }
            let i = self.ifs.get_mut(&idx).unwrap();
            let mut added = false;
            for n in i.nbrs.values_mut() {
                if n.state < NState::Exchange {
                    continue;
                }
                if n.state < NState::Full {
                    if let Some(r) = n.req.get(&l.hdr.key) {
                        match l.hdr.compare(r) {
                            Ordering::Less => continue,
                            Ordering::Equal => {
                                n.req.remove(&l.hdr.key);
                                continue;
                            }
                            Ordering::Greater => {
                                n.req.remove(&l.hdr.key);
                            }
                        }
                    }
                }
                if from == Some((idx, n.rid)) {
                    continue;
                }
                n.rxmt.insert(l.hdr.key, l.clone());
                added = true;
            }
            if !added {
                continue;
            }
            if let Some((fi, frid)) = from {
                if fi == idx {
                    let sender = i.nbrs.get(&frid);
                    if sender.is_some_and(|s| s.is_dr() || s.is_bdr()) || i.state == IfState::Backup {
                        continue;
                    }
                    back = true;
                }
            }
            let dst = if i.typ == IfType::Broadcast && !i.is_dr_or_bdr() { ALL_DR } else { ALL_SPF };
            let mut c = l.clone();
            c.hdr.age = (c.hdr.age + i.conf.transmit_delay).min(MAX_AGE);
            self.send(idx, dst, Body::Lsu(vec![c])).await;
        }
        back
    }

    pub async fn rx_lsu(&mut self, env: &ProtoEnv, idx: u32, rid: u32, lsas: Vec<Lsa>) {
        let now = Instant::now();
        let area = self.ifs[&idx].area;
        let stub = self.is_stub_area(area);
        let mut acks: Vec<LsaHdr> = vec![];
        let mut send_back: Vec<Lsa> = vec![];
        for l in lsas {
            let k = l.hdr.key;
            if !(T_ROUTER..=T_EXTERNAL).contains(&k.typ) || (stub && k.typ == T_EXTERNAL) {
                continue;
            }
            let cur = self.lookup(area, &k).map(|e| (e.hdr(now), now.saturating_duration_since(e.installed)));
            let exchanging = self.ifs.values().any(|i| i.nbrs.values().any(|n| matches!(n.state, NState::Exchange | NState::Loading)));
            if l.hdr.age >= MAX_AGE && cur.is_none() && !exchanging {
                acks.push(l.hdr.clone());
                continue;
            }
            let ord = cur.as_ref().map(|(h, _)| l.hdr.compare(h));
            match ord {
                None | Some(Ordering::Greater) => {
                    if cur.as_ref().is_some_and(|(_, since)| *since < MIN_LS_ARRIVAL) {
                        continue;
                    }
                    if let Some(n) = self.ifs.get_mut(&idx).unwrap().nbrs.get_mut(&rid) {
                        n.req.remove(&k);
                    }
                    if self.is_self(&l.hdr) {
                        // 13.4: someone has a newer instance of our LSA; supersede or flush it
                        self.got_self_lsa(env, area, l, now).await;
                        continue;
                    }
                    let back = self.flood(area, &l, Some((idx, rid))).await;
                    self.install(area, l.clone(), now);
                    if !back {
                        acks.push(l.hdr.clone());
                    }
                }
                Some(Ordering::Equal) => {
                    let n = self.ifs.get_mut(&idx).unwrap().nbrs.get_mut(&rid).unwrap();
                    if n.rxmt.remove(&k).is_none() {
                        acks.push(l.hdr.clone());
                    }
                }
                Some(Ordering::Less) => {
                    let n = &self.ifs[&idx].nbrs[&rid];
                    if n.req.contains_key(&k) {
                        return self.restart_exchange(env, idx, rid, "requested LSA is older than ours").await;
                    }
                    let (h, _) = cur.unwrap();
                    if !(h.age >= MAX_AGE && h.seq == MAX_SEQ) {
                        if let Some(e) = self.lookup(area, &k) {
                            send_back.push(e.lsa_now(now));
                        }
                    }
                }
            }
        }
        let dst = self.ifs[&idx].nbrs.get(&rid).map(|n| n.addr);
        if let Some(dst) = dst {
            if !acks.is_empty() {
                self.send(idx, dst, Body::LsAck(acks)).await;
            }
            if !send_back.is_empty() {
                self.send_lsus(idx, dst, send_back).await;
            }
        }
        // Loading -> Full once everything requested has arrived
        let i = self.ifs.get_mut(&idx).unwrap();
        let name = i.name.clone();
        if let Some(n) = i.nbrs.get_mut(&rid) {
            if n.state == NState::Loading && n.req.is_empty() {
                n.set_state(NState::Full, now);
                log::info!("{}: neighbor {} on {name}: Full", env.conf.name, std::net::Ipv4Addr::from(rid));
                self.schedule_orig();
                self.schedule_spf();
            } else if n.state == NState::Loading && !n.req.is_empty() && n.req_at <= now {
                self.send_lsr(idx, rid).await;
            }
        }
    }

    pub fn rx_ack(&mut self, idx: u32, rid: u32, hdrs: Vec<LsaHdr>) {
        let Some(n) = self.ifs.get_mut(&idx).and_then(|i| i.nbrs.get_mut(&rid)) else { return };
        for h in hdrs {
            if n.rxmt.get(&h.key).is_some_and(|l| l.hdr.compare(&h) == Ordering::Equal) {
                n.rxmt.remove(&h.key);
            }
        }
    }

    /// Retransmit DBDs (master), LS requests and unacknowledged LSAs.
    pub async fn retransmit(&mut self, idx: u32) {
        let now = Instant::now();
        let i = self.ifs.get_mut(&idx).unwrap();
        let rx = Duration::from_secs(i.conf.retransmit as u64);
        let mut dbd = vec![];
        let mut lsr = vec![];
        let mut lsu = vec![];
        for n in i.nbrs.values_mut() {
            if n.master && matches!(n.state, NState::ExStart | NState::Exchange) && n.dd_rxmt_at <= now {
                n.dd_rxmt_at = now + rx;
                dbd.push(n.rid);
            }
            if n.state == NState::Loading && !n.req.is_empty() && n.req_at <= now {
                lsr.push(n.rid);
            }
            if n.state >= NState::Exchange && !n.rxmt.is_empty() && n.rxmt_at <= now {
                n.rxmt_at = now + rx;
                lsu.push((n.addr, n.rxmt.values().cloned().collect::<Vec<Lsa>>()));
            }
        }
        for r in dbd {
            let i = &self.ifs[&idx];
            let n = &i.nbrs[&r];
            let Some((flags, lsas)) = n.last_dbd.clone() else { continue };
            let (dst, seq, mtu) = (n.addr, n.dd_seq, i.mtu.min(65535) as u16);
            let options = self.area_options(i.area);
            self.send(idx, dst, Body::Dbd(super::packet::Dbd { mtu, options, flags, seq, lsas })).await;
        }
        for r in lsr {
            self.send_lsr(idx, r).await;
        }
        for (dst, v) in lsu {
            self.send_lsus(idx, dst, v).await;
        }
    }

    /// Age LSAs: flood those reaching MaxAge, remove flushed ones nobody needs, refresh ours.
    pub async fn age_tick(&mut self, _env: &ProtoEnv) {
        let now = Instant::now();
        let busy = |e: &Engine, k: &super::lsa::LsaKey| e.ifs.values().any(|i| i.nbrs.values().any(|n| n.rxmt.contains_key(k) || matches!(n.state, NState::Exchange | NState::Loading)));
        let mut scopes: Vec<(u32, Vec<super::lsa::LsaKey>)> = self.areas.iter().map(|(id, a)| (*id, a.db.maxaged(now))).collect();
        scopes.push((u32::MAX, self.ext.maxaged(now)));
        for (area, keys) in scopes {
            for k in keys {
                let db = if area == u32::MAX { &mut self.ext } else { &mut self.areas.get_mut(&area).unwrap().db };
                let e = db.get(&k).unwrap();
                if e.lsa.hdr.age < MAX_AGE {
                    // just reached MaxAge: mark and flood once
                    let mut l = e.lsa.clone();
                    l.hdr.age = MAX_AGE;
                    db.install(l.clone(), now);
                    let fa = if area == u32::MAX { 0 } else { area };
                    self.flood(fa, &l, None).await;
                    self.schedule_spf();
                } else if !busy(self, &k) {
                    let db = if area == u32::MAX { &mut self.ext } else { &mut self.areas.get_mut(&area).unwrap().db };
                    db.remove(&k);
                }
            }
        }
        let mut due = self.ext.refresh_due(self.rid, now);
        for a in self.areas.values() {
            due.extend(a.db.refresh_due(self.rid, now));
        }
        if !due.is_empty() {
            self.refresh_all = true;
            self.schedule_orig();
        }
    }
}
