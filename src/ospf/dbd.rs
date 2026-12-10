//! OSPF database exchange (RFC 2328 10.6-10.9): DBD master/slave negotiation and LS requests.

use super::io::Engine;
use super::lsa::{Lsa, LsaHdr, LsaKey, T_EXTERNAL, T_ROUTER};
use super::lsdb::Entry;
use super::nbr::NState;
use super::packet::{Body, DBD_I, DBD_M, DBD_MS, Dbd};
use crate::proto::ProtoEnv;
use std::cmp::Ordering;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// IP header + OSPF header + room for a cryptographic trailer.
const OVERHEAD: u32 = 20 + 24 + 64;

impl Engine {
    pub fn is_stub_area(&self, area: u32) -> bool {
        self.areas.get(&area).is_some_and(|a| a.conf.stub || a.conf.nssa)
    }

    pub fn lookup(&self, area: u32, k: &LsaKey) -> Option<&Entry> {
        if k.typ == T_EXTERNAL { self.ext.get(k) } else { self.areas.get(&area)?.db.get(k) }
    }

    fn summary_list(&self, area: u32, now: Instant) -> Vec<LsaHdr> {
        let mut v: Vec<LsaHdr> = self.areas.get(&area).map(|a| a.db.lsas.values().map(|e| e.hdr(now)).collect()).unwrap_or_default();
        if !self.is_stub_area(area) {
            v.extend(self.ext.lsas.values().map(|e| e.hdr(now)));
        }
        v
    }

    /// SeqNumberMismatch / BadLSReq: restart the exchange from ExStart.
    pub async fn restart_exchange(&mut self, env: &ProtoEnv, idx: u32, rid: u32, why: &str) {
        let now = Instant::now();
        let i = self.ifs.get_mut(&idx).unwrap();
        let Some(n) = i.nbrs.get_mut(&rid) else { return };
        log::info!("{}: neighbor {} on {}: {why}, restarting exchange", env.conf.name, Ipv4Addr::from(rid), i.name);
        let was_full = n.state == NState::Full;
        n.set_state(NState::ExStart, now);
        n.reset_adjacency();
        n.dd_seq = n.dd_seq.wrapping_add(1);
        n.master = true;
        if was_full {
            self.schedule_orig();
        }
        self.send_dbd_init(idx, rid).await;
    }

    pub async fn rx_dbd(&mut self, env: &ProtoEnv, idx: u32, rid: u32, d: Dbd) {
        let now = Instant::now();
        let mtu = self.ifs[&idx].mtu;
        if d.mtu as u32 > mtu {
            log::warn!("{}: neighbor {} on {} has MTU {} > ours {mtu}", env.conf.name, Ipv4Addr::from(rid), self.ifs[&idx].name, d.mtu);
            return;
        }
        let state = self.ifs[&idx].nbrs[&rid].state;
        if state == NState::Init {
            let n = self.ifs.get_mut(&idx).unwrap().nbrs.get_mut(&rid).unwrap();
            n.set_state(NState::TwoWay, now);
            self.eval_adjacencies(env, idx).await;
        }
        let area = self.ifs[&idx].area;
        let me = self.rid;
        let i = self.ifs.get_mut(&idx).unwrap();
        let n = i.nbrs.get_mut(&rid).unwrap();
        let dup = n.last_rx == Some((d.flags, d.seq, d.options));
        match n.state {
            NState::Down | NState::Init | NState::TwoWay => return,
            NState::ExStart => {
                let all = DBD_I | DBD_M | DBD_MS;
                if d.flags & all == all && d.lsas.is_empty() && rid > me {
                    n.master = false;
                    n.dd_seq = d.seq;
                } else if d.flags & (DBD_I | DBD_MS) == 0 && d.seq == n.dd_seq && rid < me {
                    n.master = true;
                } else {
                    return;
                }
                n.options = d.options;
                n.set_state(NState::Exchange, now);
                n.last_rx = Some((d.flags, d.seq, d.options));
                let s = self.summary_list(area, now);
                let i = self.ifs.get_mut(&idx).unwrap();
                let n = i.nbrs.get_mut(&rid).unwrap();
                n.summary = s;
                log::info!("{}: neighbor {} on {}: Exchange ({})", env.conf.name, Ipv4Addr::from(rid), i.name, if n.master { "master" } else { "slave" });
                if n.master {
                    // the slave's first DBD may already carry headers
                    if !self.process_headers(idx, rid, &d.lsas, now) {
                        return self.restart_exchange(env, idx, rid, "bad LSA type in DBD").await;
                    }
                    let n = self.ifs.get_mut(&idx).unwrap().nbrs.get_mut(&rid).unwrap();
                    n.dd_seq = n.dd_seq.wrapping_add(1);
                }
                self.send_next_dbd(env, idx, rid, d.flags & DBD_M != 0).await;
            }
            NState::Exchange => {
                if dup {
                    if !n.master {
                        self.resend_dbd(idx, rid).await;
                    }
                    return;
                }
                let sender_ms = d.flags & DBD_MS != 0;
                let bad = sender_ms == n.master || d.flags & DBD_I != 0 || d.options != n.options || if n.master { d.seq != n.dd_seq } else { d.seq != n.dd_seq.wrapping_add(1) };
                if bad {
                    return self.restart_exchange(env, idx, rid, "DBD sequence mismatch").await;
                }
                n.last_rx = Some((d.flags, d.seq, d.options));
                if n.master {
                    n.dd_seq = n.dd_seq.wrapping_add(1);
                } else {
                    n.dd_seq = d.seq;
                }
                if !self.process_headers(idx, rid, &d.lsas, now) {
                    return self.restart_exchange(env, idx, rid, "bad LSA type in DBD").await;
                }
                self.send_next_dbd(env, idx, rid, d.flags & DBD_M != 0).await;
            }
            NState::Loading | NState::Full => {
                if dup {
                    if !n.master {
                        self.resend_dbd(idx, rid).await;
                    }
                    return;
                }
                self.restart_exchange(env, idx, rid, "unexpected DBD").await;
            }
        }
    }

    /// Add headers of LSAs we lack (or have older) to the request list. False on a bad LSA type.
    fn process_headers(&mut self, idx: u32, rid: u32, hdrs: &[LsaHdr], now: Instant) -> bool {
        let area = self.ifs[&idx].area;
        let stub = self.is_stub_area(area);
        let mut want = vec![];
        for h in hdrs {
            if !(T_ROUTER..=T_EXTERNAL).contains(&h.key.typ) || (stub && h.key.typ == T_EXTERNAL) {
                return false;
            }
            let newer = match self.lookup(area, &h.key) {
                None => true,
                Some(e) => h.compare(&e.hdr(now)) == Ordering::Greater,
            };
            if newer {
                want.push(h.clone());
            }
        }
        let n = self.ifs.get_mut(&idx).unwrap().nbrs.get_mut(&rid).unwrap();
        for h in want {
            n.req.insert(h.key, h);
        }
        true
    }

    async fn resend_dbd(&mut self, idx: u32, rid: u32) {
        let opts = self.area_options(self.ifs[&idx].area);
        let i = &self.ifs[&idx];
        let Some(n) = i.nbrs.get(&rid) else { return };
        let Some((flags, lsas)) = n.last_dbd.clone() else { return };
        let (dst, seq, mtu) = (n.addr, n.dd_seq, i.mtu.min(65535) as u16);
        self.send(idx, dst, Body::Dbd(Dbd { mtu, options: opts, flags, seq, lsas })).await;
    }

    /// Send the next DBD of the exchange; detect ExchangeDone.
    async fn send_next_dbd(&mut self, env: &ProtoEnv, idx: u32, rid: u32, peer_more: bool) {
        let now = Instant::now();
        let opts = self.area_options(self.ifs[&idx].area);
        let i = self.ifs.get_mut(&idx).unwrap();
        let (mtu, rxmt) = (i.mtu, i.conf.retransmit);
        let n = i.nbrs.get_mut(&rid).unwrap();
        let we_were_done = n.last_dbd.as_ref().is_some_and(|(f, _)| f & DBD_M == 0 && f & DBD_I == 0);
        if n.master && we_were_done && !peer_more {
            return self.exchange_done(env, idx, rid).await;
        }
        let cap = ((mtu.max(576) - OVERHEAD - 8) / 20) as usize;
        let take = n.summary.len().min(cap);
        let lsas: Vec<LsaHdr> = n.summary.drain(..take).collect();
        let more = !n.summary.is_empty();
        let flags = if more { DBD_M } else { 0 } | if n.master { DBD_MS } else { 0 };
        n.last_dbd = Some((flags, lsas.clone()));
        n.dd_rxmt_at = now + Duration::from_secs(rxmt as u64);
        let (dst, seq) = (n.addr, n.dd_seq);
        let slave_done = !n.master && !more && !peer_more;
        self.send(idx, dst, Body::Dbd(Dbd { mtu: mtu.min(65535) as u16, options: opts, flags, seq, lsas })).await;
        if slave_done {
            self.exchange_done(env, idx, rid).await;
        }
    }

    async fn exchange_done(&mut self, env: &ProtoEnv, idx: u32, rid: u32) {
        let now = Instant::now();
        let i = self.ifs.get_mut(&idx).unwrap();
        let name = i.name.clone();
        let n = i.nbrs.get_mut(&rid).unwrap();
        if n.req.is_empty() {
            n.set_state(NState::Full, now);
            log::info!("{}: neighbor {} on {name}: Full", env.conf.name, Ipv4Addr::from(rid));
            self.schedule_orig();
            self.schedule_spf();
        } else {
            n.set_state(NState::Loading, now);
            self.send_lsr(idx, rid).await;
        }
    }

    pub async fn send_lsr(&mut self, idx: u32, rid: u32) {
        let i = self.ifs.get_mut(&idx).unwrap();
        let (mtu, rxmt) = (i.mtu, i.conf.retransmit);
        let Some(n) = i.nbrs.get_mut(&rid) else { return };
        let cap = ((mtu.max(576) - OVERHEAD) / 12) as usize;
        let keys: Vec<LsaKey> = n.req.keys().take(cap).copied().collect();
        if keys.is_empty() {
            return;
        }
        n.req_at = Instant::now() + Duration::from_secs(rxmt as u64);
        let dst = n.addr;
        self.send(idx, dst, Body::Lsr(keys)).await;
    }

    pub async fn rx_lsr(&mut self, env: &ProtoEnv, idx: u32, rid: u32, keys: Vec<LsaKey>) {
        let now = Instant::now();
        let area = self.ifs[&idx].area;
        let delay = self.ifs[&idx].conf.transmit_delay;
        let mut out = vec![];
        for k in &keys {
            match self.lookup(area, k) {
                Some(e) => {
                    let mut l = e.lsa_now(now);
                    l.hdr.age = (l.hdr.age + delay).min(super::lsa::MAX_AGE);
                    out.push(l);
                }
                None => return self.restart_exchange(env, idx, rid, "bad LS request").await,
            }
        }
        let dst = self.ifs[&idx].nbrs[&rid].addr;
        self.send_lsus(idx, dst, out).await;
    }

    /// Send LSAs in as many LSUs as the MTU requires.
    pub async fn send_lsus(&mut self, idx: u32, dst: Ipv4Addr, lsas: Vec<Lsa>) {
        let max = (self.ifs[&idx].mtu.max(576) - OVERHEAD - 4) as usize;
        let mut cur: Vec<Lsa> = vec![];
        let mut size = 0;
        for l in lsas {
            let len = l.hdr.length as usize;
            if size + len > max && !cur.is_empty() {
                self.send(idx, dst, Body::Lsu(std::mem::take(&mut cur))).await;
                size = 0;
            }
            size += len;
            cur.push(l);
        }
        if !cur.is_empty() {
            self.send(idx, dst, Body::Lsu(cur)).await;
        }
    }
}
