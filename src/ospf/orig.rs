//! Self-originated LSAs (RFC 2328 12.4): router, network, summary (ABR) and AS-external (ASBR).

use super::iface::{IfState, IfType};
use super::io::Engine;
use super::lsa::{Body, LS_INFINITY, LinkType, Lsa, LsaKey, MAX_AGE, OPT_E, RtLink, T_EXTERNAL, T_NETWORK, T_ROUTER, T_SUM_ASBR, T_SUM_NET};
use super::lsdb::MIN_LS_INTERVAL;
use super::nbr::NState;
use super::spf::RType;
use crate::proto::ProtoEnv;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Instant;

/// Scope id for AS-external LSAs in `last_orig`.
const EXT: u32 = u32::MAX;

fn mask_of(len: u8) -> u32 {
    if len == 0 { 0 } else { u32::MAX << (32 - len) }
}

type Desired = BTreeMap<LsaKey, (u8, Body)>;

impl Engine {
    fn router_lsa(&self, area: u32) -> Body {
        let mut links = vec![];
        let max = if self.conf.stub_router { 0xffff } else { 0 };
        for i in self.ifs.values().filter(|i| i.area == area) {
            let cost = if max > 0 { max } else { i.conf.cost };
            let stub = RtLink { typ: LinkType::Stub, id: i.net(), data: i.mask(), metric: i.conf.cost };
            if i.state == IfState::Loopback {
                links.push(RtLink { typ: LinkType::Stub, id: u32::from(i.addr), data: u32::MAX, metric: 0 });
                continue;
            }
            if i.conf.stub {
                links.push(stub);
                continue;
            }
            match i.typ {
                IfType::PtP | IfType::PtMp => {
                    for n in i.nbrs.values().filter(|n| n.state == NState::Full) {
                        links.push(RtLink { typ: LinkType::PtP, id: n.rid, data: u32::from(i.addr), metric: cost });
                    }
                    if i.typ == IfType::PtMp || i.len == 32 {
                        links.push(RtLink { typ: LinkType::Stub, id: u32::from(i.addr), data: u32::MAX, metric: 0 });
                    } else {
                        links.push(stub);
                    }
                }
                IfType::Broadcast => {
                    let full_dr = i.nbrs.values().any(|n| n.state == NState::Full && (n.addr == i.dr || i.state == IfState::Dr));
                    if i.state != IfState::Waiting && full_dr && i.dr != Ipv4Addr::UNSPECIFIED {
                        links.push(RtLink { typ: LinkType::Transit, id: u32::from(i.dr), data: u32::from(i.addr), metric: cost });
                    } else {
                        links.push(stub);
                    }
                }
            }
        }
        if let Some(a) = self.areas.get(&area) {
            for (p, hidden, cost) in &a.conf.stubnets {
                if let (false, std::net::IpAddr::V4(n)) = (*hidden, p.addr) {
                    links.push(RtLink { typ: LinkType::Stub, id: u32::from(n), data: mask_of(p.len), metric: cost.unwrap_or(10).min(0xffff) as u16 });
                }
            }
        }
        let asbr = !self.exports.is_empty() && !self.is_stub_area(area);
        let flags = if self.is_abr() { 1 } else { 0 } | if asbr { 2 } else { 0 };
        Body::Router { flags, links }
    }

    /// Everything we should currently originate, per area and AS-wide.
    fn desired(&self) -> (BTreeMap<u32, Desired>, Desired) {
        let me = self.rid;
        let abr = self.is_abr();
        let mut per = BTreeMap::new();
        for (&aid, a) in &self.areas {
            if !self.ifs.values().any(|i| i.area == aid) {
                per.insert(aid, Desired::new());
                continue;
            }
            let opt = self.area_options(aid);
            let mut d = Desired::new();
            d.insert(LsaKey { typ: T_ROUTER, id: me, adv: me }, (opt, self.router_lsa(aid)));
            for i in self.ifs.values().filter(|i| i.area == aid && i.state == IfState::Dr) {
                let mut routers: Vec<u32> = i.nbrs.values().filter(|n| n.state == NState::Full).map(|n| n.rid).collect();
                if routers.is_empty() {
                    continue;
                }
                routers.insert(0, me);
                d.insert(LsaKey { typ: T_NETWORK, id: u32::from(i.addr), adv: me }, (opt, Body::Network { mask: i.mask(), routers }));
            }
            if abr {
                let stub = a.conf.stub || a.conf.nssa;
                if stub {
                    let cost = a.conf.default_cost.unwrap_or(1000).min(LS_INFINITY);
                    d.insert(LsaKey { typ: T_SUM_NET, id: 0, adv: me }, (opt, Body::Summary { mask: 0, metric: cost }));
                }
                if !stub || a.conf.summary {
                    for (&(net, len), r) in &self.table {
                        let from_ok = (r.typ == RType::Intra && r.area != aid) || (r.typ == RType::Inter && r.area == 0 && aid != 0);
                        if !from_ok {
                            continue;
                        }
                        // area ranges of the source area aggregate (or hide) covered networks
                        let range = self.areas.get(&r.area).and_then(|sa| {
                            sa.conf.networks.iter().find(|(p, _)| matches!(p.addr, std::net::IpAddr::V4(x) if p.len <= len && (net & mask_of(p.len)) == u32::from(x)))
                        });
                        let (id, mask, hidden) = match range {
                            Some((p, h)) if r.typ == RType::Intra => (net & mask_of(p.len), mask_of(p.len), *h),
                            _ => (net, mask_of(len), false),
                        };
                        if hidden {
                            continue;
                        }
                        let k = LsaKey { typ: T_SUM_NET, id, adv: me };
                        let metric = r.metric.min(LS_INFINITY);
                        let m = match d.get(&k) {
                            Some((_, Body::Summary { metric: old, .. })) => (*old).max(metric),
                            _ => metric,
                        };
                        d.insert(k, (opt, Body::Summary { mask, metric: m }));
                    }
                    if !stub {
                        for &(rarea, rid, dist) in &self.asbrs {
                            if rarea != aid && rid != me {
                                d.insert(LsaKey { typ: T_SUM_ASBR, id: rid, adv: me }, (opt, Body::Summary { mask: 0, metric: dist.min(LS_INFINITY) }));
                            }
                        }
                    }
                }
            }
            per.insert(aid, d);
        }
        let mut ext = Desired::new();
        if self.areas.values().any(|a| !(a.conf.stub || a.conf.nssa)) {
            for (&(net, len), &(e2, metric, tag)) in &self.exports {
                ext.insert(LsaKey { typ: T_EXTERNAL, id: net, adv: me }, (OPT_E, Body::External { mask: mask_of(len), e2, metric, fwd: Ipv4Addr::UNSPECIFIED, tag }));
            }
        }
        (per, ext)
    }

    /// Bring the database in line with what we should originate.
    pub async fn originate(&mut self, _env: &ProtoEnv) {
        let now = Instant::now();
        let force = std::mem::take(&mut self.refresh_all);
        let (per, ext) = self.desired();
        let mut scopes: Vec<(u32, Desired)> = per.into_iter().collect();
        scopes.push((EXT, ext));
        for (scope, want) in scopes {
            // flush what we no longer originate
            let db = if scope == EXT { &self.ext } else { &self.areas[&scope].db };
            let stale: Vec<Lsa> = db.lsas.values().filter(|e| self.is_self(&e.lsa.hdr) && !want.contains_key(&e.lsa.hdr.key) && e.age(now) < MAX_AGE).map(|e| e.lsa.clone()).collect();
            for mut l in stale {
                l.hdr.age = MAX_AGE;
                self.install(if scope == EXT { 0 } else { scope }, l.clone(), now);
                self.flood(if scope == EXT { 0 } else { scope }, &l, None).await;
            }
            for (key, (opt, body)) in want {
                let db = if scope == EXT { &self.ext } else { &self.areas[&scope].db };
                let cur = db.get(&key);
                let refresh = cur.is_some_and(|e| e.age(now) >= super::lsa::LS_REFRESH_TIME || e.age(now) >= MAX_AGE);
                if !force && !refresh && cur.is_some_and(|e| e.lsa.body == body && e.lsa.hdr.options == opt) {
                    continue;
                }
                if let Some(t) = self.last_orig.get(&(scope, key)) {
                    if now.duration_since(*t) < MIN_LS_INTERVAL {
                        let at = *t + MIN_LS_INTERVAL;
                        self.orig_at = Some(self.orig_at.map_or(at, |x| x.min(at)));
                        if force {
                            self.refresh_all = true;
                        }
                        continue;
                    }
                }
                let Some(seq) = db.next_seq(&key) else {
                    // sequence wrap: flush the old instance first, originate after it is gone
                    let mut l = cur.unwrap().lsa.clone();
                    l.hdr.age = MAX_AGE;
                    self.install(if scope == EXT { 0 } else { scope }, l.clone(), now);
                    self.flood(if scope == EXT { 0 } else { scope }, &l, None).await;
                    continue;
                };
                let l = Lsa::new(opt, key, seq, body);
                self.last_orig.insert((scope, key), now);
                self.install(if scope == EXT { 0 } else { scope }, l.clone(), now);
                self.flood(if scope == EXT { 0 } else { scope }, &l, None).await;
            }
        }
    }

    /// A neighbor sent a newer instance of one of our LSAs (13.4): adopt its sequence number,
    /// then re-originate or flush on the next origination pass.
    pub async fn got_self_lsa(&mut self, _env: &ProtoEnv, area: u32, l: Lsa, now: Instant) {
        self.install(area, l, now);
        self.last_orig.clear();
        self.refresh_all = true;
        self.orig_at = Some(now);
    }

    /// Flush all self-originated LSAs before going down.
    pub async fn shutdown(&mut self) {
        let now = Instant::now();
        let mut all: Vec<(u32, Lsa)> = self.ext.lsas.values().filter(|e| e.lsa.hdr.key.adv == self.rid).map(|e| (0, e.lsa.clone())).collect();
        for (id, a) in &self.areas {
            all.extend(a.db.lsas.values().filter(|e| self.is_self(&e.lsa.hdr)).map(|e| (*id, e.lsa.clone())));
        }
        for (area, mut l) in all {
            l.hdr.age = MAX_AGE;
            self.install(area, l.clone(), now);
            self.flood(area, &l, None).await;
        }
    }
}
