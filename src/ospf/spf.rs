//! OSPFv2 routing table calculation (RFC 2328 16.1-16.4), pure over the LSDBs.

use super::lsa::{Body, LS_INFINITY, LinkType, MAX_AGE, T_EXTERNAL, T_NETWORK, T_ROUTER, T_SUM_ASBR, T_SUM_NET};
use super::lsdb::Lsdb;
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::cmp::Reverse;
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Nh {
    pub ifindex: u32,
    pub gw: Option<Ipv4Addr>,
}

/// Our interface in an area: index, address and prefix length.
#[derive(Clone, Debug)]
pub struct LocalIf {
    pub ifindex: u32,
    pub addr: Ipv4Addr,
    pub len: u8,
}

pub struct AreaInput<'a> {
    pub id: u32,
    pub db: &'a Lsdb,
    pub ifaces: Vec<LocalIf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RType {
    Intra,
    Inter,
    Ext1,
    Ext2,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Route {
    pub typ: RType,
    pub metric: u32,
    /// type 2 external metric
    pub metric2: Option<u32>,
    pub area: u32,
    pub nhs: Vec<Nh>,
    pub tag: u32,
    /// advertising router (ASBR for externals)
    pub rid: u32,
}

impl Route {
    /// RFC 2328 16.4 preference: intra < inter < E1 < E2; then metrics.
    fn better(&self, o: &Route) -> bool {
        (self.typ, self.metric2.unwrap_or(0), self.metric) < (o.typ, o.metric2.unwrap_or(0), o.metric)
    }
    fn same(&self, o: &Route) -> bool {
        (self.typ, self.metric2, self.metric) == (o.typ, o.metric2, o.metric)
    }
}

/// A reachable router in an area (for ABR / ASBR lookups).
#[derive(Clone, Debug)]
pub struct RtrRoute {
    pub dist: u32,
    pub nhs: Vec<Nh>,
    pub flags: u8,
}

pub type Table = BTreeMap<(u32, u8), Route>;

fn mask_len(m: u32) -> u8 {
    m.leading_ones() as u8
}

fn merge(t: &mut Table, key: (u32, u8), r: Route, ecmp: usize) {
    match t.get_mut(&key) {
        Some(old) if r.better(old) => *old = r,
        Some(old) if r.same(old) => {
            for n in r.nhs {
                if !old.nhs.contains(&n) && old.nhs.len() < ecmp {
                    old.nhs.push(n);
                }
            }
            old.nhs.sort();
        }
        Some(_) => {}
        None => {
            t.insert(key, r);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum V {
    R(u32),
    N(u32),
}

/// Intra-area SPF for one area. Returns routers reached and intra-area networks.
pub fn spf_area(me: u32, a: &AreaInput, ecmp: usize) -> (HashMap<u32, RtrRoute>, Table) {
    let alive = |e: &&super::lsdb::Entry| e.lsa.hdr.age < MAX_AGE;
    let rlsa: HashMap<u32, (u8, &Vec<super::lsa::RtLink>)> = a
        .db
        .iter_type(T_ROUTER)
        .filter(alive)
        .filter_map(|e| match &e.lsa.body {
            Body::Router { flags, links } => Some((e.lsa.hdr.key.adv, (*flags, links))),
            _ => None,
        })
        .collect();
    let nlsa: HashMap<u32, (u32, &Vec<u32>)> = a
        .db
        .iter_type(T_NETWORK)
        .filter(alive)
        .filter_map(|e| match &e.lsa.body {
            Body::Network { mask, routers } => Some((e.lsa.hdr.key.id, (*mask, routers))),
            _ => None,
        })
        .collect();
    let mut dist: HashMap<V, (u32, Vec<Nh>)> = HashMap::new();
    let mut done: HashMap<V, (u32, Vec<Nh>)> = HashMap::new();
    let mut heap = BinaryHeap::new();
    dist.insert(V::R(me), (0, vec![]));
    heap.push(Reverse((0u32, V::R(me))));
    let if_by_addr = |x: u32| a.ifaces.iter().find(|i| u32::from(i.addr) == x);
    let if_in_net = |net: u32, mask: u32| a.ifaces.iter().find(|i| u32::from(i.addr) & mask == net & mask);
    while let Some(Reverse((d, v))) = heap.pop() {
        if done.contains_key(&v) || dist.get(&v).is_none_or(|x| x.0 != d) {
            continue;
        }
        let (_, vnh) = dist[&v].clone();
        done.insert(v, (d, vnh.clone()));
        // candidate edges (w, cost, next hops)
        let mut edges: Vec<(V, u32, Vec<Nh>)> = vec![];
        match v {
            V::R(r) => {
                let Some((_, links)) = rlsa.get(&r) else { continue };
                for l in links.iter() {
                    match l.typ {
                        LinkType::PtP => {
                            let Some((_, wl)) = rlsa.get(&l.id) else { continue };
                            let Some(back) = wl.iter().find(|x| x.typ == LinkType::PtP && x.id == r) else { continue };
                            let nh = if r == me {
                                match if_by_addr(l.data).or_else(|| a.ifaces.iter().find(|i| i.ifindex == l.data)) {
                                    Some(i) => vec![Nh { ifindex: i.ifindex, gw: Some(Ipv4Addr::from(back.data)) }],
                                    None => continue,
                                }
                            } else {
                                vnh.clone()
                            };
                            edges.push((V::R(l.id), l.metric as u32, nh));
                        }
                        LinkType::Transit => {
                            let Some((mask, routers)) = nlsa.get(&l.id) else { continue };
                            if !routers.contains(&r) {
                                continue;
                            }
                            let nh = if r == me {
                                match if_in_net(l.id, *mask) {
                                    Some(i) => vec![Nh { ifindex: i.ifindex, gw: None }],
                                    None => continue,
                                }
                            } else {
                                vnh.clone()
                            };
                            edges.push((V::N(l.id), l.metric as u32, nh));
                        }
                        _ => {}
                    }
                }
            }
            V::N(n) => {
                let Some((_, routers)) = nlsa.get(&n) else { continue };
                // network directly attached to the root: next hop is the router's address on it
                let direct = vnh.iter().all(|h| h.gw.is_none()) && !vnh.is_empty();
                for w in routers.iter() {
                    let Some((_, wl)) = rlsa.get(w) else { continue };
                    let Some(back) = wl.iter().find(|x| x.typ == LinkType::Transit && x.id == n) else { continue };
                    let nh = if direct { vnh.iter().map(|h| Nh { ifindex: h.ifindex, gw: Some(Ipv4Addr::from(back.data)) }).collect() } else { vnh.clone() };
                    edges.push((V::R(*w), 0, nh));
                }
            }
        }
        for (w, c, nh) in edges {
            if done.contains_key(&w) {
                continue;
            }
            let nd = d.saturating_add(c);
            match dist.get_mut(&w) {
                Some(x) if nd > x.0 => {}
                Some(x) if nd == x.0 => {
                    for h in nh {
                        if !x.1.contains(&h) && x.1.len() < ecmp {
                            x.1.push(h);
                        }
                    }
                }
                _ => {
                    dist.insert(w, (nd, nh));
                    heap.push(Reverse((nd, w)));
                }
            }
        }
    }
    let mut routers = HashMap::new();
    let mut nets = Table::new();
    for (v, (d, nhs)) in &done {
        match v {
            V::R(r) => {
                let (flags, links) = rlsa[r];
                if *r != me {
                    routers.insert(*r, RtrRoute { dist: *d, nhs: nhs.clone(), flags });
                }
                // stage 2: stub networks (16.1 second stage)
                for l in links.iter().filter(|l| l.typ == LinkType::Stub) {
                    let nh = if *r == me {
                        match if_in_net(l.id, l.data) {
                            Some(i) => vec![Nh { ifindex: i.ifindex, gw: None }],
                            None => continue,
                        }
                    } else {
                        nhs.clone()
                    };
                    let rt = Route { typ: RType::Intra, metric: d + l.metric as u32, metric2: None, area: a.id, nhs: nh, tag: 0, rid: *r };
                    merge(&mut nets, (l.id & l.data, mask_len(l.data)), rt, ecmp);
                }
            }
            V::N(n) => {
                let (mask, _) = nlsa[n];
                let rt = Route { typ: RType::Intra, metric: *d, metric2: None, area: a.id, nhs: nhs.clone(), tag: 0, rid: 0 };
                merge(&mut nets, (n & mask, mask_len(mask)), rt, ecmp);
            }
        }
    }
    (routers, nets)
}

/// Full calculation: intra-area per area, inter-area (16.2) and external (16.4) routes.
/// `abr`: we are attached to several areas including the backbone.
pub fn calculate(me: u32, areas: &[AreaInput], ext_db: &Lsdb, ecmp: usize) -> (Table, HashMap<(u32, u32), RtrRoute>) {
    let mut table = Table::new();
    let mut rtrs: HashMap<(u32, u32), RtrRoute> = HashMap::new();
    for a in areas {
        let (r, n) = spf_area(me, a, ecmp);
        for (k, v) in r {
            rtrs.insert((a.id, k), v);
        }
        for (k, v) in n {
            merge(&mut table, k, v, ecmp);
        }
    }
    let abr = areas.len() > 1 && areas.iter().any(|a| a.id == 0);
    // inter-area routes: ABRs only look at backbone summaries
    let mut asbr: HashMap<u32, RtrRoute> = rtrs.iter().filter(|(_, v)| v.flags & 2 != 0).map(|((_, r), v)| (*r, v.clone())).collect();
    for a in areas.iter().filter(|a| !abr || a.id == 0) {
        for e in a.db.iter_type(T_SUM_NET).chain(a.db.iter_type(T_SUM_ASBR)) {
            let h = &e.lsa.hdr;
            let Body::Summary { mask, metric } = e.lsa.body else { continue };
            if h.age >= MAX_AGE || metric >= LS_INFINITY || h.key.adv == me {
                continue;
            }
            let Some(br) = rtrs.get(&(a.id, h.key.adv)) else { continue };
            let cost = br.dist + metric;
            if h.key.typ == T_SUM_NET {
                let key = (h.key.id & mask, mask_len(mask));
                if table.get(&key).is_some_and(|r| r.typ == RType::Intra) {
                    continue;
                }
                merge(&mut table, key, Route { typ: RType::Inter, metric: cost, metric2: None, area: a.id, nhs: br.nhs.clone(), tag: 0, rid: h.key.adv }, ecmp);
            } else if asbr.get(&h.key.id).is_none_or(|x| x.dist > cost) {
                asbr.insert(h.key.id, RtrRoute { dist: cost, nhs: br.nhs.clone(), flags: 2 });
            }
        }
    }
    // AS-external routes
    let mut ext = Table::new();
    {
        for e in ext_db.iter_type(T_EXTERNAL) {
            let h = &e.lsa.hdr;
            if h.age >= MAX_AGE || h.key.adv == me {
                continue;
            }
            let Body::External { mask, e2, metric, fwd, tag } = e.lsa.body else { continue };
            if metric >= LS_INFINITY {
                continue;
            }
            let Some(ar) = asbr.get(&h.key.adv) else { continue };
            let (base, nhs) = if fwd.is_unspecified() {
                (ar.dist, ar.nhs.clone())
            } else {
                match lookup(&table, u32::from(fwd)) {
                    Some(r) if r.typ <= RType::Inter => {
                        // a directly connected forwarding address is itself the gateway
                        let nhs = r.nhs.iter().map(|n| Nh { ifindex: n.ifindex, gw: n.gw.or(Some(fwd)) }).collect();
                        (r.metric, nhs)
                    }
                    _ => continue,
                }
            };
            let rt = if e2 {
                Route { typ: RType::Ext2, metric: base, metric2: Some(metric), area: 0, nhs, tag, rid: h.key.adv }
            } else {
                Route { typ: RType::Ext1, metric: base + metric, metric2: None, area: 0, nhs, tag, rid: h.key.adv }
            };
            merge(&mut ext, (h.key.id & mask, mask_len(mask)), rt, ecmp);
        }
    }
    for (k, r) in ext {
        merge(&mut table, k, r, ecmp);
    }
    (table, rtrs)
}

/// Longest-prefix match in an OSPF table.
pub fn lookup(t: &Table, a: u32) -> Option<&Route> {
    (0..=32u8).rev().find_map(|l| {
        let m = if l == 0 { 0 } else { u32::MAX << (32 - l) };
        t.get(&(a & m, l))
    })
}
