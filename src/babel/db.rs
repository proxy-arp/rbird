//! Babel route database: routes per neighbor, feasibility distances, route selection (RFC 8966 3.5-3.6).

use super::packet::{INFINITY, seqno_lt};
use crate::net::Prefix;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

/// (ifindex, neighbor link-local address)
pub type NKey = (u32, Ipv6Addr);

/// Source entries (feasibility distances) live this long after the last update.
const SOURCE_GC: Duration = Duration::from_secs(180);

#[derive(Clone, Debug, PartialEq)]
pub struct BRoute {
    pub from: NKey,
    pub router_id: u64,
    pub seqno: u16,
    /// metric advertised by the neighbor
    pub metric: u16,
    pub next_hop: IpAddr,
    pub expires: Instant,
    pub feasible: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Entry {
    pub routes: Vec<BRoute>,
    pub selected: Option<NKey>,
    /// our own route from the table (metric)
    pub local: Option<u16>,
    /// what we advertise: (router id, seqno, metric)
    pub adv: Option<(u64, u16, u16)>,
    pub changed: bool,
}

#[derive(Clone, Debug)]
pub struct Source {
    pub seqno: u16,
    pub metric: u16,
    pub expires: Instant,
}

pub struct Db {
    pub router_id: u64,
    pub seqno: u16,
    pub entries: HashMap<Prefix, Entry>,
    pub sources: HashMap<(Prefix, u64), Source>,
}

/// Result of processing an update.
#[derive(Debug, PartialEq)]
pub enum Learn {
    Ignored,
    Changed,
    /// unfeasible update for an unselected route: ask the source for a new seqno
    Unfeasible { router_id: u64, seqno: u16 },
}

pub fn add_metric(a: u16, b: u16) -> u16 {
    if a == INFINITY || b == INFINITY { INFINITY } else { (a as u32 + b as u32).min(INFINITY as u32 - 1) as u16 }
}

impl Db {
    pub fn new(router_id: u64) -> Db {
        Db { router_id, seqno: 1, entries: HashMap::new(), sources: HashMap::new() }
    }

    /// RFC 8966 3.5.1 feasibility condition.
    pub fn feasible(&self, p: &Prefix, rid: u64, seqno: u16, metric: u16) -> bool {
        if metric == INFINITY {
            return true;
        }
        match self.sources.get(&(*p, rid)) {
            None => true,
            Some(s) => seqno_lt(s.seqno, seqno) || (seqno == s.seqno && metric < s.metric),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn learn(&mut self, p: Prefix, from: NKey, rid: u64, seqno: u16, metric: u16, next_hop: IpAddr, hold: Duration, now: Instant) -> Learn {
        let feasible = self.feasible(&p, rid, seqno, metric);
        let e = self.entries.entry(p).or_default();
        let pos = e.routes.iter().position(|r| r.from == from);
        if metric == INFINITY {
            return match pos {
                Some(i) => {
                    e.routes.remove(i);
                    Learn::Changed
                }
                None => Learn::Ignored,
            };
        }
        let r = BRoute { from, router_id: rid, seqno, metric, next_hop, expires: now + hold, feasible };
        match pos {
            Some(i) => {
                let old = std::mem::replace(&mut e.routes[i], r);
                let changed = old.metric != metric || old.seqno != seqno || old.router_id != rid || old.feasible != feasible || old.next_hop != next_hop;
                match (changed, feasible) {
                    (false, _) => Learn::Ignored,
                    (true, true) => Learn::Changed,
                    (true, false) => Learn::Unfeasible { router_id: rid, seqno: seqno.wrapping_add(1) },
                }
            }
            None if !feasible => Learn::Unfeasible { router_id: rid, seqno: seqno.wrapping_add(1) },
            None => {
                e.routes.push(r);
                Learn::Changed
            }
        }
    }

    /// Wildcard retraction from a neighbor.
    pub fn retract_neighbor(&mut self, from: NKey) -> Vec<Prefix> {
        let mut out = vec![];
        for (p, e) in self.entries.iter_mut() {
            let n = e.routes.len();
            e.routes.retain(|r| r.from != from);
            if e.routes.len() != n {
                out.push(*p);
            }
        }
        out
    }

    /// Set the locally exported metric of `p`; returns the previous one.
    pub fn set_local(&mut self, p: Prefix, metric: Option<u16>) -> Option<u16> {
        let e = self.entries.entry(p).or_default();
        let prev = e.local;
        if prev != metric {
            e.local = metric;
            e.changed = true;
        }
        prev
    }

    /// Select the best route of `p` (smallest metric among feasible ones); updates `adv`.
    /// Returns (selected route changed, starvation seqno request).
    pub fn select(&mut self, p: &Prefix, cost: &dyn Fn(NKey) -> u16) -> (bool, Option<(u64, u16)>) {
        let Some(e) = self.entries.get_mut(p) else { return (false, None) };
        let prev_sel = e.selected;
        let prev_route = prev_sel.and_then(|k| e.routes.iter().find(|r| r.from == k)).cloned();
        let best = e
            .routes
            .iter()
            .filter(|r| r.feasible)
            .map(|r| (add_metric(r.metric, cost(r.from)), r))
            .filter(|(m, _)| *m < INFINITY)
            .min_by_key(|(m, _)| *m)
            .map(|(m, r)| (m, r.clone()));
        e.selected = if e.local.is_some() { None } else { best.as_ref().map(|(_, r)| r.from) };
        let adv = match (e.local, &best) {
            (Some(m), _) => Some((self.router_id, self.seqno, m)),
            (None, Some((m, r))) => Some((r.router_id, r.seqno, *m)),
            (None, None) => None,
        };
        if adv != e.adv {
            e.adv = adv;
            e.changed = true;
        }
        let starving = match (&best, prev_route) {
            (None, Some(old)) if e.local.is_none() && !e.routes.is_empty() => Some((old.router_id, old.seqno.wrapping_add(1))),
            _ => None,
        };
        (e.selected != prev_sel || e.changed, starving)
    }

    /// Record that we sent an update: maintain the feasibility distance (RFC 8966 3.7.3).
    pub fn note_sent(&mut self, p: &Prefix, rid: u64, seqno: u16, metric: u16, now: Instant) {
        if metric == INFINITY {
            return;
        }
        let s = self.sources.entry((*p, rid)).or_insert(Source { seqno, metric, expires: now });
        if seqno_lt(s.seqno, seqno) || (s.seqno == seqno && metric < s.metric) {
            s.seqno = seqno;
            s.metric = metric;
        }
        s.expires = now + SOURCE_GC;
    }

    /// Drop expired routes and sources. Returns prefixes that need reselection.
    pub fn expire(&mut self, now: Instant) -> Vec<Prefix> {
        self.sources.retain(|_, s| s.expires > now);
        let mut out = vec![];
        for (p, e) in self.entries.iter_mut() {
            let n = e.routes.len();
            e.routes.retain(|r| r.expires > now);
            if n != e.routes.len() {
                out.push(*p);
            }
        }
        // forget entries with nothing left to advertise or retract
        self.entries.retain(|_, e| !e.routes.is_empty() || e.local.is_some() || e.adv.is_some() || e.changed);
        out
    }

    /// Selected route of `p` with its total metric.
    pub fn best(&self, p: &Prefix, cost: &dyn Fn(NKey) -> u16) -> Option<(BRoute, u16)> {
        let e = self.entries.get(p)?;
        let r = e.routes.iter().find(|r| Some(r.from) == e.selected)?;
        Some((r.clone(), add_metric(r.metric, cost(r.from))))
    }
}
