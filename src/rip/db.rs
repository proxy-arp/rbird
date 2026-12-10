//! RIP route database: per-neighbor routes, best path, timers, local (exported) routes,
//! and the advertisement view per interface (split horizon / poison reverse).

use super::packet::Rte;
use crate::net::Prefix;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq)]
pub struct Learned {
    pub metric: u8,
    pub tag: u16,
    pub next_hop: IpAddr,
    pub ifindex: u32,
    pub ifname: String,
    /// Route times out (becomes unreachable) at this instant
    pub expires: Instant,
    /// Unreachable route is deleted at this instant (garbage collection)
    pub garbage: Option<Instant>,
    pub garbage_time: Duration,
}

#[derive(Clone, Debug, Default)]
pub struct Entry {
    /// keyed by the neighbor (packet source) address
    pub learned: HashMap<IpAddr, Learned>,
    /// route exported to RIP from the table: (metric, tag)
    pub local: Option<(u8, u16)>,
    pub best: Option<IpAddr>,
    /// advertise as unreachable until this instant (withdrawn local route)
    pub tombstone: Option<Instant>,
    /// advertised value changed since the last triggered update
    pub changed: bool,
}

pub struct Db {
    pub nets: BTreeMap<Prefix, Entry>,
    pub infinity: u8,
}

/// What a neighbor advertised: (metric, tag, next hop) of the best route.
fn key(l: &Learned) -> (u8, u16, IpAddr, u32) {
    (l.metric, l.tag, l.next_hop, l.ifindex)
}

impl Db {
    pub fn new(infinity: u8) -> Db {
        Db { nets: BTreeMap::new(), infinity }
    }

    fn adv(&self, e: &Entry) -> Option<(u8, u16)> {
        if let Some(l) = e.local {
            return Some(l);
        }
        e.best.and_then(|b| e.learned.get(&b)).map(|l| (l.metric, l.tag))
    }

    /// Recompute the best route; returns true if it changed (table must be updated).
    /// Lowest metric wins; on a tie the current route is kept (stability), otherwise
    /// the lowest neighbor address (determinism).
    fn recompute(e: &mut Entry, inf: u8) -> bool {
        let old = e.best.and_then(|b| e.learned.get(&b)).map(key);
        let min = e.learned.values().map(|l| l.metric).filter(|m| *m < inf).min();
        e.best = min.and_then(|m| {
            let cur = e.best.filter(|b| e.learned.get(b).is_some_and(|l| l.metric == m));
            cur.or_else(|| e.learned.iter().filter(|(_, l)| l.metric == m).map(|(a, _)| *a).min())
        });
        old != e.best.and_then(|b| e.learned.get(&b)).map(key)
    }

    fn touch(&mut self, net: &Prefix, f: impl FnOnce(&mut Entry)) -> bool {
        let inf = self.infinity;
        let adv_before = self.nets.get(net).and_then(|e| self.adv(e));
        let e = self.nets.entry(*net).or_default();
        f(e);
        let changed = Self::recompute(e, inf);
        let adv_after = self.adv(&self.nets[net]);
        let e = self.nets.get_mut(net).unwrap();
        if adv_after != adv_before {
            e.changed = true;
            if adv_after.is_none() && adv_before.is_some() && e.learned.values().all(|l| l.garbage.is_none()) {
                // nothing left that would advertise infinity: keep a tombstone
                e.tombstone = Some(Instant::now() + Duration::from_secs(120));
            }
        }
        if adv_after.is_some() {
            e.tombstone = None;
        }
        changed
    }

    /// Process one received RTE (metric already includes the interface cost).
    /// Returns true if the best route for `net` changed.
    pub fn learn(&mut self, net: Prefix, from: IpAddr, l: Learned) -> bool {
        let inf = self.infinity;
        if l.metric >= inf {
            let exists = self.nets.get(&net).and_then(|e| e.learned.get(&from)).is_some_and(|o| o.metric < inf);
            if !exists {
                return false;
            }
            let now = Instant::now();
            return self.touch(&net, |e| {
                let o = e.learned.get_mut(&from).unwrap();
                o.metric = inf;
                o.garbage = Some(now + o.garbage_time);
            });
        }
        self.touch(&net, |e| {
            e.learned.insert(from, l);
        })
    }

    /// Set / clear the locally exported route for `net`.
    /// Set the locally exported route of `net`; returns whether one was set before.
    pub fn set_local(&mut self, net: Prefix, v: Option<(u8, u16)>) -> bool {
        let was = self.nets.get(&net).is_some_and(|e| e.local.is_some());
        if v.is_none() && !self.nets.contains_key(&net) {
            return was;
        }
        self.touch(&net, |e| e.local = v);
        self.prune(&net);
        was
    }

    fn prune(&mut self, net: &Prefix) {
        if let Some(e) = self.nets.get(net)
            && e.learned.is_empty()
            && e.local.is_none()
            && e.tombstone.is_none()
        {
            self.nets.remove(net);
        }
    }

    /// Timers: timeout -> unreachable -> deleted. Returns nets whose best route changed.
    pub fn tick(&mut self, now: Instant) -> Vec<Prefix> {
        let inf = self.infinity;
        let mut out = Vec::new();
        let nets: Vec<Prefix> = self.nets.keys().copied().collect();
        for net in nets {
            let e = &self.nets[&net];
            let due = e.learned.values().any(|l| (l.metric < inf && l.expires <= now) || l.garbage.is_some_and(|g| g <= now));
            if due {
                let ch = self.touch(&net, |e| {
                    e.learned.retain(|_, l| l.garbage.is_none_or(|g| g > now));
                    for l in e.learned.values_mut() {
                        if l.metric < inf && l.expires <= now {
                            l.metric = inf;
                            l.garbage = Some(now + l.garbage_time);
                        }
                    }
                });
                if ch {
                    out.push(net);
                }
            }
            if let Some(e) = self.nets.get_mut(&net)
                && e.tombstone.is_some_and(|t| t <= now)
            {
                e.tombstone = None;
            }
            self.prune(&net);
        }
        out
    }

    /// Neighbor/interface went away: expire everything learned via `ifindex` now.
    pub fn flush_iface(&mut self, ifindex: u32) -> Vec<Prefix> {
        let inf = self.infinity;
        let now = Instant::now();
        let nets: Vec<Prefix> = self.nets.iter().filter(|(_, e)| e.learned.values().any(|l| l.ifindex == ifindex && l.metric < inf)).map(|(n, _)| *n).collect();
        let mut out = Vec::new();
        for net in nets {
            if self.touch(&net, |e| {
                for l in e.learned.values_mut().filter(|l| l.ifindex == ifindex) {
                    l.metric = inf;
                    l.garbage = Some(now + l.garbage_time);
                }
            }) {
                out.push(net);
            }
        }
        out
    }

    pub fn best(&self, net: &Prefix) -> Option<&Learned> {
        let e = self.nets.get(net)?;
        e.best.and_then(|b| e.learned.get(&b))
    }

    /// Entries to advertise on interface `ifindex`; `changed_only` for triggered updates.
    pub fn adverts(&self, ifindex: u32, split_horizon: bool, poison_reverse: bool, changed_only: bool) -> Vec<Rte> {
        let inf = self.infinity;
        let mut v = Vec::new();
        for (net, e) in &self.nets {
            if changed_only && !e.changed {
                continue;
            }
            let (metric, tag, via_here) = if let Some((m, t)) = e.local {
                (m, t, false)
            } else if let Some(l) = e.best.and_then(|b| e.learned.get(&b)) {
                (l.metric, l.tag, l.ifindex == ifindex)
            } else if e.learned.values().any(|l| l.garbage.is_some()) || e.tombstone.is_some() {
                (inf, e.learned.values().next().map(|l| l.tag).unwrap_or(0), false)
            } else {
                continue;
            };
            let metric = if via_here && split_horizon {
                if !poison_reverse {
                    continue;
                }
                inf
            } else {
                metric.min(inf)
            };
            v.push(Rte { net: Some(*net), tag, metric, next_hop: None });
        }
        v
    }

    pub fn clear_changed(&mut self) {
        for e in self.nets.values_mut() {
            e.changed = false;
        }
    }

    pub fn any_changed(&self) -> bool {
        self.nets.values().any(|e| e.changed)
    }
}

#[cfg(test)]
#[path = "db_tests.rs"]
mod tests;
