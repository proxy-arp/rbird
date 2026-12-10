//! RPKI: ROA tables, origin validation (RFC 6811) and the RTR client protocol.

pub mod rtr;

use crate::net::Prefix;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};
use tokio::sync::watch;

pub const ROA_UNKNOWN: u32 = 0;
pub const ROA_VALID: u32 = 1;
pub const ROA_INVALID: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Roa {
    pub prefix: Prefix,
    pub max_len: u8,
    pub asn: u32,
}

/// One ROA table. Each entry remembers which protocols supplied it.
#[derive(Default)]
pub struct RoaTable {
    by_prefix: HashMap<Prefix, Vec<(u8, u32, usize)>>,
    count: usize,
}

impl RoaTable {
    pub fn add(&mut self, r: Roa, src: usize) {
        let v = self.by_prefix.entry(r.prefix).or_default();
        if !v.contains(&(r.max_len, r.asn, src)) {
            v.push((r.max_len, r.asn, src));
            self.count += 1;
        }
    }
    pub fn remove(&mut self, r: Roa, src: usize) {
        if let Some(v) = self.by_prefix.get_mut(&r.prefix) {
            let before = v.len();
            v.retain(|x| *x != (r.max_len, r.asn, src));
            self.count -= before - v.len();
            if v.is_empty() {
                self.by_prefix.remove(&r.prefix);
            }
        }
    }
    pub fn flush(&mut self, src: usize) {
        for v in self.by_prefix.values_mut() {
            let before = v.len();
            v.retain(|x| x.2 != src);
            self.count -= before - v.len();
        }
        self.by_prefix.retain(|_, v| !v.is_empty());
    }
    pub fn len(&self) -> usize {
        self.count
    }
    /// RFC 6811 origin validation.
    pub fn check(&self, net: &Prefix, origin: u32) -> u32 {
        let mut covered = false;
        for l in (0..=net.len).rev() {
            let p = Prefix::new(net.addr, l);
            if let Some(v) = self.by_prefix.get(&p) {
                covered = true;
                if v.iter().any(|&(max, asn, _)| asn != 0 && asn == origin && net.len <= max) {
                    return ROA_VALID;
                }
            }
        }
        if covered { ROA_INVALID } else { ROA_UNKNOWN }
    }
    pub fn entries(&self) -> Vec<Roa> {
        let mut v: Vec<Roa> = self
            .by_prefix
            .iter()
            .flat_map(|(p, e)| e.iter().map(|&(max_len, asn, _)| Roa { prefix: *p, max_len, asn }))
            .collect();
        v.sort_by(|a, b| (a.prefix, a.max_len, a.asn).cmp(&(b.prefix, b.max_len, b.asn)));
        v.dedup();
        v
    }
}

struct Entry {
    table: Arc<RwLock<RoaTable>>,
    /// bumped on every change; channels using roa_check reload on change
    version: watch::Sender<u64>,
}

fn db() -> &'static RwLock<HashMap<String, Arc<Entry>>> {
    static DB: OnceLock<RwLock<HashMap<String, Arc<Entry>>>> = OnceLock::new();
    DB.get_or_init(Default::default)
}

/// Create the table if it does not exist yet (tables survive reconfiguration).
pub fn ensure(name: &str) {
    let mut d = db().write().unwrap();
    d.entry(name.to_string())
        .or_insert_with(|| Arc::new(Entry { table: Default::default(), version: watch::channel(0).0 }));
}

pub fn names() -> Vec<String> {
    let mut v: Vec<String> = db().read().unwrap().keys().cloned().collect();
    v.sort();
    v
}

fn get(name: &str) -> Option<Arc<Entry>> {
    db().read().unwrap().get(name).cloned()
}

/// Modify a table and notify watchers if `f` returns true (changed).
pub fn modify(name: &str, f: impl FnOnce(&mut RoaTable) -> bool) {
    if let Some(e) = get(name) {
        let changed = f(&mut e.table.write().unwrap());
        if changed {
            e.version.send_modify(|g| *g += 1);
        }
    }
}

pub fn check(name: &str, net: &Prefix, origin: u32) -> Option<u32> {
    get(name).map(|e| e.table.read().unwrap().check(net, origin))
}

pub fn len(name: &str) -> usize {
    get(name).map(|e| e.table.read().unwrap().len()).unwrap_or(0)
}

pub fn entries(name: &str) -> Vec<Roa> {
    get(name).map(|e| e.table.read().unwrap().entries()).unwrap_or_default()
}

pub fn subscribe(name: &str) -> Option<watch::Receiver<u64>> {
    get(name).map(|e| e.version.subscribe())
}

/// Current change generation of a table (0 if unknown).
pub fn generation(name: &str) -> u64 {
    get(name).map(|e| *e.version.borrow()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }
    #[test]
    fn origin_validation() {
        let mut t = RoaTable::default();
        t.add(Roa { prefix: p("10.0.0.0/8"), max_len: 16, asn: 65000 }, 1);
        t.add(Roa { prefix: p("192.0.2.0/24"), max_len: 24, asn: 0 }, 1);
        assert_eq!(t.check(&p("10.1.0.0/16"), 65000), ROA_VALID);
        assert_eq!(t.check(&p("10.1.1.0/24"), 65000), ROA_INVALID); // longer than max length
        assert_eq!(t.check(&p("10.1.0.0/16"), 65001), ROA_INVALID); // wrong origin
        assert_eq!(t.check(&p("172.16.0.0/12"), 65000), ROA_UNKNOWN);
        assert_eq!(t.check(&p("192.0.2.0/24"), 0), ROA_INVALID); // AS0 never validates
        t.remove(Roa { prefix: p("10.0.0.0/8"), max_len: 16, asn: 65000 }, 1);
        assert_eq!(t.check(&p("10.1.0.0/16"), 65000), ROA_UNKNOWN);
        t.flush(1);
        assert_eq!(t.len(), 0);
    }
}
