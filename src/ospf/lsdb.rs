//! OSPF link-state database with aging (RFC 2328 12-14).

use super::lsa::{LS_REFRESH_TIME, Lsa, LsaHdr, LsaKey, MAX_AGE, MAX_SEQ};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Minimum time between originations of the same LSA, and between accepting
/// two instances of one from flooding (MinLSInterval / MinLSArrival).
pub const MIN_LS_INTERVAL: Duration = Duration::from_secs(5);
pub const MIN_LS_ARRIVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Debug)]
pub struct Entry {
    pub lsa: Lsa,
    /// time the LSA was installed with `lsa.hdr.age`
    pub installed: Instant,
}

impl Entry {
    pub fn age(&self, now: Instant) -> u16 {
        let a = self.lsa.hdr.age as u64 + now.saturating_duration_since(self.installed).as_secs();
        a.min(MAX_AGE as u64) as u16
    }

    /// Header with the current age (for DBDs, acks and flooding).
    pub fn hdr(&self, now: Instant) -> LsaHdr {
        LsaHdr { age: self.age(now), ..self.lsa.hdr.clone() }
    }

    pub fn lsa_now(&self, now: Instant) -> Lsa {
        Lsa { hdr: self.hdr(now), body: self.lsa.body.clone() }
    }
}

#[derive(Default, Debug)]
pub struct Lsdb {
    pub lsas: BTreeMap<LsaKey, Entry>,
}

impl Lsdb {
    pub fn get(&self, k: &LsaKey) -> Option<&Entry> {
        self.lsas.get(k)
    }

    /// Install an LSA (age taken from its header). Returns true if the content changed in a way
    /// that needs a routing table recalculation (RFC 2328 13.2).
    pub fn install(&mut self, lsa: Lsa, now: Instant) -> bool {
        let changed = match self.lsas.get(&lsa.hdr.key) {
            None => true,
            Some(old) => old.lsa.body != lsa.body || old.lsa.hdr.options != lsa.hdr.options || (old.age(now) == MAX_AGE) != (lsa.hdr.age >= MAX_AGE),
        };
        self.lsas.insert(lsa.hdr.key, Entry { lsa, installed: now });
        changed
    }

    pub fn remove(&mut self, k: &LsaKey) -> Option<Entry> {
        self.lsas.remove(k)
    }

    /// LSAs that reached MaxAge (to be flushed once no neighbor needs them).
    pub fn maxaged(&self, now: Instant) -> Vec<LsaKey> {
        self.lsas.iter().filter(|(_, e)| e.age(now) >= MAX_AGE).map(|(k, _)| *k).collect()
    }

    /// Self-originated LSAs due for refresh (LSRefreshTime).
    pub fn refresh_due(&self, me: u32, now: Instant) -> Vec<LsaKey> {
        self.lsas.iter().filter(|(k, e)| k.adv == me && e.age(now) >= LS_REFRESH_TIME && e.age(now) < MAX_AGE).map(|(k, _)| *k).collect()
    }

    pub fn iter_type(&self, typ: u8) -> impl Iterator<Item = &Entry> {
        self.lsas.range(LsaKey { typ, id: 0, adv: 0 }..=LsaKey { typ, id: u32::MAX, adv: u32::MAX }).map(|(_, e)| e)
    }

    /// Next sequence number for a self-originated LSA; None if the sequence wrapped and the old
    /// instance must be flushed first (RFC 2328 12.1.6).
    pub fn next_seq(&self, k: &LsaKey) -> Option<u32> {
        match self.lsas.get(k) {
            None => Some(super::lsa::INITIAL_SEQ),
            Some(e) if e.lsa.hdr.seq == MAX_SEQ => None,
            Some(e) => Some(e.lsa.hdr.seq.wrapping_add(1)),
        }
    }
}
