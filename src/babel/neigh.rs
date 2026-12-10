//! Babel neighbors: Hello history, link cost (RFC 8966 3.4, appendix A).

use super::packet::INFINITY;
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkKind {
    Wired,
    Wireless,
}

#[derive(Clone, Debug)]
pub struct Neigh {
    pub addr: Ipv6Addr,
    /// bit 15 = most recent Hello interval (1 = received)
    pub hist: u16,
    pub last_seqno: Option<u16>,
    pub hello_interval: Duration,
    pub next_expected: Instant,
    /// rxcost the neighbor reported for us in its IHU
    pub txcost: u16,
    pub ihu_expires: Instant,
}

/// Centiseconds from the wire to a Duration (0 = unknown, treated as 4 s).
pub fn cs(v: u16) -> Duration {
    Duration::from_millis(if v == 0 { 4000 } else { v as u64 * 10 })
}

impl Neigh {
    pub fn new(addr: Ipv6Addr, now: Instant) -> Neigh {
        Neigh { addr, hist: 0, last_seqno: None, hello_interval: cs(0), next_expected: now + cs(0) * 3 / 2, txcost: INFINITY, ihu_expires: now }
    }

    /// A multicast Hello with `seqno` arrived (RFC 8966 A.1).
    pub fn hello(&mut self, seqno: u16, interval_cs: u16, now: Instant) {
        let diff = self.last_seqno.map(|l| seqno.wrapping_sub(l));
        self.hist = match diff {
            Some(d) if (1..=16).contains(&d) => (self.hist >> d) | 0x8000,
            _ => 0x8000,
        };
        self.last_seqno = Some(seqno);
        self.hello_interval = cs(interval_cs);
        self.next_expected = now + self.hello_interval * 3 / 2;
    }

    /// Count Hellos that did not arrive in time. Returns false when the neighbor should be dropped.
    pub fn tick(&mut self, now: Instant) -> bool {
        while now >= self.next_expected && self.hist != 0 {
            self.hist >>= 1;
            self.last_seqno = self.last_seqno.map(|s| s.wrapping_add(1));
            self.next_expected += self.hello_interval;
        }
        if now >= self.ihu_expires {
            self.txcost = INFINITY;
        }
        self.hist != 0 || now < self.ihu_expires
    }

    pub fn ihu(&mut self, rxcost: u16, interval_cs: u16, now: Instant) {
        self.txcost = rxcost;
        self.ihu_expires = now + cs(interval_cs) * 7 / 2;
    }

    /// Our cost of receiving from this neighbor, sent in IHUs.
    pub fn rxcost(&self, kind: LinkKind, nominal: u16) -> u16 {
        let n = self.hist.count_ones();
        match kind {
            // 2-out-of-3 (A.2.1)
            LinkKind::Wired if (self.hist & 0xe000).count_ones() >= 2 => nominal,
            LinkKind::Wired => INFINITY,
            // ETX (A.2.2): nominal / fraction of the last 16 Hellos received
            LinkKind::Wireless if n == 0 => INFINITY,
            LinkKind::Wireless => (nominal as u32 * 16 / n).min(INFINITY as u32 - 1) as u16,
        }
    }

    /// Link cost used for route metrics (A.2).
    pub fn cost(&self, kind: LinkKind, nominal: u16) -> u16 {
        let rx = self.rxcost(kind, nominal);
        if rx == INFINITY || self.txcost == INFINITY {
            return INFINITY;
        }
        match kind {
            LinkKind::Wired => self.txcost,
            LinkKind::Wireless => ((self.txcost.max(256) as u32 * rx as u32) >> 8).min(INFINITY as u32 - 1) as u16,
        }
    }
}
