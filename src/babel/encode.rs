//! Babel packet construction, split into MTU-sized packets (router id / next hop state is per packet).

use super::packet::{MAGIC, VERSION};
use crate::net::Prefix;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub struct Builder {
    max: usize,
    pkts: Vec<Vec<u8>>,
    cur: Vec<u8>,
    rid: Option<u64>,
    nh4: Option<Ipv4Addr>,
}

impl Builder {
    /// `mtu` is the link MTU; IPv6 + UDP headers are subtracted.
    pub fn new(mtu: u32) -> Builder {
        Builder { max: (mtu.max(1280) as usize) - 48, pkts: vec![], cur: vec![], rid: None, nh4: None }
    }

    fn push(&mut self, tlv: &[u8]) {
        if 4 + self.cur.len() + tlv.len() > self.max && !self.cur.is_empty() {
            self.flush();
        }
        self.cur.extend_from_slice(tlv);
    }

    fn flush(&mut self) {
        if self.cur.is_empty() {
            return;
        }
        let mut p = vec![MAGIC, VERSION];
        p.extend_from_slice(&(self.cur.len() as u16).to_be_bytes());
        p.append(&mut self.cur);
        self.pkts.push(p);
        self.rid = None;
        self.nh4 = None;
    }

    pub fn finish(mut self) -> Vec<Vec<u8>> {
        self.flush();
        self.pkts
    }

    pub fn is_empty(&self) -> bool {
        self.pkts.is_empty() && self.cur.is_empty()
    }

    pub fn ack(&mut self, nonce: u16) {
        let mut t = vec![3, 2];
        t.extend_from_slice(&nonce.to_be_bytes());
        self.push(&t);
    }

    pub fn hello(&mut self, unicast: bool, seqno: u16, interval_cs: u16) {
        let mut t = vec![4, 6];
        t.extend_from_slice(&(if unicast { 0x8000u16 } else { 0 }).to_be_bytes());
        t.extend_from_slice(&seqno.to_be_bytes());
        t.extend_from_slice(&interval_cs.to_be_bytes());
        self.push(&t);
    }

    /// IHU for a link-local neighbor (AE 3).
    pub fn ihu(&mut self, rxcost: u16, interval_cs: u16, neigh: Ipv6Addr) {
        let mut t = vec![5, 14, 3, 0];
        t.extend_from_slice(&rxcost.to_be_bytes());
        t.extend_from_slice(&interval_cs.to_be_bytes());
        t.extend_from_slice(&neigh.octets()[8..]);
        self.push(&t);
    }

    /// Update for `prefix` originated by `rid`. IPv4 prefixes use a Next Hop TLV when `nh4` is given,
    /// otherwise v4-via-v6 (AE 4, RFC 9229). Each update stays together with its state TLVs.
    pub fn update(&mut self, prefix: &Prefix, metric: u16, seqno: u16, interval_cs: u16, rid: u64, nh4: Option<Ipv4Addr>) {
        let (ae, bytes) = match prefix.addr {
            IpAddr::V4(a) => (if nh4.is_some() { 1 } else { 4 }, a.octets()[..prefix.len.div_ceil(8) as usize].to_vec()),
            IpAddr::V6(a) => (2, a.octets()[..prefix.len.div_ceil(8) as usize].to_vec()),
        };
        let mut u = vec![8, (10 + bytes.len()) as u8, ae, 0, prefix.len, 0];
        u.extend_from_slice(&interval_cs.to_be_bytes());
        u.extend_from_slice(&seqno.to_be_bytes());
        u.extend_from_slice(&metric.to_be_bytes());
        u.extend_from_slice(&bytes);
        let mut need = u.len();
        let rid_new = self.rid != Some(rid);
        let nh_new = ae == 1 && self.nh4 != nh4;
        need += if rid_new { 12 } else { 0 } + if nh_new { 8 } else { 0 };
        if 4 + self.cur.len() + need > self.max {
            self.flush();
        }
        if self.rid != Some(rid) {
            let mut t = vec![6, 10, 0, 0];
            t.extend_from_slice(&rid.to_be_bytes());
            self.cur.extend_from_slice(&t);
            self.rid = Some(rid);
        }
        if let (1, Some(n)) = (ae, nh4) {
            if self.nh4 != Some(n) {
                self.cur.extend_from_slice(&[7, 6, 1, 0]);
                self.cur.extend_from_slice(&n.octets());
                self.nh4 = Some(n);
            }
        }
        self.cur.extend_from_slice(&u);
    }

    /// Wildcard retraction (AE 0, metric infinity).
    pub fn retract_all(&mut self, interval_cs: u16) {
        let mut t = vec![8, 10, 0, 0, 0, 0];
        t.extend_from_slice(&interval_cs.to_be_bytes());
        t.extend_from_slice(&[0, 0, 0xff, 0xff]);
        self.push(&t);
    }

    pub fn route_req(&mut self, prefix: Option<&Prefix>) {
        match prefix {
            None => self.push(&[9, 2, 0, 0]),
            Some(p) => {
                let (ae, b) = pfx(p);
                let mut t = vec![9, (2 + b.len()) as u8, ae, p.len];
                t.extend_from_slice(&b);
                self.push(&t);
            }
        }
    }

    pub fn seqno_req(&mut self, p: &Prefix, seqno: u16, hop_count: u8, rid: u64) {
        let (ae, b) = pfx(p);
        let mut t = vec![10, (14 + b.len()) as u8, ae, p.len];
        t.extend_from_slice(&seqno.to_be_bytes());
        t.extend_from_slice(&[hop_count, 0]);
        t.extend_from_slice(&rid.to_be_bytes());
        t.extend_from_slice(&b);
        self.push(&t);
    }
}

fn pfx(p: &Prefix) -> (u8, Vec<u8>) {
    let n = p.len.div_ceil(8) as usize;
    match p.addr {
        IpAddr::V4(a) => (1, a.octets()[..n].to_vec()),
        IpAddr::V6(a) => (2, a.octets()[..n].to_vec()),
    }
}
