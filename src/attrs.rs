//! BGP path attributes (RFC 4271, 1997, 4360, 8092, 4456, 4760, 6793).

use std::fmt;
use std::net::IpAddr;

pub const ORIGIN: u8 = 1;
pub const AS_PATH: u8 = 2;
pub const NEXT_HOP: u8 = 3;
pub const MED: u8 = 4;
pub const LOCAL_PREF: u8 = 5;
pub const ATOMIC_AGGR: u8 = 6;
pub const AGGREGATOR: u8 = 7;
pub const COMMUNITY: u8 = 8;
pub const ORIGINATOR_ID: u8 = 9;
pub const CLUSTER_LIST: u8 = 10;
pub const MP_REACH: u8 = 14;
pub const MP_UNREACH: u8 = 15;
pub const EXT_COMMUNITY: u8 = 16;
pub const AS4_PATH: u8 = 17;
pub const AS4_AGGREGATOR: u8 = 18;
pub const LARGE_COMMUNITY: u8 = 32;
pub const OTC: u8 = 35;

pub const FLAG_OPTIONAL: u8 = 0x80;
pub const FLAG_TRANSITIVE: u8 = 0x40;
pub const FLAG_PARTIAL: u8 = 0x20;
pub const FLAG_EXTLEN: u8 = 0x10;

// Well-known communities
pub const C_NO_EXPORT: u32 = 0xFFFF_FF01;
pub const C_NO_ADVERTISE: u32 = 0xFFFF_FF02;
pub const C_NO_EXPORT_SUBCONFED: u32 = 0xFFFF_FF03;
pub const C_BLACKHOLE: u32 = 0xFFFF_029A;
pub const C_LLGR_STALE: u32 = 0xFFFF_0006;
pub const C_NO_LLGR: u32 = 0xFFFF_0007;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Origin {
    Igp = 0,
    Egp = 1,
    Incomplete = 2,
}

impl Origin {
    pub fn from_u8(v: u8) -> Option<Origin> {
        match v {
            0 => Some(Origin::Igp),
            1 => Some(Origin::Egp),
            2 => Some(Origin::Incomplete),
            _ => None,
        }
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Origin::Igp => "IGP",
            Origin::Egp => "EGP",
            Origin::Incomplete => "Incomplete",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SegType {
    Set = 1,
    Sequence = 2,
    ConfedSequence = 3,
    ConfedSet = 4,
}

impl SegType {
    pub fn from_u8(v: u8) -> Option<SegType> {
        match v {
            1 => Some(SegType::Set),
            2 => Some(SegType::Sequence),
            3 => Some(SegType::ConfedSequence),
            4 => Some(SegType::ConfedSet),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Segment {
    pub typ: SegType,
    pub asns: Vec<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AsPath {
    pub segs: Vec<Segment>,
}

impl AsPath {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn from_seq(asns: &[u32]) -> Self {
        if asns.is_empty() {
            return Self::default();
        }
        AsPath { segs: vec![Segment { typ: SegType::Sequence, asns: asns.to_vec() }] }
    }
    /// Path length as used by best-path selection (sets count as 1, confed segments as 0).
    pub fn length(&self) -> usize {
        self.segs
            .iter()
            .map(|s| match s.typ {
                SegType::Sequence => s.asns.len(),
                SegType::Set => 1,
                _ => 0,
            })
            .sum()
    }
    pub fn prepend(&mut self, asn: u32) {
        self.prepend_typed(asn, SegType::Sequence);
    }
    pub fn prepend_typed(&mut self, asn: u32, typ: SegType) {
        if let Some(s) = self.segs.first_mut()
            && s.typ == typ
            && s.asns.len() < 255
        {
            s.asns.insert(0, asn);
            return;
        }
        self.segs.insert(0, Segment { typ, asns: vec![asn] });
    }
    pub fn strip_confed(&mut self) {
        self.segs.retain(|s| matches!(s.typ, SegType::Sequence | SegType::Set));
    }
    pub fn first(&self) -> Option<u32> {
        let s = self.segs.first()?;
        if s.typ == SegType::Sequence { s.asns.first().copied() } else { None }
    }
    pub fn first_any(&self) -> Option<u32> {
        self.segs
            .iter()
            .find(|s| matches!(s.typ, SegType::Sequence | SegType::Set))
            .and_then(|s| s.asns.first().copied())
    }
    /// Origin AS (last ASN of the last sequence segment).
    pub fn last(&self) -> Option<u32> {
        let s = self.segs.last()?;
        if s.typ == SegType::Sequence { s.asns.last().copied() } else { None }
    }
    pub fn last_nonaggregated(&self) -> Option<u32> {
        self.segs.iter().rev().find(|s| s.typ == SegType::Sequence).and_then(|s| s.asns.last().copied())
    }
    pub fn contains(&self, asn: u32) -> bool {
        self.segs.iter().any(|s| s.asns.contains(&asn))
    }
    pub fn count(&self, asn: u32) -> usize {
        self.segs.iter().flat_map(|s| s.asns.iter()).filter(|&&a| a == asn).count()
    }
    pub fn all_asns(&self) -> Vec<u32> {
        self.segs.iter().flat_map(|s| s.asns.iter().copied()).collect()
    }
    pub fn delete(&mut self, pred: impl Fn(u32) -> bool) {
        for s in &mut self.segs {
            s.asns.retain(|&a| !pred(a));
        }
        self.segs.retain(|s| !s.asns.is_empty());
    }
    pub fn filter(&mut self, pred: impl Fn(u32) -> bool) {
        self.delete(|a| !pred(a));
    }
    pub fn has_confed(&self) -> bool {
        self.segs.iter().any(|s| matches!(s.typ, SegType::ConfedSequence | SegType::ConfedSet))
    }
    pub fn has_4byte(&self) -> bool {
        self.segs.iter().any(|s| s.asns.iter().any(|&a| a > 0xFFFF))
    }

    pub fn encode(&self, as4: bool) -> Vec<u8> {
        let mut out = Vec::new();
        for s in &self.segs {
            for chunk in s.asns.chunks(255) {
                out.push(s.typ as u8);
                out.push(chunk.len() as u8);
                for &a in chunk {
                    if as4 {
                        out.extend_from_slice(&a.to_be_bytes());
                    } else {
                        let a2 = if a > 0xFFFF { 23456u16 } else { a as u16 };
                        out.extend_from_slice(&a2.to_be_bytes());
                    }
                }
            }
        }
        out
    }

    pub fn decode(mut b: &[u8], as4: bool) -> Result<AsPath, String> {
        let w = if as4 { 4 } else { 2 };
        let mut p = AsPath::new();
        while !b.is_empty() {
            if b.len() < 2 {
                return Err("truncated AS_PATH segment".into());
            }
            let typ = SegType::from_u8(b[0]).ok_or("bad AS_PATH segment type")?;
            let n = b[1] as usize;
            b = &b[2..];
            if n == 0 {
                return Err("empty AS_PATH segment".into());
            }
            if b.len() < n * w {
                return Err("truncated AS_PATH segment".into());
            }
            let mut asns = Vec::with_capacity(n);
            for i in 0..n {
                let c = &b[i * w..];
                asns.push(if as4 {
                    u32::from_be_bytes([c[0], c[1], c[2], c[3]])
                } else {
                    u16::from_be_bytes([c[0], c[1]]) as u32
                });
            }
            b = &b[n * w..];
            p.segs.push(Segment { typ, asns });
        }
        Ok(p)
    }

    /// RFC 6793 section 4.2.3: merge AS_PATH with AS4_PATH.
    pub fn merge_as4(&self, as4: &AsPath) -> AsPath {
        let l2 = self.segs.iter().map(|s| s.asns.len()).sum::<usize>();
        let l4 = as4.segs.iter().map(|s| s.asns.len()).sum::<usize>();
        if l4 > l2 {
            return self.clone();
        }
        let mut keep = l2 - l4;
        let mut out = AsPath::new();
        for s in &self.segs {
            if keep == 0 {
                break;
            }
            let take = s.asns.len().min(keep);
            out.segs.push(Segment { typ: s.typ, asns: s.asns[..take].to_vec() });
            keep -= take;
        }
        for s in &as4.segs {
            match out.segs.last_mut() {
                Some(l) if l.typ == s.typ && l.typ == SegType::Sequence && l.asns.len() + s.asns.len() <= 255 => {
                    l.asns.extend_from_slice(&s.asns)
                }
                _ => out.segs.push(s.clone()),
            }
        }
        out
    }
}

impl fmt::Display for AsPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for s in &self.segs {
            if !first {
                f.write_str(" ")?;
            }
            first = false;
            let list = s.asns.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(" ");
            match s.typ {
                SegType::Sequence => write!(f, "{list}")?,
                SegType::Set => write!(f, "{{{list}}}")?,
                SegType::ConfedSequence => write!(f, "({list})")?,
                SegType::ConfedSet => write!(f, "({{{list}}})")?,
            }
        }
        Ok(())
    }
}

/// Extended community, stored as raw 8 bytes value with helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExtCommunity(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcKind {
    Rt,
    Ro,
    Generic,
    Unknown(u16),
}

impl ExtCommunity {
    /// Build like BIRD's (kind, key, value) syntax.
    pub fn build(kind: EcKind, key: u64, val: u32) -> Result<ExtCommunity, String> {
        let sub: u64 = match kind {
            EcKind::Rt => 0x02,
            EcKind::Ro => 0x03,
            EcKind::Generic => {
                return Ok(ExtCommunity((key << 32) | val as u64));
            }
            EcKind::Unknown(t) => return Ok(ExtCommunity(((t as u64) << 48) | (key << 32) | val as u64)),
        };
        if key <= 0xFFFF {
            // Two-octet AS specific
            Ok(ExtCommunity((sub << 48) | (key << 32) | val as u64))
        } else if key <= 0xFFFF_FFFF {
            if val > 0xFFFF {
                return Err("extended community value too big for 4-byte key".into());
            }
            Ok(ExtCommunity((0x02u64 << 56) | (sub << 48) | (key << 16) | val as u64))
        } else {
            Err("extended community key too big".into())
        }
    }
    pub fn build_ip(kind: EcKind, ip: std::net::Ipv4Addr, val: u16) -> ExtCommunity {
        let sub: u64 = if kind == EcKind::Ro { 0x03 } else { 0x02 };
        ExtCommunity((0x01u64 << 56) | (sub << 48) | ((u32::from(ip) as u64) << 16) | val as u64)
    }
    pub fn type_hi(&self) -> u8 {
        (self.0 >> 56) as u8
    }
    pub fn subtype(&self) -> u8 {
        (self.0 >> 48) as u8
    }
}

impl fmt::Display for ExtCommunity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let t = self.type_hi() & 0x3F;
        let st = self.subtype();
        let kind = match st {
            0x02 => "rt",
            0x03 => "ro",
            _ => "",
        };
        let v = self.0;
        match (t, kind) {
            (0x00, k) if !k.is_empty() => write!(f, "({k}, {}, {})", (v >> 32) & 0xFFFF, v as u32),
            (0x01, k) if !k.is_empty() => {
                write!(f, "({k}, {}, {})", std::net::Ipv4Addr::from((v >> 16) as u32), v as u16)
            }
            (0x02, k) if !k.is_empty() => write!(f, "({k}, {}, {})", (v >> 16) as u32, v as u16),
            _ => write!(f, "(unknown 0x{:x}, 0x{:x}, 0x{:x})", (v >> 48) as u16, (v >> 32) as u16, v as u32),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LargeCommunity(pub u32, pub u32, pub u32);

impl fmt::Display for LargeCommunity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "({}, {}, {})", self.0, self.1, self.2)
    }
}

pub fn fmt_community(c: u32) -> String {
    format!("({}, {})", c >> 16, c & 0xFFFF)
}

/// Unknown/opaque attribute carried through.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RawAttr {
    pub flags: u8,
    pub code: u8,
    pub data: Vec<u8>,
}

/// Full set of BGP path attributes for one route.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Attrs {
    pub origin: Origin,
    pub as_path: AsPath,
    pub next_hop: Option<IpAddr>,
    pub next_hop_ll: Option<IpAddr>,
    pub med: Option<u32>,
    pub local_pref: Option<u32>,
    pub atomic_aggr: bool,
    pub aggregator: Option<(u32, std::net::Ipv4Addr)>,
    pub communities: Vec<u32>,
    pub ext_communities: Vec<ExtCommunity>,
    pub large_communities: Vec<LargeCommunity>,
    pub originator_id: Option<u32>,
    pub cluster_list: Vec<u32>,
    pub otc: Option<u32>,
    pub unknown: Vec<RawAttr>,
    /// Protocol attributes of IGP routes (RIP, OSPF, Babel): (id, value), sorted by id
    pub igp: Vec<(u8, u32)>,
}

/// Ids for `Attrs::igp`.
pub mod igp {
    pub const RIP_METRIC: u8 = 1;
    pub const RIP_TAG: u8 = 2;
    pub const OSPF_METRIC1: u8 = 3;
    pub const OSPF_METRIC2: u8 = 4;
    pub const OSPF_TAG: u8 = 5;
    pub const OSPF_ROUTER_ID: u8 = 6;
    pub const BABEL_METRIC: u8 = 7;
    /// RFC 4191 route preference, BIRD encoding (RA_PREF_LOW 0x18, MEDIUM 0, HIGH 0x08)
    pub const RA_PREFERENCE: u8 = 8;
    pub const RA_LIFETIME: u8 = 9;
}

impl Default for Attrs {
    fn default() -> Self {
        Attrs {
            origin: Origin::Igp,
            as_path: AsPath::new(),
            next_hop: None,
            next_hop_ll: None,
            med: None,
            local_pref: None,
            atomic_aggr: false,
            aggregator: None,
            communities: Vec::new(),
            ext_communities: Vec::new(),
            large_communities: Vec::new(),
            originator_id: None,
            cluster_list: Vec::new(),
            otc: None,
            unknown: Vec::new(),
            igp: Vec::new(),
        }
    }
}

impl Attrs {
    pub fn igp_get(&self, id: u8) -> Option<u32> {
        self.igp.iter().find(|(i, _)| *i == id).map(|x| x.1)
    }
    pub fn igp_set(&mut self, id: u8, v: Option<u32>) {
        self.igp.retain(|(i, _)| *i != id);
        if let Some(v) = v {
            self.igp.push((id, v));
            self.igp.sort_unstable();
        }
    }
    pub fn has_community(&self, c: u32) -> bool {
        self.communities.contains(&c)
    }
    pub fn add_community(&mut self, c: u32) {
        if !self.communities.contains(&c) {
            self.communities.push(c);
            self.communities.sort();
        }
    }
    pub fn add_ext_community(&mut self, c: ExtCommunity) {
        if !self.ext_communities.contains(&c) {
            self.ext_communities.push(c);
            self.ext_communities.sort();
        }
    }
    pub fn add_large_community(&mut self, c: LargeCommunity) {
        if !self.large_communities.contains(&c) {
            self.large_communities.push(c);
            self.large_communities.sort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aspath_roundtrip() {
        let mut p = AsPath::from_seq(&[65001, 70000]);
        p.prepend(65000);
        assert_eq!(p.to_string(), "65000 65001 70000");
        assert_eq!(p.length(), 3);
        let b = p.encode(true);
        assert_eq!(AsPath::decode(&b, true).unwrap(), p);
        let b2 = p.encode(false);
        let p2 = AsPath::decode(&b2, false).unwrap();
        assert_eq!(p2.to_string(), "65000 65001 23456");
        let as4 = AsPath::from_seq(&[65001, 70000]);
        assert_eq!(p2.merge_as4(&as4), p);
    }
    #[test]
    fn ec_fmt() {
        let e = ExtCommunity::build(EcKind::Rt, 65000, 100).unwrap();
        assert_eq!(e.to_string(), "(rt, 65000, 100)");
        let e = ExtCommunity::build(EcKind::Ro, 4200000000, 7).unwrap();
        assert_eq!(e.to_string(), "(ro, 4200000000, 7)");
    }
}
