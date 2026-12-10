//! Filter language values.

use crate::attrs::{AsPath, ExtCommunity, LargeCommunity, fmt_community};
use crate::net::{Prefix, ip_to_u128};
use std::cmp::Ordering;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Copy)]
pub enum EnumKind {
    Scope,
    Source,
    Dest,
    Origin,
    NetType,
    Afi,
    Roa,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Void,
    Bool(bool),
    Int(i64),
    Pair(u32),
    Quad(u32),
    Ip(IpAddr),
    Prefix(Prefix),
    Str(String),
    Ec(ExtCommunity),
    Lc(LargeCommunity),
    Path(AsPath),
    Clist(Vec<u32>),
    EcList(Vec<ExtCommunity>),
    LcList(Vec<LargeCommunity>),
    Set(Arc<Set>),
    PathMask(Arc<Vec<MaskItem>>),
    Enum(EnumKind, u32),
}

#[derive(Clone, Debug, PartialEq)]
pub enum MaskItem {
    Asn(u32),
    Range(u32, u32),
    /// `*` any sequence of ASNs
    Star,
    /// `?` exactly one ASN
    Question,
    /// Match any ASN from a set
    Set(Arc<Set>),
}

#[derive(Clone, Debug, PartialEq)]
pub enum SetItem {
    /// Inclusive range of scalar values (Int, Quad, Ip, Ec, single element if lo == hi)
    Range(Value, Value),
    /// (a_lo..a_hi, b_lo..b_hi)
    Pair(u32, u32, u32, u32),
    /// (a, b, c) with ranges
    Lc([(u32, u32); 3]),
    /// Prefix pattern: prefix with allowed length range
    Pfx(Prefix, u8, u8),
    /// `net-`: any prefix that contains `net` (same or shorter length)
    Ancestor(Prefix),
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Set {
    pub items: Vec<SetItem>,
}

impl Set {
    pub fn contains(&self, v: &Value) -> bool {
        self.items.iter().any(|it| match (it, v) {
            (SetItem::Range(lo, hi), v) => {
                matches!(cmp(lo, v), Some(Ordering::Less | Ordering::Equal))
                    && matches!(cmp(v, hi), Some(Ordering::Less | Ordering::Equal))
            }
            (SetItem::Pair(al, ah, bl, bh), Value::Pair(p)) => {
                let (a, b) = (p >> 16, p & 0xFFFF);
                (*al..=*ah).contains(&a) && (*bl..=*bh).contains(&b)
            }
            (SetItem::Lc(r), Value::Lc(l)) => {
                (r[0].0..=r[0].1).contains(&l.0) && (r[1].0..=r[1].1).contains(&l.1) && (r[2].0..=r[2].1).contains(&l.2)
            }
            (SetItem::Pfx(p, lo, hi), Value::Prefix(q)) => p.contains(q) && q.len >= *lo && q.len <= *hi,
            (SetItem::Ancestor(p), Value::Prefix(q)) => q.contains(p),
            _ => false,
        })
    }
}

pub fn cmp(a: &Value, b: &Value) -> Option<Ordering> {
    use Value::*;
    Some(match (a, b) {
        (Int(x), Int(y)) => x.cmp(y),
        (Bool(x), Bool(y)) => x.cmp(y),
        (Pair(x), Pair(y)) | (Quad(x), Quad(y)) => x.cmp(y),
        (Ip(x), Ip(y)) => (x.is_ipv6(), ip_to_u128(x)).cmp(&(y.is_ipv6(), ip_to_u128(y))),
        (Prefix(x), Prefix(y)) => x.cmp(y),
        (Str(x), Str(y)) => x.cmp(y),
        (Ec(x), Ec(y)) => x.cmp(y),
        (Lc(x), Lc(y)) => x.cmp(y),
        (Enum(k1, x), Enum(k2, y)) if k1 == k2 => x.cmp(y),
        (Quad(x), Ip(IpAddr::V4(y))) => x.cmp(&u32::from(*y)),
        (Ip(IpAddr::V4(x)), Quad(y)) => u32::from(*x).cmp(y),
        _ => return None,
    })
}

pub fn equal(a: &Value, b: &Value) -> bool {
    match cmp(a, b) {
        Some(o) => o == Ordering::Equal,
        None => a == b,
    }
}

/// Match an AS path against a BGP path mask.
pub fn path_match(path: &AsPath, mask: &[MaskItem]) -> bool {
    let asns = path.all_asns();
    fn m(a: &[u32], k: &[MaskItem]) -> bool {
        match k.first() {
            None => a.is_empty(),
            Some(MaskItem::Star) => (0..=a.len()).any(|i| m(&a[i..], &k[1..])),
            Some(it) => {
                let Some(&x) = a.first() else { return false };
                let ok = match it {
                    MaskItem::Asn(v) => x == *v,
                    MaskItem::Range(l, h) => x >= *l && x <= *h,
                    MaskItem::Question => true,
                    MaskItem::Set(s) => s.contains(&Value::Int(x as i64)),
                    MaskItem::Star => unreachable!(),
                };
                ok && m(&a[1..], &k[1..])
            }
        }
    }
    m(&asns, mask)
}

pub fn enum_name(k: EnumKind, v: u32) -> String {
    let s = match (k, v) {
        (EnumKind::Roa, 0) => "ROA_UNKNOWN",
        (EnumKind::Roa, 1) => "ROA_VALID",
        (EnumKind::Roa, 2) => "ROA_INVALID",
        (EnumKind::Scope, 0) => "SCOPE_HOST",
        (EnumKind::Scope, 1) => "SCOPE_LINK",
        (EnumKind::Scope, 2) => "SCOPE_SITE",
        (EnumKind::Scope, 3) => "SCOPE_ORGANIZATION",
        (EnumKind::Scope, 4) => "SCOPE_UNIVERSE",
        (EnumKind::Source, 0) => "RTS_DEVICE",
        (EnumKind::Source, 1) => "RTS_STATIC",
        (EnumKind::Source, 2) => "RTS_BGP",
        (EnumKind::Source, 3) => "RTS_INHERIT",
        (EnumKind::Source, 4) => "RTS_PIPE",
        (EnumKind::Source, 5) => "RTS_AGGREGATED",
        (EnumKind::Source, 6) => "RTS_RIP",
        (EnumKind::Source, 7) => "RTS_OSPF",
        (EnumKind::Source, 8) => "RTS_OSPF_IA",
        (EnumKind::Source, 9) => "RTS_OSPF_EXT1",
        (EnumKind::Source, 10) => "RTS_OSPF_EXT2",
        (EnumKind::Source, 11) => "RTS_BABEL",
        (EnumKind::Dest, 0) => "RTD_UNICAST",
        (EnumKind::Dest, 1) => "RTD_BLACKHOLE",
        (EnumKind::Dest, 2) => "RTD_UNREACHABLE",
        (EnumKind::Dest, 3) => "RTD_PROHIBIT",
        (EnumKind::Origin, 0) => "ORIGIN_IGP",
        (EnumKind::Origin, 1) => "ORIGIN_EGP",
        (EnumKind::Origin, 2) => "ORIGIN_INCOMPLETE",
        (EnumKind::NetType, 1) => "NET_IP4",
        (EnumKind::NetType, 2) => "NET_IP6",
        _ => return format!("(enum {v})"),
    };
    s.to_string()
}

/// Named enum constants usable in filters.
pub fn enum_const(name: &str) -> Option<Value> {
    use EnumKind::*;
    match name {
        "RA_PREF_LOW" => return Some(Value::Int(0x18)),
        "RA_PREF_MEDIUM" => return Some(Value::Int(0)),
        "RA_PREF_HIGH" => return Some(Value::Int(0x08)),
        _ => {}
    }
    for k in [Scope, Source, Dest, Origin, NetType, Roa] {
        for v in 0..16 {
            if enum_name(k, v) == name {
                return Some(Value::Enum(k, v));
            }
        }
    }
    None
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use Value::*;
        match self {
            Void => f.write_str("(void)"),
            Bool(b) => f.write_str(if *b { "TRUE" } else { "FALSE" }),
            Int(i) => write!(f, "{i}"),
            Pair(p) => f.write_str(&fmt_community(*p)),
            Quad(q) => f.write_str(&crate::net::fmt_quad(*q)),
            Ip(i) => write!(f, "{i}"),
            Prefix(p) => write!(f, "{p}"),
            Str(s) => f.write_str(s),
            Ec(e) => write!(f, "{e}"),
            Lc(l) => write!(f, "{l}"),
            Path(p) => write!(f, "({p})"),
            Clist(l) => write!(f, "({})", l.iter().map(|c| fmt_community(*c)).collect::<Vec<_>>().join(" ")),
            EcList(l) => write!(f, "({})", l.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(" ")),
            LcList(l) => write!(f, "({})", l.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(" ")),
            Set(s) => write!(f, "[{} items]", s.items.len()),
            PathMask(m) => {
                let parts: Vec<String> = m
                    .iter()
                    .map(|i| match i {
                        MaskItem::Asn(a) => a.to_string(),
                        MaskItem::Range(a, b) => format!("{a}..{b}"),
                        MaskItem::Star => "*".into(),
                        MaskItem::Question => "?".into(),
                        MaskItem::Set(_) => "[set]".into(),
                    })
                    .collect();
                write!(f, "[= {} =]", parts.join(" "))
            }
            Enum(k, v) => f.write_str(&enum_name(*k, *v)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn masks_and_sets() {
        let p = AsPath::from_seq(&[1, 2, 3, 4]);
        let m = |v: Vec<MaskItem>| path_match(&p, &v);
        assert!(m(vec![MaskItem::Star, MaskItem::Asn(4)]));
        assert!(m(vec![MaskItem::Asn(1), MaskItem::Star]));
        assert!(!m(vec![MaskItem::Asn(2), MaskItem::Star]));
        assert!(m(vec![MaskItem::Question, MaskItem::Range(2, 3), MaskItem::Star]));
        let s = Set { items: vec![SetItem::Pfx("10.0.0.0/8".parse().unwrap(), 8, 24)] };
        assert!(s.contains(&Value::Prefix("10.1.0.0/16".parse().unwrap())));
        assert!(!s.contains(&Value::Prefix("10.1.1.0/25".parse().unwrap())));
        let s = Set { items: vec![SetItem::Pair(65000, 65000, 0, 65535)] };
        assert!(s.contains(&Value::Pair((65000 << 16) | 5)));
    }
}
