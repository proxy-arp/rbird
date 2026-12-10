//! Babel packet format (RFC 8966 section 4, RFC 9229 v4-via-v6).

use crate::net::Prefix;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAGIC: u8 = 42;
pub const VERSION: u8 = 2;
pub const INFINITY: u16 = 0xffff;

const T_PAD1: u8 = 0;
const T_ACKREQ: u8 = 2;
const T_ACK: u8 = 3;
const T_HELLO: u8 = 4;
const T_IHU: u8 = 5;
const T_ROUTER_ID: u8 = 6;
const T_NEXT_HOP: u8 = 7;
const T_UPDATE: u8 = 8;
const T_ROUTE_REQ: u8 = 9;
const T_SEQNO_REQ: u8 = 10;

const AE_WILD: u8 = 0;
const AE_V4: u8 = 1;
const AE_V6: u8 = 2;
const AE_LL: u8 = 3;
const AE_V4V6: u8 = 4;

/// A TLV after resolving parser state (router id, next hop, default prefix).
#[derive(Clone, Debug, PartialEq)]
pub enum Tlv {
    AckReq { nonce: u16, interval: u16 },
    Ack { nonce: u16 },
    Hello { unicast: bool, seqno: u16, interval: u16 },
    /// `addr` None = wildcard (AE 0)
    Ihu { rxcost: u16, interval: u16, addr: Option<IpAddr> },
    /// `prefix` None = wildcard retraction; `next_hop` None = use the sender's address
    Update { interval: u16, seqno: u16, metric: u16, prefix: Option<Prefix>, router_id: u64, next_hop: Option<IpAddr> },
    /// `prefix` None = full table request
    RouteReq { prefix: Option<Prefix> },
    SeqnoReq { seqno: u16, hop_count: u8, router_id: u64, prefix: Prefix },
}

/// Seqno comparison modulo 2^16 (RFC 8966 3.2.1): is `a` older than `b`?
pub fn seqno_lt(a: u16, b: u16) -> bool {
    a != b && b.wrapping_sub(a) < 0x8000
}

struct State {
    router_id: Option<u64>,
    nh4: Option<IpAddr>,
    nh6: Option<IpAddr>,
    /// default prefix per AE 1..=3 (for prefix compression)
    def: [[u8; 16]; 4],
}

fn plen_bytes(plen: u8) -> usize {
    plen.div_ceil(8) as usize
}

/// Decode an address of type `ae` (for addresses, not prefixes).
fn addr(ae: u8, b: &[u8]) -> Option<(Option<IpAddr>, usize)> {
    match ae {
        AE_WILD => Some((None, 0)),
        AE_V4 if b.len() >= 4 => Some((Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&b[..4]).ok()?))), 4)),
        AE_V6 if b.len() >= 16 => Some((Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&b[..16]).ok()?))), 16)),
        AE_LL if b.len() >= 8 => {
            let mut o = [0u8; 16];
            o[0] = 0xfe;
            o[1] = 0x80;
            o[8..].copy_from_slice(&b[..8]);
            Some((Some(IpAddr::V6(Ipv6Addr::from(o))), 8))
        }
        _ => None,
    }
}

/// Decode a (possibly compressed) prefix; `omitted` leading bytes come from the default prefix.
fn prefix(st: &State, ae: u8, plen: u8, omitted: u8, b: &[u8]) -> Option<(Prefix, Vec<u8>)> {
    let (max, full) = match ae {
        AE_V4 | AE_V4V6 => (32, 4),
        AE_V6 => (128, 16),
        AE_LL => (64, 8),
        _ => return None,
    };
    if plen > max || omitted as usize > full {
        return None;
    }
    let need = plen_bytes(plen).saturating_sub(omitted as usize);
    if b.len() < need {
        return None;
    }
    let slot = if ae == AE_V4V6 { AE_V4 } else { ae } as usize;
    let mut raw = [0u8; 16];
    raw[..omitted as usize].copy_from_slice(&st.def[slot][..omitted as usize]);
    raw[omitted as usize..omitted as usize + need].copy_from_slice(&b[..need]);
    let ip = match ae {
        AE_V4 | AE_V4V6 => IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3])),
        AE_LL => {
            let mut o = [0u8; 16];
            o[0] = 0xfe;
            o[1] = 0x80;
            o[8..].copy_from_slice(&raw[..8]);
            IpAddr::V6(Ipv6Addr::from(o))
        }
        _ => IpAddr::V6(Ipv6Addr::from(raw)),
    };
    let len = if ae == AE_LL { 64 + plen } else { plen };
    Some((Prefix::new(crate::net::mask_ip(&ip, len), len), raw[..full].to_vec()))
}

/// Sub-TLVs after the fixed part: a mandatory unknown sub-TLV (type >= 128) makes the TLV ignored.
fn subtlvs_ok(mut b: &[u8]) -> bool {
    while !b.is_empty() {
        if b[0] == 0 {
            b = &b[1..];
            continue;
        }
        if b.len() < 2 || b.len() < 2 + b[1] as usize {
            return false;
        }
        if b[0] >= 128 {
            return false;
        }
        b = &b[2 + b[1] as usize..];
    }
    true
}

/// Parse a packet received from `src` (link-local IPv6). Malformed TLVs are skipped.
pub fn parse(data: &[u8], src: IpAddr) -> Option<Vec<Tlv>> {
    if data.len() < 4 || data[0] != MAGIC || data[1] != VERSION {
        return None;
    }
    let blen = u16::from_be_bytes([data[2], data[3]]) as usize;
    let body = data.get(4..4 + blen)?;
    let mut st = State { router_id: None, nh4: None, nh6: Some(src), def: [[0; 16]; 4] };
    let mut out = Vec::new();
    let mut b = body;
    while !b.is_empty() {
        if b[0] == T_PAD1 {
            b = &b[1..];
            continue;
        }
        if b.len() < 2 || b.len() < 2 + b[1] as usize {
            break;
        }
        let (t, v) = (b[0], &b[2..2 + b[1] as usize]);
        b = &b[2 + b[1] as usize..];
        if let Some(x) = parse_tlv(&mut st, t, v) {
            out.push(x);
        }
    }
    Some(out)
}

fn u16_at(v: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([v[i], v[i + 1]])
}

fn parse_tlv(st: &mut State, t: u8, v: &[u8]) -> Option<Tlv> {
    match t {
        T_ACKREQ if v.len() >= 6 => Some(Tlv::AckReq { nonce: u16_at(v, 2), interval: u16_at(v, 4) }),
        T_ACK if v.len() >= 2 => Some(Tlv::Ack { nonce: u16_at(v, 0) }),
        T_HELLO if v.len() >= 6 && subtlvs_ok(&v[6..]) => Some(Tlv::Hello { unicast: u16_at(v, 0) & 0x8000 != 0, seqno: u16_at(v, 2), interval: u16_at(v, 4) }),
        T_IHU if v.len() >= 6 => {
            let (a, n) = addr(v[0], &v[6..])?;
            subtlvs_ok(&v[6 + n..]).then_some(Tlv::Ihu { rxcost: u16_at(v, 2), interval: u16_at(v, 4), addr: a })
        }
        T_ROUTER_ID if v.len() >= 10 => {
            st.router_id = Some(u64::from_be_bytes(v[2..10].try_into().ok()?));
            None
        }
        T_NEXT_HOP if v.len() >= 2 => {
            let (a, _) = addr(v[0], &v[2..])?;
            match a? {
                a @ IpAddr::V4(_) => st.nh4 = Some(a),
                a => st.nh6 = Some(a),
            }
            None
        }
        T_UPDATE if v.len() >= 10 => {
            let (ae, flags, plen, omitted) = (v[0], v[1], v[2], v[3]);
            let (interval, seqno, metric) = (u16_at(v, 4), u16_at(v, 6), u16_at(v, 8));
            if ae == AE_WILD {
                return (metric == INFINITY).then_some(Tlv::Update { interval, seqno, metric, prefix: None, router_id: st.router_id.unwrap_or(0), next_hop: None });
            }
            let (p, raw) = prefix(st, ae, plen, omitted, &v[10..])?;
            let used = plen_bytes(plen) - (omitted as usize).min(plen_bytes(plen));
            if flags & 0x80 != 0 {
                let slot = if ae == AE_V4V6 { AE_V4 } else { ae } as usize;
                st.def[slot][..raw.len()].copy_from_slice(&raw);
            }
            if flags & 0x40 != 0 {
                let o = match p.addr {
                    IpAddr::V6(a) => a.octets(),
                    _ => return None,
                };
                st.router_id = Some(u64::from_be_bytes(o[8..16].try_into().ok()?));
            }
            if !subtlvs_ok(&v[10 + used..]) {
                return None;
            }
            let next_hop = match ae {
                AE_V4 => st.nh4,
                _ => st.nh6,
            };
            if ae == AE_V4 && next_hop.is_none() && metric != INFINITY {
                return None;
            }
            Some(Tlv::Update { interval, seqno, metric, prefix: Some(p), router_id: st.router_id?, next_hop })
        }
        T_ROUTE_REQ if v.len() >= 2 => {
            if v[0] == AE_WILD {
                return Some(Tlv::RouteReq { prefix: None });
            }
            let (p, _) = prefix(&State { def: [[0; 16]; 4], ..*st }, v[0], v[1], 0, &v[2..])?;
            Some(Tlv::RouteReq { prefix: Some(p) })
        }
        T_SEQNO_REQ if v.len() >= 14 => {
            let (p, _) = prefix(&State { def: [[0; 16]; 4], ..*st }, v[0], v[1], 0, &v[14..])?;
            Some(Tlv::SeqnoReq { seqno: u16_at(v, 2), hop_count: v[4], router_id: u64::from_be_bytes(v[6..14].try_into().ok()?), prefix: p })
        }
        _ => None,
    }
}
