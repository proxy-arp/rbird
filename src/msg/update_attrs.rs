//! Path attribute encoding/decoding with RFC 7606 error handling.

use super::update::{Ctx, MpReach, MpUnreach, Update, decode_nlri};
use super::ProtoError;
use crate::attrs::*;
use crate::net::Afi;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn put_attr(out: &mut Vec<u8>, mut flags: u8, code: u8, data: &[u8]) {
    if data.len() > 255 {
        flags |= FLAG_EXTLEN;
    } else {
        flags &= !FLAG_EXTLEN;
    }
    out.push(flags);
    out.push(code);
    if flags & FLAG_EXTLEN != 0 {
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    } else {
        out.push(data.len() as u8);
    }
    out.extend_from_slice(data);
}

const OT: u8 = FLAG_OPTIONAL | FLAG_TRANSITIVE;

pub fn encode_attrs(a: &Attrs, ctx: &Ctx, legacy_nh: bool, out: &mut Vec<u8>) {
    put_attr(out, FLAG_TRANSITIVE, ORIGIN, &[a.origin as u8]);
    put_attr(out, FLAG_TRANSITIVE, AS_PATH, &a.as_path.encode(ctx.as4));
    if !ctx.as4 && a.as_path.has_4byte() {
        let mut p = a.as_path.clone();
        p.strip_confed();
        put_attr(out, OT, AS4_PATH, &p.encode(true));
    }
    if legacy_nh && let Some(IpAddr::V4(nh)) = a.next_hop {
        put_attr(out, FLAG_TRANSITIVE, NEXT_HOP, &nh.octets());
    }
    if let Some(m) = a.med {
        put_attr(out, FLAG_OPTIONAL, MED, &m.to_be_bytes());
    }
    if let Some(l) = a.local_pref {
        put_attr(out, FLAG_TRANSITIVE, LOCAL_PREF, &l.to_be_bytes());
    }
    if a.atomic_aggr {
        put_attr(out, FLAG_TRANSITIVE, ATOMIC_AGGR, &[]);
    }
    if let Some((asn, ip)) = a.aggregator {
        let mut d = Vec::new();
        if ctx.as4 {
            d.extend_from_slice(&asn.to_be_bytes());
        } else {
            let a2 = if asn > 0xFFFF { 23456u16 } else { asn as u16 };
            d.extend_from_slice(&a2.to_be_bytes());
        }
        d.extend_from_slice(&ip.octets());
        put_attr(out, OT, AGGREGATOR, &d);
        if !ctx.as4 && asn > 0xFFFF {
            let mut d = asn.to_be_bytes().to_vec();
            d.extend_from_slice(&ip.octets());
            put_attr(out, OT, AS4_AGGREGATOR, &d);
        }
    }
    if !a.communities.is_empty() {
        let d: Vec<u8> = a.communities.iter().flat_map(|c| c.to_be_bytes()).collect();
        put_attr(out, OT, COMMUNITY, &d);
    }
    if let Some(o) = a.originator_id {
        put_attr(out, FLAG_OPTIONAL, ORIGINATOR_ID, &o.to_be_bytes());
    }
    if !a.cluster_list.is_empty() {
        let d: Vec<u8> = a.cluster_list.iter().flat_map(|c| c.to_be_bytes()).collect();
        put_attr(out, FLAG_OPTIONAL, CLUSTER_LIST, &d);
    }
    if !a.ext_communities.is_empty() {
        let d: Vec<u8> = a.ext_communities.iter().flat_map(|c| c.0.to_be_bytes()).collect();
        put_attr(out, OT, EXT_COMMUNITY, &d);
    }
    if !a.large_communities.is_empty() {
        let d: Vec<u8> = a
            .large_communities
            .iter()
            .flat_map(|c| [c.0.to_be_bytes(), c.1.to_be_bytes(), c.2.to_be_bytes()].concat())
            .collect();
        put_attr(out, OT, LARGE_COMMUNITY, &d);
    }
    if let Some(o) = a.otc {
        put_attr(out, OT, OTC, &o.to_be_bytes());
    }
    for r in &a.unknown {
        // Unknown optional transitive: pass on with partial bit set
        put_attr(out, r.flags | FLAG_PARTIAL, r.code, &r.data);
    }
}

fn be32(d: &[u8]) -> u32 {
    u32::from_be_bytes([d[0], d[1], d[2], d[3]])
}

fn parse_nh(d: &[u8]) -> Option<(Option<IpAddr>, Option<IpAddr>)> {
    let v6 = |s: &[u8]| IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(s).unwrap()));
    match d.len() {
        0 => Some((None, None)),
        4 => Some((Some(IpAddr::V4(Ipv4Addr::new(d[0], d[1], d[2], d[3]))), None)),
        16 => Some((Some(v6(d)), None)),
        32 => Some((Some(v6(&d[..16])), Some(v6(&d[16..])))),
        _ => None,
    }
}

pub fn decode_attrs(mut b: &[u8], ctx: &Ctx, u: &mut Update) -> Result<(), ProtoError> {
    let mut a = Attrs::default();
    let mut seen = [false; 256];
    let mut as4_path: Option<AsPath> = None;
    let mut as4_aggr: Option<(u32, Ipv4Addr)> = None;
    let mut have_origin = false;
    let mut have_aspath = false;
    let mut withdraw = false;
    while !b.is_empty() {
        if b.len() < 3 {
            return Err(ProtoError::new(3, 1, "truncated attribute"));
        }
        let flags = b[0];
        let code = b[1];
        let (len, hl) = if flags & FLAG_EXTLEN != 0 {
            if b.len() < 4 {
                return Err(ProtoError::new(3, 1, "truncated attribute"));
            }
            (u16::from_be_bytes([b[2], b[3]]) as usize, 4)
        } else {
            (b[2] as usize, 3)
        };
        if b.len() < hl + len {
            return Err(ProtoError::new(3, 1, "attribute length overflow"));
        }
        let d = &b[hl..hl + len];
        b = &b[hl + len..];
        if seen[code as usize] {
            if code == MP_REACH || code == MP_UNREACH {
                return Err(ProtoError::new(3, 1, "duplicate MP attribute"));
            }
            continue; // RFC 7606: discard duplicates
        }
        seen[code as usize] = true;
        let mut bad = false;
        match code {
            ORIGIN => match (len, d.first().and_then(|&o| Origin::from_u8(o))) {
                (1, Some(o)) => {
                    a.origin = o;
                    have_origin = true
                }
                _ => bad = true,
            },
            AS_PATH => match AsPath::decode(d, ctx.as4) {
                Ok(p) => {
                    a.as_path = p;
                    have_aspath = true
                }
                Err(_) => bad = true,
            },
            NEXT_HOP => {
                if len == 4 {
                    a.next_hop = Some(IpAddr::V4(Ipv4Addr::new(d[0], d[1], d[2], d[3])));
                } else {
                    bad = true
                }
            }
            MED if len == 4 => a.med = Some(be32(d)),
            LOCAL_PREF if len == 4 => a.local_pref = Some(be32(d)),
            ATOMIC_AGGR if len == 0 => a.atomic_aggr = true,
            AGGREGATOR => {
                let w = if ctx.as4 { 4 } else { 2 };
                if len == w + 4 {
                    let asn = if ctx.as4 { be32(d) } else { u16::from_be_bytes([d[0], d[1]]) as u32 };
                    a.aggregator = Some((asn, Ipv4Addr::new(d[w], d[w + 1], d[w + 2], d[w + 3])));
                } // else discard
            }
            COMMUNITY if len % 4 == 0 => {
                a.communities = d.chunks(4).map(be32).collect();
                a.communities.sort();
                a.communities.dedup();
            }
            ORIGINATOR_ID if len == 4 => a.originator_id = Some(be32(d)),
            CLUSTER_LIST if len % 4 == 0 => a.cluster_list = d.chunks(4).map(be32).collect(),
            EXT_COMMUNITY if len % 8 == 0 => {
                a.ext_communities =
                    d.chunks(8).map(|c| ExtCommunity(u64::from_be_bytes(c.try_into().unwrap()))).collect();
                a.ext_communities.sort();
                a.ext_communities.dedup();
            }
            LARGE_COMMUNITY if len % 12 == 0 => {
                a.large_communities =
                    d.chunks(12).map(|c| LargeCommunity(be32(c), be32(&c[4..]), be32(&c[8..]))).collect();
                a.large_communities.sort();
                a.large_communities.dedup();
            }
            OTC if len == 4 => a.otc = Some(be32(d)),
            AS4_PATH if !ctx.as4 => {
                if let Ok(p) = AsPath::decode(d, true) {
                    as4_path = Some(p)
                }
            }
            AS4_AGGREGATOR if !ctx.as4 && len == 8 => {
                as4_aggr = Some((be32(d), Ipv4Addr::new(d[4], d[5], d[6], d[7])))
            }
            MP_REACH => u.mp_reach = Some(decode_mp_reach(d, ctx)?),
            MP_UNREACH => u.mp_unreach = Some(decode_mp_unreach(d, ctx)?),
            MED | LOCAL_PREF | COMMUNITY | ORIGINATOR_ID | CLUSTER_LIST | EXT_COMMUNITY | LARGE_COMMUNITY | OTC => {
                bad = true
            }
            ATOMIC_AGGR | AS4_PATH | AS4_AGGREGATOR => {} // discard
            _ => {
                if flags & FLAG_OPTIONAL == 0 {
                    return Err(ProtoError::new(3, 2, "unrecognized well-known attribute").with_data(vec![code]));
                }
                if flags & FLAG_TRANSITIVE != 0 {
                    a.unknown.push(RawAttr { flags: flags & !FLAG_EXTLEN, code, data: d.to_vec() });
                }
            }
        }
        if bad {
            withdraw = true;
        }
    }
    if let Some(p4) = as4_path {
        a.as_path = a.as_path.merge_as4(&p4);
    }
    if let (Some(ag4), Some((asn, _))) = (as4_aggr, a.aggregator)
        && asn == 23456
    {
        a.aggregator = Some(ag4);
    }
    let reach = !u.nlri.is_empty() || u.mp_reach.as_ref().is_some_and(|r| !r.nlri.is_empty());
    if reach && (!have_origin || !have_aspath || (!u.nlri.is_empty() && a.next_hop.is_none())) {
        withdraw = true; // RFC 7606: missing mandatory -> treat-as-withdraw
    }
    u.treat_as_withdraw = withdraw;
    u.attrs = Some(a);
    Ok(())
}

fn decode_mp_reach(d: &[u8], ctx: &Ctx) -> Result<MpReach, ProtoError> {
    let err = || ProtoError::new(3, 9, "malformed MP_REACH_NLRI");
    if d.len() < 5 {
        return Err(err());
    }
    let afi = Afi::from_code(u16::from_be_bytes([d[0], d[1]])).ok_or_else(err)?;
    let safi = d[2];
    let nl = d[3] as usize;
    if d.len() < 4 + nl + 1 {
        return Err(err());
    }
    let (next_hop, next_hop_ll) = parse_nh(&d[4..4 + nl]).ok_or_else(err)?;
    let nlri = decode_nlri(&d[5 + nl..], afi, ctx.rx(afi))?;
    Ok(MpReach { afi, safi, next_hop, next_hop_ll, nlri })
}

fn decode_mp_unreach(d: &[u8], ctx: &Ctx) -> Result<MpUnreach, ProtoError> {
    let err = || ProtoError::new(3, 9, "malformed MP_UNREACH_NLRI");
    if d.len() < 3 {
        return Err(err());
    }
    let afi = Afi::from_code(u16::from_be_bytes([d[0], d[1]])).ok_or_else(err)?;
    let nlri = decode_nlri(&d[3..], afi, ctx.rx(afi))?;
    Ok(MpUnreach { afi, safi: d[2], nlri })
}
