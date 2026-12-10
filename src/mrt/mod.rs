//! MRT routing information export (RFC 6396 TABLE_DUMP_V2, RFC 8050 ADD-PATH).

pub mod bgp4mp;
pub mod proto;

use crate::attrs::{FLAG_OPTIONAL, MP_REACH};
use crate::filter::{Filter, Funcs, Verdict, run_filter};
use crate::msg::update::Ctx;
use crate::msg::update_attrs::{encode_attrs, put_attr};
use crate::net::Afi;
use crate::rib::{Route, Table};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

pub const TABLE_DUMP_V2: u16 = 13;
pub const PEER_INDEX_TABLE: u16 = 1;
pub const RIB_IPV4_UNICAST: u16 = 2;
pub const RIB_IPV6_UNICAST: u16 = 4;
pub const RIB_IPV4_UNICAST_ADDPATH: u16 = 8;
pub const RIB_IPV6_UNICAST_ADDPATH: u16 = 10;

fn unix(t: SystemTime) -> u32 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_secs() as u32).unwrap_or(0)
}

/// Append one MRT record (common header + body).
pub fn record(out: &mut Vec<u8>, ts: u32, typ: u16, sub: u16, body: &[u8]) {
    out.extend_from_slice(&ts.to_be_bytes());
    out.extend_from_slice(&typ.to_be_bytes());
    out.extend_from_slice(&sub.to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
}

/// Peer identity in the PEER_INDEX_TABLE. Index 0 is the local router
/// (non-BGP routes), as BIRD does.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Peer {
    id: u32,
    addr: IpAddr,
    asn: u32,
}

fn peer_of(r: &Route) -> Peer {
    match &r.bgp {
        Some(b) => Peer { id: b.peer_id, addr: b.peer_addr, asn: b.peer_as },
        None => Peer { id: 0, addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED), asn: 0 },
    }
}

fn peer_index_table(router_id: u32, view: &str, peers: &[Peer]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&router_id.to_be_bytes());
    b.extend_from_slice(&(view.len() as u16).to_be_bytes());
    b.extend_from_slice(view.as_bytes());
    b.extend_from_slice(&(peers.len() as u16).to_be_bytes());
    for p in peers {
        // bit 0: IPv6 address, bit 1: 4-byte AS (always used)
        let v6 = p.addr.is_ipv6();
        b.push(if v6 { 0x03 } else { 0x02 });
        b.extend_from_slice(&p.id.to_be_bytes());
        match p.addr {
            IpAddr::V4(a) => b.extend_from_slice(&a.octets()),
            IpAddr::V6(a) => b.extend_from_slice(&a.octets()),
        }
        b.extend_from_slice(&p.asn.to_be_bytes());
    }
    b
}

/// Path attributes for a RIB entry. AS_PATH is always 4-byte (RFC 6396 4.3.4);
/// MP_REACH_NLRI carries only the next hop.
pub fn rib_attrs(r: &Route) -> Vec<u8> {
    let ctx = Ctx { as4: true, ..Default::default() };
    let mut a = (*r.attrs).clone();
    if a.next_hop.is_none() {
        a.next_hop = r.gw;
    }
    let v4_nh = r.net.afi() == Afi::Ipv4 && matches!(a.next_hop, Some(IpAddr::V4(_)));
    let mut out = Vec::new();
    if r.bgp.is_some() || r.attrs.as_path.length() > 0 {
        encode_attrs(&a, &ctx, v4_nh, &mut out);
    } else if let Some(IpAddr::V4(nh)) = a.next_hop.filter(|_| v4_nh) {
        put_attr(&mut out, crate::attrs::FLAG_TRANSITIVE, crate::attrs::NEXT_HOP, &nh.octets());
    }
    if !v4_nh && let Some(IpAddr::V6(nh)) = a.next_hop {
        let mut d = vec![16u8];
        d.extend_from_slice(&nh.octets());
        if let Some(IpAddr::V6(ll)) = a.next_hop_ll {
            d[0] = 32;
            d.extend_from_slice(&ll.octets());
        }
        put_attr(&mut out, FLAG_OPTIONAL, MP_REACH, &d);
    }
    out
}

fn rib_record(seq: u32, r0: &Route, routes: &[(u16, &Route)], addpath: bool) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&seq.to_be_bytes());
    b.push(r0.net.len);
    b.extend_from_slice(&r0.net.addr_bytes()[..r0.net.byte_len()]);
    b.extend_from_slice(&(routes.len() as u16).to_be_bytes());
    for (idx, r) in routes {
        b.extend_from_slice(&idx.to_be_bytes());
        b.extend_from_slice(&unix(r.since).to_be_bytes());
        if addpath {
            b.extend_from_slice(&r.path_id.to_be_bytes());
        }
        let a = rib_attrs(r);
        b.extend_from_slice(&(a.len() as u16).to_be_bytes());
        b.extend_from_slice(&a);
    }
    b
}

/// Result of dumping one table.
pub struct Dump {
    pub data: Vec<u8>,
    pub nets: usize,
    pub routes: usize,
}

/// Dump a whole table: PEER_INDEX_TABLE followed by RIB records in prefix order.
/// Routes with a nonzero path id go into ADD-PATH records unless `always_add_path`
/// is set, in which case every record uses the ADD-PATH subtypes.
pub fn dump_table(t: &Table, name: &str, router_id: u32, filter: &Filter, funcs: &Funcs, always_add_path: bool) -> Dump {
    let ts = unix(SystemTime::now());
    let mut nets: Vec<(crate::net::Prefix, Vec<Route>)> = Vec::new();
    for (net, rs) in t.snapshot() {
        let kept: Vec<Route> = rs
            .into_iter()
            .filter_map(|mut r| (run_filter(filter, &mut r, funcs) == Verdict::Accept).then_some(r))
            .collect();
        if !kept.is_empty() {
            nets.push((net, kept));
        }
    }
    let mut peers: Vec<Peer> = vec![peer_of(&Route::new(crate::net::Prefix::host(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), 0, "", crate::rib::Source::Static))];
    let mut pidx: HashMap<Peer, u16> = HashMap::from([(peers[0], 0)]);
    for (_, rs) in &nets {
        for r in rs {
            let p = peer_of(r);
            if !pidx.contains_key(&p) && peers.len() < u16::MAX as usize {
                pidx.insert(p, peers.len() as u16);
                peers.push(p);
            }
        }
    }
    let mut data = Vec::new();
    record(&mut data, ts, TABLE_DUMP_V2, PEER_INDEX_TABLE, &peer_index_table(router_id, name, &peers));
    let (mut seq, mut routes) = (0u32, 0usize);
    for (net, rs) in &nets {
        let v4 = net.afi() == Afi::Ipv4;
        let entries: Vec<(u16, &Route)> = rs.iter().map(|r| (*pidx.get(&peer_of(r)).unwrap_or(&0), r)).collect();
        routes += entries.len();
        let (ap, plain): (Vec<_>, Vec<_>) = entries.into_iter().partition(|(_, r)| always_add_path || r.path_id != 0);
        for (list, addpath) in [(plain, false), (ap, true)] {
            if list.is_empty() {
                continue;
            }
            let sub = match (v4, addpath) {
                (true, false) => RIB_IPV4_UNICAST,
                (false, false) => RIB_IPV6_UNICAST,
                (true, true) => RIB_IPV4_UNICAST_ADDPATH,
                (false, true) => RIB_IPV6_UNICAST_ADDPATH,
            };
            record(&mut data, ts, TABLE_DUMP_V2, sub, &rib_record(seq, list[0].1, &list, addpath));
            seq += 1;
        }
    }
    Dump { data, nets: nets.len(), routes }
}
