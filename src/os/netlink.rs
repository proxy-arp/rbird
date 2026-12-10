//! Minimal rtnetlink client: route add/replace/delete, route/link/address dumps.

use super::kroute::{Iface, KDest, KRoute};
use crate::net::Prefix;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const F_REQUEST: u16 = 1;
const F_ACK: u16 = 4;
const F_DUMP: u16 = 0x300;
const F_REPLACE: u16 = 0x100;
const F_CREATE: u16 = 0x400;
pub const RTPROT_BIRD: u8 = 12;

struct Sock(i32);
impl Drop for Sock {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

fn open() -> io::Result<Sock> {
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Sock(fd))
}

fn attr(buf: &mut Vec<u8>, ty: u16, data: &[u8]) {
    let len = 4 + data.len();
    buf.extend_from_slice(&(len as u16).to_ne_bytes());
    buf.extend_from_slice(&ty.to_ne_bytes());
    buf.extend_from_slice(data);
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

fn ip_bytes(a: &IpAddr) -> Vec<u8> {
    match a {
        IpAddr::V4(v) => v.octets().to_vec(),
        IpAddr::V6(v) => v.octets().to_vec(),
    }
}

fn ip_from(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(b).ok()?))),
        16 => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(b).ok()?))),
        _ => None,
    }
}

/// Send one request and collect reply payloads (type, body) until DONE / ACK.
fn transact(ty: u16, flags: u16, body: &[u8]) -> io::Result<Vec<(u16, Vec<u8>)>> {
    let s = open()?;
    let mut msg = Vec::with_capacity(16 + body.len());
    msg.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
    msg.extend_from_slice(&ty.to_ne_bytes());
    msg.extend_from_slice(&(flags | F_REQUEST).to_ne_bytes());
    msg.extend_from_slice(&1u32.to_ne_bytes()); // seq
    msg.extend_from_slice(&0u32.to_ne_bytes()); // pid
    msg.extend_from_slice(body);
    if unsafe { libc::send(s.0, msg.as_ptr() as *const _, msg.len(), 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = Vec::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let n = unsafe { libc::recv(s.0, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut p = &buf[..n as usize];
        while p.len() >= 16 {
            let len = u32::from_ne_bytes(p[0..4].try_into().unwrap()) as usize;
            let t = u16::from_ne_bytes(p[4..6].try_into().unwrap());
            if len < 16 || len > p.len() {
                return Ok(out);
            }
            let payload = &p[16..len];
            match t {
                NLMSG_DONE => return Ok(out),
                NLMSG_ERROR => {
                    let e = i32::from_ne_bytes(payload[0..4].try_into().unwrap());
                    return if e == 0 { Ok(out) } else { Err(io::Error::from_raw_os_error(-e)) };
                }
                _ => out.push((t, payload.to_vec())),
            }
            p = &p[((len + 3) & !3).min(p.len())..];
        }
    }
}

/// Iterate rtattrs in `b`.
fn attrs(mut b: &[u8]) -> Vec<(u16, &[u8])> {
    let mut v = Vec::new();
    while b.len() >= 4 {
        let len = u16::from_ne_bytes([b[0], b[1]]) as usize;
        let ty = u16::from_ne_bytes([b[2], b[3]]) & 0x3fff;
        if len < 4 || len > b.len() {
            break;
        }
        v.push((ty, &b[4..len]));
        b = &b[((len + 3) & !3).min(b.len())..];
    }
    v
}

fn route_body(r: &KRoute) -> Vec<u8> {
    let fam = if r.net.addr.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 } as u8;
    let ty = match r.dest {
        KDest::Unicast => 1,
        KDest::Blackhole => 6,
        KDest::Unreachable => 7,
        KDest::Prohibit => 8,
    };
    let scope = if r.dest == KDest::Unicast && r.gw.is_none() { 253 } else { 0 };
    let table = r.table.min(255) as u8;
    let mut b = vec![fam, r.net.len, 0, 0, table, RTPROT_BIRD, scope, ty, 0, 0, 0, 0];
    attr(&mut b, 15, &r.table.to_ne_bytes()); // RTA_TABLE
    attr(&mut b, 1, &ip_bytes(&r.net.addr)); // RTA_DST
    if let Some(m) = r.metric {
        attr(&mut b, 6, &m.to_ne_bytes()); // RTA_PRIORITY
    }
    if r.dest == KDest::Unicast {
        if let Some(gw) = &r.gw {
            attr(&mut b, 5, &ip_bytes(gw)); // RTA_GATEWAY
        }
        if let Some(i) = r.ifindex {
            attr(&mut b, 4, &i.to_ne_bytes()); // RTA_OIF
        }
    }
    b
}

pub fn replace(r: &KRoute) -> io::Result<()> {
    transact(RTM_NEWROUTE, F_ACK | F_CREATE | F_REPLACE, &route_body(r)).map(|_| ())
}

pub fn delete(r: &KRoute) -> io::Result<()> {
    match transact(RTM_DELROUTE, F_ACK, &route_body(r)) {
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Ok(()),
        x => x.map(|_| ()),
    }
}

/// Dump routes of one family from `table` (any protocol); returns (route, kernel protocol).
pub fn dump_routes(v6: bool, table: u32) -> io::Result<Vec<(KRoute, u8)>> {
    let fam = if v6 { libc::AF_INET6 } else { libc::AF_INET } as u8;
    let body = [fam, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut out = Vec::new();
    for (t, p) in transact(RTM_GETROUTE, F_DUMP, &body)? {
        if t != RTM_NEWROUTE || p.len() < 12 {
            continue;
        }
        let (dlen, mut tbl, proto, ty) = (p[1], p[4] as u32, p[5], p[7]);
        let (mut dst, mut gw, mut oif, mut metric) = (None, None, None, None);
        for (a, d) in attrs(&p[12..]) {
            match a {
                1 => dst = ip_from(d),
                5 => gw = ip_from(d),
                4 if d.len() == 4 => oif = Some(u32::from_ne_bytes(d.try_into().unwrap())),
                6 if d.len() == 4 => metric = Some(u32::from_ne_bytes(d.try_into().unwrap())),
                15 if d.len() == 4 => tbl = u32::from_ne_bytes(d.try_into().unwrap()),
                _ => {}
            }
        }
        if tbl != table {
            continue;
        }
        let dest = match ty {
            1 => KDest::Unicast,
            6 => KDest::Blackhole,
            7 => KDest::Unreachable,
            8 => KDest::Prohibit,
            _ => continue,
        };
        let addr = dst.unwrap_or(if v6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) });
        out.push((KRoute { net: Prefix::new(addr, dlen), dest, gw, ifindex: oif, metric, table }, proto));
    }
    Ok(out)
}

/// Interfaces with flags and addresses.
pub fn interfaces() -> io::Result<Vec<Iface>> {
    let mut v: Vec<Iface> = Vec::new();
    for (t, p) in transact(RTM_GETLINK, F_DUMP, &[0u8; 16])? {
        if t != RTM_NEWLINK || p.len() < 16 {
            continue;
        }
        let index = i32::from_ne_bytes(p[4..8].try_into().unwrap()) as u32;
        let flags = u32::from_ne_bytes(p[8..12].try_into().unwrap());
        let mut name = String::new();
        let mut mtu = 0;
        for (a, d) in attrs(&p[16..]) {
            match a {
                3 => name = String::from_utf8_lossy(d).trim_end_matches('\0').to_string(),
                4 if d.len() == 4 => mtu = u32::from_ne_bytes(d.try_into().unwrap()),
                _ => {}
            }
        }
        let up = flags & 1 != 0 && flags & 0x40 != 0;
        v.push(Iface { name, index, up, loopback: flags & 8 != 0, mtu, addrs: vec![] });
    }
    for (t, p) in transact(RTM_GETADDR, F_DUMP, &[0u8; 8])? {
        if t != RTM_NEWADDR || p.len() < 8 {
            continue;
        }
        let (plen, idx) = (p[1], u32::from_ne_bytes(p[4..8].try_into().unwrap()));
        let mut addr = None;
        for (a, d) in attrs(&p[8..]) {
            // IFA_LOCAL beats IFA_ADDRESS (peer address on point-to-point)
            if a == 2 || (a == 1 && addr.is_none()) {
                addr = ip_from(d);
            }
        }
        if let (Some(a), Some(i)) = (addr, v.iter_mut().find(|i| i.index == idx)) {
            i.addrs.push((a, plen));
        }
    }
    Ok(v)
}
