//! UPDATE message: NLRI, withdrawals, MP_REACH/MP_UNREACH.

use super::ProtoError;
use super::caps::SAFI_UNICAST;
use crate::attrs::Attrs;
use crate::net::{Afi, Prefix};
use std::net::IpAddr;

/// Per-session encoding/decoding context.
#[derive(Clone, Debug, Default)]
pub struct Ctx {
    pub as4: bool,
    pub ext_msg: bool,
    pub addpath_rx: [bool; 2],
    pub addpath_tx: [bool; 2],
    /// IPv4 NLRI may use IPv6 next hop (RFC 8950)
    pub ext_nh_v4: bool,
}

fn ai(a: Afi) -> usize {
    match a {
        Afi::Ipv4 => 0,
        Afi::Ipv6 => 1,
    }
}

impl Ctx {
    pub fn rx(&self, a: Afi) -> bool {
        self.addpath_rx[ai(a)]
    }
    pub fn tx(&self, a: Afi) -> bool {
        self.addpath_tx[ai(a)]
    }
    pub fn max_len(&self) -> usize {
        if self.ext_msg { super::MAX_EXT_LEN } else { super::MAX_LEN }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Nlri {
    pub prefix: Prefix,
    pub path_id: u32,
}

impl Nlri {
    pub fn new(prefix: Prefix) -> Self {
        Nlri { prefix, path_id: 0 }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MpReach {
    pub afi: Afi,
    pub safi: u8,
    pub next_hop: Option<IpAddr>,
    pub next_hop_ll: Option<IpAddr>,
    pub nlri: Vec<Nlri>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MpUnreach {
    pub afi: Afi,
    pub safi: u8,
    pub nlri: Vec<Nlri>,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Update {
    pub withdrawn: Vec<Nlri>,
    pub nlri: Vec<Nlri>,
    pub attrs: Option<Attrs>,
    pub mp_reach: Option<MpReach>,
    pub mp_unreach: Option<MpUnreach>,
    /// RFC 7606: attribute error -> treat all NLRI as withdrawn
    pub treat_as_withdraw: bool,
}

impl Update {
    pub fn end_of_rib(afi: Afi) -> Update {
        match afi {
            Afi::Ipv4 => Update::default(),
            Afi::Ipv6 => Update {
                mp_unreach: Some(MpUnreach { afi, safi: SAFI_UNICAST, nlri: vec![] }),
                ..Default::default()
            },
        }
    }

    /// Returns Some(afi) if this is an End-of-RIB marker.
    pub fn is_end_of_rib(&self) -> Option<Afi> {
        if !self.withdrawn.is_empty() || !self.nlri.is_empty() || self.mp_reach.is_some() {
            return None;
        }
        match (&self.attrs, &self.mp_unreach) {
            (None, None) => Some(Afi::Ipv4),
            (_, Some(u)) if u.nlri.is_empty() => Some(u.afi),
            _ => None,
        }
    }

    pub fn encode(&self, ctx: &Ctx) -> Vec<u8> {
        let mut w = Vec::new();
        encode_nlri(&self.withdrawn, ctx.tx(Afi::Ipv4), &mut w);
        let mut a = Vec::new();
        if let Some(u) = &self.mp_unreach {
            let mut d = u.afi.code().to_be_bytes().to_vec();
            d.push(u.safi);
            encode_nlri(&u.nlri, ctx.tx(u.afi), &mut d);
            super::update_attrs::put_attr(&mut a, crate::attrs::FLAG_OPTIONAL, crate::attrs::MP_UNREACH, &d);
        }
        if let Some(r) = &self.mp_reach {
            let mut d = r.afi.code().to_be_bytes().to_vec();
            d.push(r.safi);
            let mut nh = Vec::new();
            for ip in [r.next_hop, r.next_hop_ll].into_iter().flatten() {
                match ip {
                    IpAddr::V4(x) => nh.extend_from_slice(&x.octets()),
                    IpAddr::V6(x) => nh.extend_from_slice(&x.octets()),
                }
            }
            d.push(nh.len() as u8);
            d.extend_from_slice(&nh);
            d.push(0); // reserved
            encode_nlri(&r.nlri, ctx.tx(r.afi), &mut d);
            super::update_attrs::put_attr(&mut a, crate::attrs::FLAG_OPTIONAL, crate::attrs::MP_REACH, &d);
        }
        if let Some(at) = &self.attrs {
            super::update_attrs::encode_attrs(at, ctx, !self.nlri.is_empty(), &mut a);
        }
        let mut n = Vec::new();
        encode_nlri(&self.nlri, ctx.tx(Afi::Ipv4), &mut n);
        let mut out = Vec::with_capacity(4 + w.len() + a.len() + n.len());
        out.extend_from_slice(&(w.len() as u16).to_be_bytes());
        out.extend_from_slice(&w);
        out.extend_from_slice(&(a.len() as u16).to_be_bytes());
        out.extend_from_slice(&a);
        out.extend_from_slice(&n);
        out
    }

    pub fn decode(b: &[u8], ctx: &Ctx) -> Result<Update, ProtoError> {
        let mal = |m: &str| ProtoError::new(3, 1, m.to_string());
        if b.len() < 4 {
            return Err(mal("short update"));
        }
        let wl = u16::from_be_bytes([b[0], b[1]]) as usize;
        if b.len() < 2 + wl + 2 {
            return Err(mal("bad withdrawn length"));
        }
        let withdrawn = decode_nlri(&b[2..2 + wl], Afi::Ipv4, ctx.rx(Afi::Ipv4))?;
        let p = &b[2 + wl..];
        let al = u16::from_be_bytes([p[0], p[1]]) as usize;
        if p.len() < 2 + al {
            return Err(mal("bad attribute length"));
        }
        let nlri = decode_nlri(&p[2 + al..], Afi::Ipv4, ctx.rx(Afi::Ipv4))?;
        let mut u = Update { withdrawn, nlri, ..Default::default() };
        if al > 0 {
            super::update_attrs::decode_attrs(&p[2..2 + al], ctx, &mut u)?;
        }
        Ok(u)
    }
}

pub fn encode_nlri(l: &[Nlri], addpath: bool, out: &mut Vec<u8>) {
    for n in l {
        if addpath {
            out.extend_from_slice(&n.path_id.to_be_bytes());
        }
        out.push(n.prefix.len);
        out.extend_from_slice(&n.prefix.addr_bytes()[..n.prefix.byte_len()]);
    }
}

pub fn decode_nlri(mut b: &[u8], afi: Afi, addpath: bool) -> Result<Vec<Nlri>, ProtoError> {
    let bad = || ProtoError::new(3, 10, "invalid network field");
    let mut v = Vec::new();
    while !b.is_empty() {
        let mut path_id = 0;
        if addpath {
            if b.len() < 4 {
                return Err(bad());
            }
            path_id = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
            b = &b[4..];
        }
        let len = *b.first().ok_or_else(bad)?;
        if len > afi.max_len() {
            return Err(bad());
        }
        let n = (len as usize).div_ceil(8);
        if b.len() < 1 + n {
            return Err(bad());
        }
        let prefix = Prefix::from_bytes(afi, &b[1..1 + n], len).ok_or_else(bad)?;
        v.push(Nlri { prefix, path_id });
        b = &b[1 + n..];
    }
    Ok(v)
}
