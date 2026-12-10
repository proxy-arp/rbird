//! OSPFv2 LSAs (RFC 2328 appendix A.4, RFC 3101 NSSA): header, bodies, Fletcher checksum, ordering.

use std::cmp::Ordering;
use std::net::Ipv4Addr;

pub const LS_REFRESH_TIME: u16 = 1800;
pub const MAX_AGE: u16 = 3600;
pub const MAX_AGE_DIFF: u16 = 900;
pub const INITIAL_SEQ: u32 = 0x8000_0001;
pub const MAX_SEQ: u32 = 0x7fff_ffff;
pub const LS_INFINITY: u32 = 0xff_ffff;

pub const T_ROUTER: u8 = 1;
pub const T_NETWORK: u8 = 2;
pub const T_SUM_NET: u8 = 3;
pub const T_SUM_ASBR: u8 = 4;
pub const T_EXTERNAL: u8 = 5;
pub const T_NSSA: u8 = 7;

/// Options field bits
pub const OPT_E: u8 = 0x02;
pub const OPT_NP: u8 = 0x08;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LsaKey {
    pub typ: u8,
    pub id: u32,
    pub adv: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LsaHdr {
    pub age: u16,
    pub options: u8,
    pub key: LsaKey,
    pub seq: u32,
    pub checksum: u16,
    pub length: u16,
}

impl LsaHdr {
    pub fn parse(b: &[u8]) -> Option<LsaHdr> {
        if b.len() < 20 {
            return None;
        }
        let u32_at = |i: usize| u32::from_be_bytes(b[i..i + 4].try_into().unwrap());
        Some(LsaHdr {
            age: u16::from_be_bytes([b[0], b[1]]),
            options: b[2],
            key: LsaKey { typ: b[3], id: u32_at(4), adv: u32_at(8) },
            seq: u32_at(12),
            checksum: u16::from_be_bytes([b[16], b[17]]),
            length: u16::from_be_bytes([b[18], b[19]]),
        })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.age.to_be_bytes());
        out.push(self.options);
        out.push(self.key.typ);
        out.extend_from_slice(&self.key.id.to_be_bytes());
        out.extend_from_slice(&self.key.adv.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.checksum.to_be_bytes());
        out.extend_from_slice(&self.length.to_be_bytes());
    }

    /// RFC 2328 13.1: which instance is newer? Greater = `self` is newer.
    pub fn compare(&self, o: &LsaHdr) -> Ordering {
        let (s1, s2) = (self.seq as i32, o.seq as i32);
        if s1 != s2 {
            return s1.cmp(&s2);
        }
        if self.checksum != o.checksum {
            return self.checksum.cmp(&o.checksum);
        }
        let (a1, a2) = (self.age.min(MAX_AGE), o.age.min(MAX_AGE));
        if (a1 == MAX_AGE) != (a2 == MAX_AGE) {
            return if a1 == MAX_AGE { Ordering::Greater } else { Ordering::Less };
        }
        if a1.abs_diff(a2) > MAX_AGE_DIFF {
            return a2.cmp(&a1);
        }
        Ordering::Equal
    }
}

/// Fletcher checksum over the LSA without the age field (ISO 8473 / RFC 905 annex B), placed at offset 16.
pub fn fletcher(lsa: &mut [u8]) {
    lsa[16] = 0;
    lsa[17] = 0;
    let data = &lsa[2..];
    let (mut c0, mut c1): (i32, i32) = (0, 0);
    for &b in data {
        c0 = (c0 + b as i32) % 255;
        c1 = (c1 + c0) % 255;
    }
    let pos = 15i32; // checksum position within data (offset 17 in the LSA, 1-based within data)
    let len = data.len() as i32;
    let mut x = ((len - pos) * c0 - c1) % 255;
    if x <= 0 {
        x += 255;
    }
    let mut y = 510 - c0 - x;
    if y > 255 {
        y -= 255;
    }
    lsa[16] = x as u8;
    lsa[17] = y as u8;
}

/// Verify the Fletcher checksum (both running sums must be zero).
pub fn fletcher_ok(lsa: &[u8]) -> bool {
    if lsa.len() < 20 || (lsa[16] == 0 && lsa[17] == 0) {
        return false;
    }
    let (mut c0, mut c1): (u32, u32) = (0, 0);
    for &b in &lsa[2..] {
        c0 = (c0 + b as u32) % 255;
        c1 = (c1 + c0) % 255;
    }
    c0 == 0 && c1 == 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkType {
    PtP = 1,
    Transit = 2,
    Stub = 3,
    Virtual = 4,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RtLink {
    pub typ: LinkType,
    pub id: u32,
    pub data: u32,
    pub metric: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// flags: V(4) E(2) B(1); NSSA translator Nt(0x10)
    Router { flags: u8, links: Vec<RtLink> },
    Network { mask: u32, routers: Vec<u32> },
    /// summary-net (3) or summary-ASBR (4)
    Summary { mask: u32, metric: u32 },
    /// AS-external (5) or NSSA (7)
    External { mask: u32, e2: bool, metric: u32, fwd: Ipv4Addr, tag: u32 },
    Unknown(Vec<u8>),
}

impl Body {
    pub fn parse(typ: u8, b: &[u8]) -> Option<Body> {
        let u32_at = |i: usize| -> Option<u32> { Some(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?)) };
        Some(match typ {
            T_ROUTER => {
                let flags = *b.first()?;
                let n = u16::from_be_bytes([*b.get(2)?, *b.get(3)?]) as usize;
                let mut links = Vec::with_capacity(n);
                let mut o = 4;
                for _ in 0..n {
                    let (id, data) = (u32_at(o)?, u32_at(o + 4)?);
                    let t = *b.get(o + 8)?;
                    let tos = *b.get(o + 9)? as usize;
                    let metric = u16::from_be_bytes([*b.get(o + 10)?, *b.get(o + 11)?]);
                    let typ = match t {
                        1 => LinkType::PtP,
                        2 => LinkType::Transit,
                        3 => LinkType::Stub,
                        4 => LinkType::Virtual,
                        _ => return None,
                    };
                    links.push(RtLink { typ, id, data, metric });
                    o += 12 + 4 * tos;
                }
                Body::Router { flags, links }
            }
            T_NETWORK => {
                let mask = u32_at(0)?;
                let routers = (4..b.len()).step_by(4).filter_map(u32_at).collect();
                Body::Network { mask, routers }
            }
            T_SUM_NET | T_SUM_ASBR => Body::Summary { mask: u32_at(0)?, metric: u32_at(4)? & LS_INFINITY },
            T_EXTERNAL | T_NSSA => {
                let m = u32_at(4)?;
                Body::External { mask: u32_at(0)?, e2: m & 0x8000_0000 != 0, metric: m & LS_INFINITY, fwd: Ipv4Addr::from(u32_at(8)?), tag: u32_at(12)? }
            }
            _ => Body::Unknown(b.to_vec()),
        })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        match self {
            Body::Router { flags, links } => {
                out.extend_from_slice(&[*flags, 0]);
                out.extend_from_slice(&(links.len() as u16).to_be_bytes());
                for l in links {
                    out.extend_from_slice(&l.id.to_be_bytes());
                    out.extend_from_slice(&l.data.to_be_bytes());
                    out.extend_from_slice(&[l.typ as u8, 0]);
                    out.extend_from_slice(&l.metric.to_be_bytes());
                }
            }
            Body::Network { mask, routers } => {
                out.extend_from_slice(&mask.to_be_bytes());
                for r in routers {
                    out.extend_from_slice(&r.to_be_bytes());
                }
            }
            Body::Summary { mask, metric } => {
                out.extend_from_slice(&mask.to_be_bytes());
                out.extend_from_slice(&(metric & LS_INFINITY).to_be_bytes());
            }
            Body::External { mask, e2, metric, fwd, tag } => {
                out.extend_from_slice(&mask.to_be_bytes());
                out.extend_from_slice(&((metric & LS_INFINITY) | if *e2 { 0x8000_0000 } else { 0 }).to_be_bytes());
                out.extend_from_slice(&fwd.octets());
                out.extend_from_slice(&tag.to_be_bytes());
            }
            Body::Unknown(b) => out.extend_from_slice(b),
        }
    }
}

/// A complete LSA: header plus raw bytes (kept for flooding unchanged) and decoded body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lsa {
    pub hdr: LsaHdr,
    pub body: Body,
}

impl Lsa {
    /// Build a self-originated LSA with correct length and checksum.
    pub fn new(options: u8, key: LsaKey, seq: u32, body: Body) -> Lsa {
        let mut l = Lsa { hdr: LsaHdr { age: 0, options, key, seq, checksum: 0, length: 0 }, body };
        let raw = l.encode();
        l.hdr.length = raw.len() as u16;
        l.hdr.checksum = u16::from_be_bytes([raw[16], raw[17]]);
        l
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        self.hdr.write(&mut out);
        self.body.write(&mut out);
        let len = out.len() as u16;
        out[18..20].copy_from_slice(&len.to_be_bytes());
        fletcher(&mut out);
        out
    }

    /// Parse one LSA from the front of `b`; returns the LSA and its length.
    pub fn parse(b: &[u8]) -> Option<(Lsa, usize)> {
        let hdr = LsaHdr::parse(b)?;
        let len = hdr.length as usize;
        if len < 20 || len > b.len() || !fletcher_ok(&b[..len]) {
            return None;
        }
        let body = Body::parse(hdr.key.typ, &b[20..len])?;
        Some((Lsa { hdr, body }, len))
    }
}
