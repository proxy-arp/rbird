//! OSPFv2 packets (RFC 2328 appendix A.3) and authentication (A.3.1, D; RFC 5709 HMAC-SHA).

use super::lsa::{Lsa, LsaHdr, LsaKey};
use std::net::Ipv4Addr;

pub const P_HELLO: u8 = 1;
pub const P_DBD: u8 = 2;
pub const P_LSR: u8 = 3;
pub const P_LSU: u8 = 4;
pub const P_LSACK: u8 = 5;

pub const DBD_I: u8 = 4;
pub const DBD_M: u8 = 2;
pub const DBD_MS: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoAlg {
    Md5,
    HmacSha1,
    HmacSha256,
    HmacSha384,
    HmacSha512,
}

impl CryptoAlg {
    pub fn len(self) -> usize {
        match self {
            CryptoAlg::Md5 => 16,
            CryptoAlg::HmacSha1 => 20,
            CryptoAlg::HmacSha256 => 32,
            CryptoAlg::HmacSha384 => 48,
            CryptoAlg::HmacSha512 => 64,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum Auth {
    #[default]
    None,
    Simple(Vec<u8>),
    /// (key id, key, algorithm)
    Crypto(Vec<(u8, Vec<u8>, CryptoAlg)>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Hello {
    pub mask: Ipv4Addr,
    pub hello_interval: u16,
    pub options: u8,
    pub priority: u8,
    pub dead_interval: u32,
    pub dr: Ipv4Addr,
    pub bdr: Ipv4Addr,
    pub neighbors: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Dbd {
    pub mtu: u16,
    pub options: u8,
    pub flags: u8,
    pub seq: u32,
    pub lsas: Vec<LsaHdr>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Body {
    Hello(Hello),
    Dbd(Dbd),
    Lsr(Vec<LsaKey>),
    Lsu(Vec<Lsa>),
    LsAck(Vec<LsaHdr>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Packet {
    pub router_id: u32,
    pub area: u32,
    pub body: Body,
}

fn ip_checksum(b: &[u8]) -> u16 {
    let mut s: u32 = 0;
    for c in b.chunks(2) {
        s += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
    }
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

/// RFC 5709 HMAC with Apad: key is used as-is (hashed if longer than the block size).
fn digest(alg: CryptoAlg, key: &[u8], data: &[u8]) -> Vec<u8> {
    use md5::{Digest, Md5};
    match alg {
        CryptoAlg::Md5 => {
            let mut k = key.to_vec();
            k.resize(16, 0);
            let mut h = Md5::new();
            h.update(data);
            h.update(&k);
            h.finalize().to_vec()
        }
        _ => {
            // HMAC over packet || Apad, Apad = 0x878FE1F3 repeated to the hash length
            let apad: Vec<u8> = [0x87u8, 0x8f, 0xe1, 0xf3].iter().copied().cycle().take(alg.len()).collect();
            let mut m = data.to_vec();
            m.extend_from_slice(&apad);
            super::hmac::hmac(alg, key, &m)
        }
    }
}

impl Packet {
    fn ptype(&self) -> u8 {
        match self.body {
            Body::Hello(_) => P_HELLO,
            Body::Dbd(_) => P_DBD,
            Body::Lsr(_) => P_LSR,
            Body::Lsu(_) => P_LSU,
            Body::LsAck(_) => P_LSACK,
        }
    }

    /// Encode with authentication; `seq` is the cryptographic sequence number.
    pub fn encode(&self, auth: &Auth, seq: u32) -> Vec<u8> {
        let mut b = vec![2, self.ptype(), 0, 0];
        b.extend_from_slice(&self.router_id.to_be_bytes());
        b.extend_from_slice(&self.area.to_be_bytes());
        b.extend_from_slice(&[0; 12]);
        match &self.body {
            Body::Hello(h) => {
                b.extend_from_slice(&h.mask.octets());
                b.extend_from_slice(&h.hello_interval.to_be_bytes());
                b.extend_from_slice(&[h.options, h.priority]);
                b.extend_from_slice(&h.dead_interval.to_be_bytes());
                b.extend_from_slice(&h.dr.octets());
                b.extend_from_slice(&h.bdr.octets());
                for n in &h.neighbors {
                    b.extend_from_slice(&n.to_be_bytes());
                }
            }
            Body::Dbd(d) => {
                b.extend_from_slice(&d.mtu.to_be_bytes());
                b.extend_from_slice(&[d.options, d.flags]);
                b.extend_from_slice(&d.seq.to_be_bytes());
                for h in &d.lsas {
                    h.write(&mut b);
                }
            }
            Body::Lsr(v) => {
                for k in v {
                    b.extend_from_slice(&(k.typ as u32).to_be_bytes());
                    b.extend_from_slice(&k.id.to_be_bytes());
                    b.extend_from_slice(&k.adv.to_be_bytes());
                }
            }
            Body::Lsu(v) => {
                b.extend_from_slice(&(v.len() as u32).to_be_bytes());
                for l in v {
                    b.extend_from_slice(&l.encode());
                }
            }
            Body::LsAck(v) => {
                for h in v {
                    h.write(&mut b);
                }
            }
        }
        let len = b.len() as u16;
        b[2..4].copy_from_slice(&len.to_be_bytes());
        match auth {
            Auth::None | Auth::Simple(_) => {
                // AuType is covered by the checksum, the 8-byte authentication field is not
                if let Auth::Simple(_) = auth {
                    b[15] = 1;
                }
                let c = ip_checksum(&b);
                b[12..14].copy_from_slice(&c.to_be_bytes());
                if let Auth::Simple(pw) = auth {
                    for (i, c) in pw.iter().take(8).enumerate() {
                        b[16 + i] = *c;
                    }
                }
            }
            Auth::Crypto(keys) => {
                let Some((id, key, alg)) = keys.first() else { return b };
                b[15] = 2;
                b[18] = *id;
                b[19] = alg.len() as u8;
                b[20..24].copy_from_slice(&seq.to_be_bytes());
                let d = digest(*alg, key, &b);
                b.extend_from_slice(&d);
            }
        }
        b
    }
}

/// Decode and authenticate. `last_seq` is the neighbor's last crypto sequence number (replay check).
/// Returns the packet and its crypto sequence number.
pub fn parse(data: &[u8], auth: &Auth, last_seq: Option<u32>) -> Result<(Packet, u32), &'static str> {
    if data.len() < 24 || data[0] != 2 {
        return Err("bad header");
    }
    let len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if len < 24 || len > data.len() {
        return Err("bad length");
    }
    let autype = u16::from_be_bytes([data[14], data[15]]);
    let mut seq = 0;
    match (auth, autype) {
        (Auth::None, 0) | (Auth::Simple(_), 1) => {
            let mut c = data[..len].to_vec();
            c[16..24].fill(0);
            if ip_checksum(&c) != 0 {
                return Err("bad checksum");
            }
            if let Auth::Simple(pw) = auth {
                let mut p = [0u8; 8];
                for (i, c) in pw.iter().take(8).enumerate() {
                    p[i] = *c;
                }
                if data[16..24] != p {
                    return Err("bad password");
                }
            }
        }
        (Auth::Crypto(keys), 2) => {
            let (id, dlen) = (data[18], data[19] as usize);
            seq = u32::from_be_bytes(data[20..24].try_into().unwrap());
            let Some((_, key, alg)) = keys.iter().find(|k| k.0 == id) else { return Err("unknown key id") };
            if dlen != alg.len() || data.len() < len + dlen {
                return Err("bad digest length");
            }
            if digest(*alg, key, &data[..len]) != data[len..len + dlen] {
                return Err("bad digest");
            }
            if last_seq.is_some_and(|l| seq < l) {
                return Err("replayed sequence number");
            }
        }
        _ => return Err("authentication type mismatch"),
    }
    let (router_id, area) = (u32::from_be_bytes(data[4..8].try_into().unwrap()), u32::from_be_bytes(data[8..12].try_into().unwrap()));
    let b = &data[24..len];
    let u32_at = |i: usize| u32::from_be_bytes(b[i..i + 4].try_into().unwrap());
    let body = match data[1] {
        P_HELLO if b.len() >= 20 => Body::Hello(Hello {
            mask: Ipv4Addr::from(u32_at(0)),
            hello_interval: u16::from_be_bytes([b[4], b[5]]),
            options: b[6],
            priority: b[7],
            dead_interval: u32_at(8),
            dr: Ipv4Addr::from(u32_at(12)),
            bdr: Ipv4Addr::from(u32_at(16)),
            neighbors: (20..b.len() / 4 * 4).step_by(4).map(u32_at).collect(),
        }),
        P_DBD if b.len() >= 8 => Body::Dbd(Dbd {
            mtu: u16::from_be_bytes([b[0], b[1]]),
            options: b[2],
            flags: b[3],
            seq: u32_at(4),
            lsas: b[8..].chunks_exact(20).filter_map(LsaHdr::parse).collect(),
        }),
        P_LSR => Body::Lsr(b.chunks_exact(12).map(|c| LsaKey { typ: c[3], id: u32::from_be_bytes(c[4..8].try_into().unwrap()), adv: u32::from_be_bytes(c[8..12].try_into().unwrap()) }).collect()),
        P_LSU if b.len() >= 4 => {
            let n = u32_at(0) as usize;
            let mut v = Vec::new();
            let mut o = &b[4..];
            for _ in 0..n {
                let Some((l, used)) = Lsa::parse(o) else { break };
                v.push(l);
                o = &o[used..];
            }
            Body::Lsu(v)
        }
        P_LSACK => Body::LsAck(b.chunks_exact(20).filter_map(LsaHdr::parse).collect()),
        _ => return Err("bad packet type"),
    };
    Ok((Packet { router_id, area, body }, seq))
}
