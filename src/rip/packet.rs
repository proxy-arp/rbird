//! RIP packets: RIPv1/v2 (RFC 1058/2453), RIPng (RFC 2080),
//! authentication: plaintext (RFC 2453) and cryptographic MD5/SHA (RFC 2082 / 4822).

use crate::net::Prefix;
use md5::{Digest, Md5};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const CMD_REQUEST: u8 = 1;
pub const CMD_RESPONSE: u8 = 2;
pub const AF_INET: u16 = 2;
pub const AF_AUTH: u16 = 0xFFFF;
pub const AUTH_PLAIN: u16 = 2;
pub const AUTH_CRYPTO: u16 = 3;
pub const NG_NEXT_HOP: u8 = 0xFF;

/// One route entry. For a whole-table request: `net` = None, metric = infinity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rte {
    pub net: Option<Prefix>,
    pub tag: u16,
    pub metric: u8,
    /// RIPv2 next hop / RIPng next-hop RTE in effect for this entry
    pub next_hop: Option<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub cmd: u8,
    pub version: u8,
    pub rtes: Vec<Rte>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum Auth {
    #[default]
    None,
    Plain(Vec<u8>),
    /// Keyed MD5 (RFC 2082/4822): list of (key id, secret); first used for sending
    Md5(Vec<(u8, Vec<u8>)>),
}

fn mask_len(m: u32) -> Option<u8> {
    let l = m.leading_ones();
    (m.checked_shl(l).unwrap_or(0) == 0).then_some(l as u8)
}

/// Classful prefix length for RIPv1 (mask not carried).
fn classful(a: Ipv4Addr) -> u8 {
    match a.octets()[0] {
        0..=127 => 8,
        128..=191 => 16,
        _ => 24,
    }
}

impl Packet {
    /// Encode a RIPv1/v2 packet. `seq` is the crypto sequence number.
    pub fn encode_v4(&self, auth: &Auth, seq: u32) -> Vec<u8> {
        let mut b = vec![self.cmd, self.version, 0, 0];
        let crypto_at = match auth {
            Auth::Plain(pw) => {
                b.extend_from_slice(&AF_AUTH.to_be_bytes());
                b.extend_from_slice(&AUTH_PLAIN.to_be_bytes());
                let mut p = pw.clone();
                p.resize(16, 0);
                b.extend_from_slice(&p);
                None
            }
            Auth::Md5(keys) if !keys.is_empty() => {
                let at = b.len();
                b.extend_from_slice(&AF_AUTH.to_be_bytes());
                b.extend_from_slice(&AUTH_CRYPTO.to_be_bytes());
                b.extend_from_slice(&[0, 0]); // packet length, filled below
                b.push(keys[0].0);
                b.push(20); // auth data length: 4 header + 16 digest
                b.extend_from_slice(&seq.to_be_bytes());
                b.extend_from_slice(&[0; 8]);
                Some(at)
            }
            _ => None,
        };
        for r in &self.rtes {
            let (fam, ip, len) = match r.net {
                Some(p) => (AF_INET, p.addr, p.len),
                None => (0, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            };
            b.extend_from_slice(&fam.to_be_bytes());
            b.extend_from_slice(&if self.version >= 2 { r.tag } else { 0 }.to_be_bytes());
            let IpAddr::V4(a) = ip else { continue };
            b.extend_from_slice(&a.octets());
            let mask = if self.version >= 2 && len > 0 { u32::MAX << (32 - len as u32) } else { 0 };
            b.extend_from_slice(&mask.to_be_bytes());
            let nh = match (self.version >= 2, r.next_hop) {
                (true, Some(IpAddr::V4(n))) => n.octets(),
                _ => [0; 4],
            };
            b.extend_from_slice(&nh);
            b.extend_from_slice(&(r.metric as u32).to_be_bytes());
        }
        if let (Some(at), Auth::Md5(keys)) = (crypto_at, auth) {
            let len = b.len() as u16;
            b[at + 4..at + 6].copy_from_slice(&len.to_be_bytes());
            // trailer: 0xFFFF 0x0001 + digest computed over packet + key padded to 16
            b.extend_from_slice(&AF_AUTH.to_be_bytes());
            b.extend_from_slice(&1u16.to_be_bytes());
            let mut k = keys[0].1.clone();
            k.resize(16, 0);
            let mut m = b.clone();
            m.extend_from_slice(&k);
            b.extend_from_slice(&Md5::digest(&m));
        }
        b
    }

    /// Decode RIPv1/v2. Checks authentication; returns the crypto sequence number if any.
    pub fn decode_v4(b: &[u8], auth: &Auth) -> Result<(Packet, Option<u32>), &'static str> {
        if b.len() < 4 {
            return Err("too short");
        }
        let (cmd, version) = (b[0], b[1]);
        if !matches!(cmd, CMD_REQUEST | CMD_RESPONSE) || version == 0 {
            return Err("bad command or version");
        }
        let mut body = &b[4..];
        let mut seq = None;
        let be16 = |d: &[u8], o: usize| u16::from_be_bytes([d[o], d[o + 1]]);
        let be32 = |d: &[u8], o: usize| u32::from_be_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]);
        let first_auth = body.len() >= 20 && be16(body, 0) == AF_AUTH;
        match auth {
            Auth::None => {
                if first_auth && version >= 2 {
                    return Err("unexpected authentication");
                }
            }
            Auth::Plain(pw) => {
                if !first_auth || be16(body, 2) != AUTH_PLAIN {
                    return Err("authentication missing");
                }
                let mut p = pw.clone();
                p.resize(16, 0);
                if body[4..20] != p[..] {
                    return Err("wrong password");
                }
                body = &body[20..];
            }
            Auth::Md5(keys) => {
                if !first_auth || be16(body, 2) != AUTH_CRYPTO {
                    return Err("authentication missing");
                }
                let plen = be16(body, 4) as usize;
                let (kid, dlen) = (body[6], body[7] as usize);
                if !matches!(dlen, 16 | 20) || plen + 4 + 16 != b.len() || plen < 24 {
                    return Err("bad authentication length");
                }
                let Some((_, key)) = keys.iter().find(|(i, _)| *i == kid) else { return Err("unknown key id") };
                if be16(b, plen) != AF_AUTH || be16(b, plen + 2) != 1 {
                    return Err("bad authentication trailer");
                }
                let mut k = key.clone();
                k.resize(16, 0);
                let mut m = b[..plen + 4].to_vec();
                m.extend_from_slice(&k);
                if Md5::digest(&m)[..] != b[plen + 4..] {
                    return Err("wrong digest");
                }
                seq = Some(be32(body, 8));
                body = &b[4 + 20..plen];
            }
        }
        if body.len() % 20 != 0 {
            return Err("bad length");
        }
        let mut rtes = Vec::new();
        for e in body.chunks(20) {
            let fam = be16(e, 0);
            let metric = be32(e, 16);
            if fam == AF_AUTH {
                continue;
            }
            if fam == 0 && cmd == CMD_REQUEST && metric == 16 && body.len() == 20 {
                rtes.push(Rte { net: None, tag: 0, metric: 16, next_hop: None });
                continue;
            }
            if fam != AF_INET {
                continue;
            }
            let a = Ipv4Addr::new(e[4], e[5], e[6], e[7]);
            let mask = be32(e, 8);
            let len = if a.is_unspecified() {
                0
            } else if version == 1 || mask == 0 {
                // no mask: classful network, or a host route if host bits are set
                let c = classful(a);
                if u32::from(a) & !(u32::MAX << (32 - c as u32)) != 0 { 32 } else { c }
            } else {
                match mask_len(mask) {
                    Some(l) => l,
                    None => continue,
                }
            };
            let nh = Ipv4Addr::new(e[12], e[13], e[14], e[15]);
            rtes.push(Rte {
                net: Some(Prefix::new(IpAddr::V4(a), len)),
                tag: if version >= 2 { be16(e, 2) } else { 0 },
                metric: metric.min(255) as u8,
                next_hop: (version >= 2 && !nh.is_unspecified()).then_some(IpAddr::V4(nh)),
            });
        }
        Ok((Packet { cmd, version, rtes }, seq))
    }

    /// Encode RIPng. Next-hop RTEs are inserted when the next hop changes.
    pub fn encode_ng(&self) -> Vec<u8> {
        let mut b = vec![self.cmd, 1, 0, 0];
        let mut cur_nh: Option<IpAddr> = None;
        for r in &self.rtes {
            if r.next_hop != cur_nh {
                let a = match r.next_hop {
                    Some(IpAddr::V6(a)) => a,
                    _ => Ipv6Addr::UNSPECIFIED,
                };
                b.extend_from_slice(&a.octets());
                b.extend_from_slice(&[0, 0, 0, NG_NEXT_HOP]);
                cur_nh = r.next_hop;
            }
            let (a, len) = match r.net {
                Some(Prefix { addr: IpAddr::V6(a), len }) => (a, len),
                _ => (Ipv6Addr::UNSPECIFIED, 0),
            };
            b.extend_from_slice(&a.octets());
            b.extend_from_slice(&r.tag.to_be_bytes());
            b.push(len);
            b.push(r.metric);
        }
        b
    }

    pub fn decode_ng(b: &[u8]) -> Result<Packet, &'static str> {
        if b.len() < 4 || (b.len() - 4) % 20 != 0 {
            return Err("bad length");
        }
        let (cmd, version) = (b[0], b[1]);
        if !matches!(cmd, CMD_REQUEST | CMD_RESPONSE) || version != 1 {
            return Err("bad command or version");
        }
        let mut rtes = Vec::new();
        let mut nh: Option<IpAddr> = None;
        let n = (b.len() - 4) / 20;
        for e in b[4..].chunks(20) {
            let a = Ipv6Addr::from(<[u8; 16]>::try_from(&e[..16]).unwrap());
            let (tag, len, metric) = (u16::from_be_bytes([e[16], e[17]]), e[18], e[19]);
            if metric == NG_NEXT_HOP {
                // only link-local next hops are valid (RFC 2080 2.1.1)
                nh = (a.is_unicast_link_local()).then_some(IpAddr::V6(a));
                continue;
            }
            if cmd == CMD_REQUEST && n == 1 && a.is_unspecified() && len == 0 && metric == 16 {
                rtes.push(Rte { net: None, tag: 0, metric: 16, next_hop: None });
                continue;
            }
            if len > 128 {
                continue;
            }
            rtes.push(Rte { net: Some(Prefix::new(IpAddr::V6(a), len)), tag, metric, next_hop: nh });
        }
        Ok(Packet { cmd, version, rtes })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkt(ng: bool) -> Packet {
        let (net, nh): (Prefix, IpAddr) = if ng {
            ("2001:db8:1::/48".parse().unwrap(), "fe80::1".parse().unwrap())
        } else {
            ("10.1.0.0/16".parse().unwrap(), "192.0.2.9".parse().unwrap())
        };
        Packet { cmd: CMD_RESPONSE, version: if ng { 1 } else { 2 }, rtes: vec![Rte { net: Some(net), tag: 7, metric: 3, next_hop: Some(nh) }] }
    }

    #[test]
    fn v2_roundtrip_all_auth() {
        let p = pkt(false);
        for a in [Auth::None, Auth::Plain(b"pw".to_vec()), Auth::Md5(vec![(1, b"key".to_vec())])] {
            let b = p.encode_v4(&a, 5);
            let (q, seq) = Packet::decode_v4(&b, &a).unwrap();
            assert_eq!(q, p, "{a:?}");
            assert_eq!(seq.is_some(), matches!(a, Auth::Md5(_)));
            if a != Auth::None {
                assert!(Packet::decode_v4(&b, &Auth::Plain(b"x".to_vec())).is_err());
                assert!(Packet::decode_v4(&p.encode_v4(&Auth::None, 0), &a).is_err());
            }
        }
        let mut b = p.encode_v4(&Auth::Md5(vec![(1, b"key".to_vec())]), 5);
        b[10 + 20] ^= 1; // corrupt an RTE byte
        assert!(Packet::decode_v4(&b, &Auth::Md5(vec![(1, b"key".to_vec())])).is_err());
    }

    #[test]
    fn ng_roundtrip_and_request() {
        let p = pkt(true);
        assert_eq!(Packet::decode_ng(&p.encode_ng()).unwrap(), p);
        let r = Packet { cmd: CMD_REQUEST, version: 1, rtes: vec![Rte { net: None, tag: 0, metric: 16, next_hop: None }] };
        assert_eq!(Packet::decode_ng(&r.encode_ng()).unwrap().rtes[0].net, None);
    }
}
