//! Router Advertisement messages (RFC 4861 4.2, RFC 4191 route info, RFC 8106 RDNSS/DNSSL).

use std::net::Ipv6Addr;

pub const ICMP6_RS: u8 = 133;
pub const ICMP6_RA: u8 = 134;

#[derive(Clone, Debug, PartialEq)]
pub struct PrefixOpt {
    pub prefix: Ipv6Addr,
    pub len: u8,
    pub onlink: bool,
    pub autonomous: bool,
    pub valid: u32,
    pub preferred: u32,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Ra {
    pub hop_limit: u8,
    pub managed: bool,
    pub other: bool,
    /// default router preference: -1 low, 0 medium, 1 high
    pub preference: i8,
    pub lifetime: u16,
    pub reachable: u32,
    pub retrans: u32,
    pub mac: Option<[u8; 6]>,
    pub mtu: u32,
    pub prefixes: Vec<PrefixOpt>,
    /// (lifetime, servers)
    pub rdnss: Vec<(u32, Vec<Ipv6Addr>)>,
    /// (lifetime, domains)
    pub dnssl: Vec<(u32, Vec<String>)>,
    /// RFC 4191: (prefix, len, preference, lifetime)
    pub routes: Vec<(Ipv6Addr, u8, i8, u32)>,
}

fn prf(p: i8) -> u8 {
    match p {
        1 => 0b01,
        -1 => 0b11,
        _ => 0b00,
    }
}

/// Encode a DNS name list in wire format, padded to 8 bytes (RFC 8106 5.2).
fn dns_names(names: &[String]) -> Vec<u8> {
    let mut b = Vec::new();
    for n in names {
        for l in n.trim_end_matches('.').split('.').filter(|l| !l.is_empty()) {
            b.push(l.len().min(63) as u8);
            b.extend_from_slice(&l.as_bytes()[..l.len().min(63)]);
        }
        b.push(0);
    }
    b
}

impl Ra {
    /// ICMPv6 message; the checksum is left 0 (the kernel fills it on raw ICMPv6 sockets).
    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![ICMP6_RA, 0, 0, 0, self.hop_limit];
        b.push(((self.managed as u8) << 7) | ((self.other as u8) << 6) | (prf(self.preference) << 3));
        b.extend_from_slice(&self.lifetime.to_be_bytes());
        b.extend_from_slice(&self.reachable.to_be_bytes());
        b.extend_from_slice(&self.retrans.to_be_bytes());
        if let Some(m) = self.mac {
            b.extend_from_slice(&[1, 1]);
            b.extend_from_slice(&m);
        }
        if self.mtu > 0 {
            b.extend_from_slice(&[5, 1, 0, 0]);
            b.extend_from_slice(&self.mtu.to_be_bytes());
        }
        for p in &self.prefixes {
            b.extend_from_slice(&[3, 4, p.len, ((p.onlink as u8) << 7) | ((p.autonomous as u8) << 6)]);
            b.extend_from_slice(&p.valid.to_be_bytes());
            b.extend_from_slice(&p.preferred.to_be_bytes());
            b.extend_from_slice(&[0; 4]);
            b.extend_from_slice(&p.prefix.octets());
        }
        for (pfx, len, pr, life) in &self.routes {
            // prefix length 0..=64 fits in 8 bytes, otherwise 16
            let n = if *len == 0 { 0 } else if *len <= 64 { 8 } else { 16 };
            b.extend_from_slice(&[24, 1 + (n / 8) as u8, *len, prf(*pr) << 3]);
            b.extend_from_slice(&life.to_be_bytes());
            b.extend_from_slice(&pfx.octets()[..n]);
        }
        for (life, servers) in &self.rdnss {
            if servers.is_empty() {
                continue;
            }
            b.extend_from_slice(&[25, 1 + 2 * servers.len() as u8, 0, 0]);
            b.extend_from_slice(&life.to_be_bytes());
            for s in servers {
                b.extend_from_slice(&s.octets());
            }
        }
        for (life, names) in &self.dnssl {
            let mut d = dns_names(names);
            while (d.len() + 8) % 8 != 0 {
                d.push(0);
            }
            b.extend_from_slice(&[31, ((d.len() + 8) / 8) as u8, 0, 0]);
            b.extend_from_slice(&life.to_be_bytes());
            b.extend_from_slice(&d);
        }
        b
    }
}

/// Parse a Router Solicitation: returns the source link-layer address if present.
/// None if the message is not a valid RS (RFC 4861 6.1.1).
pub fn parse_rs(b: &[u8]) -> Option<Option<[u8; 6]>> {
    if b.len() < 8 || b[0] != ICMP6_RS || b[1] != 0 {
        return None;
    }
    let mut o = &b[8..];
    let mut mac = None;
    while o.len() >= 2 {
        let len = o[1] as usize * 8;
        if len == 0 || len > o.len() {
            return None;
        }
        if o[0] == 1 && len == 8 {
            mac = Some(<[u8; 6]>::try_from(&o[2..8]).unwrap());
        }
        o = &o[len..];
    }
    Some(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_layout() {
        let ra = Ra {
            hop_limit: 64,
            managed: true,
            preference: 1,
            lifetime: 1800,
            mac: Some([2, 0, 0, 0, 0, 1]),
            mtu: 1500,
            prefixes: vec![PrefixOpt { prefix: "2001:db8::".parse().unwrap(), len: 64, onlink: true, autonomous: true, valid: 86400, preferred: 14400 }],
            rdnss: vec![(600, vec!["2001:db8::53".parse().unwrap()])],
            dnssl: vec![(600, vec!["example.org".into()])],
            routes: vec![("2001:db8:1::".parse().unwrap(), 48, 0, 600)],
            ..Default::default()
        };
        let b = ra.encode();
        assert_eq!(&b[..8], &[134, 0, 0, 0, 64, 0x88, 0x07, 0x08]);
        // options: SLLA(8) MTU(8) PI(32) RIO(16) RDNSS(24) DNSSL(8 + 16)
        assert_eq!(b.len(), 16 + 8 + 8 + 32 + 16 + 24 + 24);
        assert_eq!(&b[16..18], &[1, 1]);
        assert_eq!(&b[32..36], &[3, 4, 64, 0xc0]);
        // every option length is a multiple of 8 and the chain is consistent
        let mut o = &b[16..];
        while !o.is_empty() {
            let l = o[1] as usize * 8;
            assert!(l > 0 && l <= o.len());
            o = &o[l..];
        }
    }

    #[test]
    fn rs_parse() {
        let rs = [133, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 0, 0, 0, 0, 9];
        assert_eq!(parse_rs(&rs), Some(Some([2, 0, 0, 0, 0, 9])));
        assert_eq!(parse_rs(&rs[..8]), Some(None));
        assert_eq!(parse_rs(&[133, 0, 0, 0, 0, 0, 0, 0, 1, 0]), None);
    }
}
