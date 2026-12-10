//! Network address / prefix primitives (IPv4 + IPv6).

use std::cmp::Ordering;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Afi {
    Ipv4,
    Ipv6,
}

impl Afi {
    pub fn max_len(self) -> u8 {
        match self {
            Afi::Ipv4 => 32,
            Afi::Ipv6 => 128,
        }
    }
    pub fn of(ip: &IpAddr) -> Afi {
        match ip {
            IpAddr::V4(_) => Afi::Ipv4,
            IpAddr::V6(_) => Afi::Ipv6,
        }
    }
    pub fn code(self) -> u16 {
        match self {
            Afi::Ipv4 => 1,
            Afi::Ipv6 => 2,
        }
    }
    pub fn from_code(c: u16) -> Option<Afi> {
        match c {
            1 => Some(Afi::Ipv4),
            2 => Some(Afi::Ipv6),
            _ => None,
        }
    }
}

pub fn ip_to_u128(ip: &IpAddr) -> u128 {
    match ip {
        IpAddr::V4(a) => u32::from(*a) as u128,
        IpAddr::V6(a) => u128::from(*a),
    }
}

pub fn u128_to_ip(afi: Afi, v: u128) -> IpAddr {
    match afi {
        Afi::Ipv4 => IpAddr::V4(Ipv4Addr::from(v as u32)),
        Afi::Ipv6 => IpAddr::V6(Ipv6Addr::from(v)),
    }
}

pub fn mask_ip(ip: &IpAddr, len: u8) -> IpAddr {
    let afi = Afi::of(ip);
    let bits = afi.max_len() as u32;
    let v = ip_to_u128(ip);
    let len = len as u32;
    let masked = if len == 0 {
        0
    } else if len >= bits {
        v
    } else {
        let m: u128 = if bits == 128 {
            !0u128 << (128 - len)
        } else {
            ((!0u32) << (32 - len)) as u128
        };
        v & m
    };
    u128_to_ip(afi, masked)
}

/// An IP prefix. Always stored in canonical (masked) form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Prefix {
    pub addr: IpAddr,
    pub len: u8,
}

impl Prefix {
    pub fn new(addr: IpAddr, len: u8) -> Prefix {
        let len = len.min(Afi::of(&addr).max_len());
        Prefix { addr: mask_ip(&addr, len), len }
    }
    pub fn afi(&self) -> Afi {
        Afi::of(&self.addr)
    }
    pub fn host(addr: IpAddr) -> Prefix {
        let l = Afi::of(&addr).max_len();
        Prefix { addr, len: l }
    }
    /// Does `self` contain (or equal) `other`?
    pub fn contains(&self, other: &Prefix) -> bool {
        self.afi() == other.afi()
            && other.len >= self.len
            && mask_ip(&other.addr, self.len) == self.addr
    }
    pub fn contains_ip(&self, ip: &IpAddr) -> bool {
        Afi::of(ip) == self.afi() && mask_ip(ip, self.len) == self.addr
    }
    /// Number of bytes needed to encode the prefix bits.
    pub fn byte_len(&self) -> usize {
        (self.len as usize).div_ceil(8)
    }
    pub fn addr_bytes(&self) -> Vec<u8> {
        match self.addr {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        }
    }
    pub fn from_bytes(afi: Afi, bytes: &[u8], len: u8) -> Option<Prefix> {
        if len > afi.max_len() {
            return None;
        }
        let n = (len as usize).div_ceil(8);
        if bytes.len() < n {
            return None;
        }
        let addr = match afi {
            Afi::Ipv4 => {
                let mut b = [0u8; 4];
                b[..n].copy_from_slice(&bytes[..n]);
                IpAddr::V4(Ipv4Addr::from(b))
            }
            Afi::Ipv6 => {
                let mut b = [0u8; 16];
                b[..n].copy_from_slice(&bytes[..n]);
                IpAddr::V6(Ipv6Addr::from(b))
            }
        };
        Some(Prefix::new(addr, len))
    }
    /// Bit at position i (0 = most significant).
    pub fn bit(&self, i: u8) -> bool {
        let v = ip_to_u128(&self.addr);
        let bits = self.afi().max_len();
        (v >> (bits - 1 - i)) & 1 == 1
    }
}

impl Ord for Prefix {
    fn cmp(&self, other: &Self) -> Ordering {
        self.afi()
            .cmp(&other.afi())
            .then_with(|| ip_to_u128(&self.addr).cmp(&ip_to_u128(&other.addr)))
            .then_with(|| self.len.cmp(&other.len))
    }
}
impl PartialOrd for Prefix {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl FromStr for Prefix {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (a, l) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (s, None),
        };
        let addr: IpAddr = a.parse().map_err(|_| format!("invalid address '{a}'"))?;
        let len = match l {
            Some(l) => l.parse::<u8>().map_err(|_| format!("invalid length '{l}'"))?,
            None => Afi::of(&addr).max_len(),
        };
        if len > Afi::of(&addr).max_len() {
            return Err(format!("prefix length {len} too long"));
        }
        Ok(Prefix::new(addr, len))
    }
}

/// Router ID / quad-dotted 32-bit value.
pub fn fmt_quad(v: u32) -> String {
    Ipv4Addr::from(v).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn prefix_basic() {
        let p: Prefix = "10.1.2.3/8".parse().unwrap();
        assert_eq!(p.to_string(), "10.0.0.0/8");
        let q: Prefix = "10.20.0.0/16".parse().unwrap();
        assert!(p.contains(&q));
        assert!(!q.contains(&p));
        let v6: Prefix = "2001:db8::1/32".parse().unwrap();
        assert_eq!(v6.to_string(), "2001:db8::/32");
        assert_eq!(v6.byte_len(), 4);
        let r = Prefix::from_bytes(Afi::Ipv6, &v6.addr_bytes(), 32).unwrap();
        assert_eq!(r, v6);
    }
}
