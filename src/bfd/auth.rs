//! BFD authentication (RFC 5880 sections 4.2-4.4 and 6.7): simple password,
//! keyed / meticulous keyed MD5 and SHA1.

use md5::{Digest, Md5};
use sha1::Sha1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum AuthType {
    #[default]
    None,
    Simple,
    KeyedMd5,
    MeticulousMd5,
    KeyedSha1,
    MeticulousSha1,
}

impl AuthType {
    fn code(self) -> u8 {
        self as u8
    }
    fn from(c: u8) -> Option<AuthType> {
        Some(match c {
            1 => AuthType::Simple,
            2 => AuthType::KeyedMd5,
            3 => AuthType::MeticulousMd5,
            4 => AuthType::KeyedSha1,
            5 => AuthType::MeticulousSha1,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            AuthType::None => "none",
            AuthType::Simple => "simple",
            AuthType::KeyedMd5 => "keyed md5",
            AuthType::MeticulousMd5 => "meticulous keyed md5",
            AuthType::KeyedSha1 => "keyed sha1",
            AuthType::MeticulousSha1 => "meticulous keyed sha1",
        }
    }
    fn meticulous(self) -> bool {
        matches!(self, AuthType::MeticulousMd5 | AuthType::MeticulousSha1)
    }
    /// Digest length, 0 for simple password.
    fn dlen(self) -> usize {
        match self {
            AuthType::KeyedMd5 | AuthType::MeticulousMd5 => 16,
            AuthType::KeyedSha1 | AuthType::MeticulousSha1 => 20,
            _ => 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Auth {
    pub typ: AuthType,
    /// (key id, secret); the first key is used for sending
    pub keys: Vec<(u8, Vec<u8>)>,
}

/// Per-session sequence number state.
#[derive(Default)]
pub struct Seq {
    pub xmit: u32,
    pub rcv: Option<u32>,
}

fn digest(t: AuthType, data: &[u8]) -> Vec<u8> {
    if t.dlen() == 16 { Md5::digest(data).to_vec() } else { Sha1::digest(data).to_vec() }
}

impl Auth {
    pub fn enabled(&self) -> bool {
        self.typ != AuthType::None
    }

    /// Append the authentication section to a 24-byte control packet.
    pub fn sign(&self, pkt: &[u8; 24], seq: &mut Seq) -> Vec<u8> {
        let mut b = pkt.to_vec();
        let Some((id, key)) = self.keys.first().filter(|_| self.enabled()) else { return b };
        b[1] |= 0x04;
        b.push(self.typ.code());
        if self.typ == AuthType::Simple {
            let pw = &key[..key.len().clamp(1, 16)];
            b.push(3 + pw.len() as u8);
            b.push(*id);
            b.extend_from_slice(pw);
        } else {
            let n = self.typ.dlen();
            b.push(8 + n as u8);
            b.push(*id);
            b.push(0);
            // keyed: may advance occasionally; we advance per packet like meticulous
            seq.xmit = seq.xmit.wrapping_add(1);
            b.extend_from_slice(&seq.xmit.to_be_bytes());
            let mut k = key.clone();
            k.resize(n, 0);
            let at = b.len();
            b.extend_from_slice(&k);
            b[3] = b.len() as u8; // the digest covers the final length
            let d = digest(self.typ, &b);
            b[at..].copy_from_slice(&d);
        }
        b[3] = b.len() as u8;
        b
    }

    /// Verify a received packet (RFC 5880 6.7). `mult` is the received detect multiplier.
    pub fn verify(&self, b: &[u8], seq: &mut Seq, mult: u8) -> Result<(), &'static str> {
        let present = b[1] & 0x04 != 0;
        if !self.enabled() {
            return if present { Err("unexpected authentication") } else { Ok(()) };
        }
        if !present {
            return Err("authentication missing");
        }
        let len = (b[3] as usize).min(b.len());
        let a = &b[24.min(len)..len];
        if a.len() < 3 || AuthType::from(a[0]) != Some(self.typ) {
            return Err("wrong authentication type");
        }
        if a[1] as usize != a.len() {
            return Err("bad authentication length");
        }
        let Some((_, key)) = self.keys.iter().find(|(id, _)| *id == a[2]) else {
            return Err("unknown key id");
        };
        if self.typ == AuthType::Simple {
            return if &a[3..] == &key[..key.len().clamp(1, 16)] { Ok(()) } else { Err("wrong password") };
        }
        let n = self.typ.dlen();
        if a.len() != 8 + n {
            return Err("bad authentication length");
        }
        let rseq = u32::from_be_bytes([a[4], a[5], a[6], a[7]]);
        if let Some(last) = seq.rcv {
            // window [last, last + 3*mult] (keyed) or (last, ...] (meticulous), mod 2^32
            let d = rseq.wrapping_sub(last);
            let ok = if self.typ.meticulous() { d >= 1 } else { true } && d <= 3 * mult as u32;
            if !ok {
                return Err("sequence number out of window");
            }
        }
        let mut m = b[..len].to_vec();
        let mut k = key.clone();
        k.resize(n, 0);
        m[len - n..].copy_from_slice(&k);
        if digest(self.typ, &m) != a[8..] {
            return Err("wrong digest");
        }
        seq.rcv = Some(rseq);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_all_types() {
        let pkt = [0x20, 0xC0, 3, 24, 0, 0, 0, 1, 0, 0, 0, 2, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for t in [AuthType::Simple, AuthType::KeyedMd5, AuthType::MeticulousMd5, AuthType::KeyedSha1, AuthType::MeticulousSha1] {
            let a = Auth { typ: t, keys: vec![(7, b"secret".to_vec())] };
            let (mut tx, mut rx) = (Seq::default(), Seq::default());
            let b = a.sign(&pkt, &mut tx);
            assert_eq!(a.verify(&b, &mut rx, 3), Ok(()), "{t:?}");
            if t != AuthType::Simple {
                // replay of the same packet: fine for keyed, rejected for meticulous
                assert_eq!(a.verify(&b, &mut rx, 3).is_ok(), !t.meticulous(), "{t:?} replay");
            }
            let wrong = Auth { typ: t, keys: vec![(7, b"other".to_vec())] };
            assert!(wrong.verify(&b, &mut Seq::default(), 3).is_err(), "{t:?} wrong key");
            assert!(Auth::default().verify(&b, &mut Seq::default(), 3).is_err());
        }
    }
}
