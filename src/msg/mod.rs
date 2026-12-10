//! BGP message framing (RFC 4271) + OPEN/NOTIFICATION/KEEPALIVE/ROUTE-REFRESH.

pub mod caps;
pub mod update;
pub mod update_attrs;

pub use caps::*;
pub use update::*;

pub const MARKER: [u8; 16] = [0xFF; 16];
pub const HDR_LEN: usize = 19;
pub const MAX_LEN: usize = 4096;
pub const MAX_EXT_LEN: usize = 65535;

pub const T_OPEN: u8 = 1;
pub const T_UPDATE: u8 = 2;
pub const T_NOTIFICATION: u8 = 3;
pub const T_KEEPALIVE: u8 = 4;
pub const T_ROUTE_REFRESH: u8 = 5;

#[derive(Clone, Debug, PartialEq)]
pub struct Open {
    pub version: u8,
    pub asn: u32,
    pub hold_time: u16,
    pub router_id: u32,
    pub caps: Vec<Cap>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Notification {
    pub code: u8,
    pub subcode: u8,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RouteRefresh {
    pub afi: u16,
    pub subtype: u8, // 0 normal, 1 BoRR, 2 EoRR
    pub safi: u8,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Message {
    Open(Open),
    Update(Update),
    Notification(Notification),
    Keepalive,
    RouteRefresh(RouteRefresh),
}

/// Error raised while parsing; maps to a NOTIFICATION.
#[derive(Clone, Debug, PartialEq)]
pub struct ProtoError {
    pub code: u8,
    pub subcode: u8,
    pub data: Vec<u8>,
    pub msg: String,
}

impl ProtoError {
    pub fn new(code: u8, subcode: u8, msg: impl Into<String>) -> Self {
        ProtoError { code, subcode, data: Vec::new(), msg: msg.into() }
    }
    pub fn with_data(mut self, d: Vec<u8>) -> Self {
        self.data = d;
        self
    }
}

impl std::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.msg, notif_name(self.code, self.subcode))
    }
}

pub fn notif_name(code: u8, sub: u8) -> String {
    let c = match code {
        1 => "Invalid message header",
        2 => "Invalid OPEN message",
        3 => "Invalid UPDATE message",
        4 => "Hold timer expired",
        5 => "Finite state machine error",
        6 => "Cease",
        7 => "ROUTE-REFRESH message error",
        _ => "Unknown error",
    };
    let s = match (code, sub) {
        (1, 1) => "Connection not synchronized",
        (1, 2) => "Bad message length",
        (1, 3) => "Bad message type",
        (2, 1) => "Unsupported version number",
        (2, 2) => "Bad peer AS",
        (2, 3) => "Bad BGP identifier",
        (2, 4) => "Unsupported optional parameter",
        (2, 6) => "Unacceptable hold time",
        (2, 7) => "Required capability missing",
        (2, 11) => "Role mismatch",
        (3, 1) => "Malformed attribute list",
        (3, 2) => "Unrecognized well-known attribute",
        (3, 3) => "Missing mandatory attribute",
        (3, 4) => "Invalid attribute flags",
        (3, 5) => "Invalid attribute length",
        (3, 6) => "Invalid ORIGIN attribute",
        (3, 8) => "Invalid NEXT_HOP attribute",
        (3, 9) => "Optional attribute error",
        (3, 10) => "Invalid network field",
        (3, 11) => "Malformed AS_PATH",
        (6, 1) => "Maximum number of prefixes reached",
        (6, 2) => "Administrative shutdown",
        (6, 3) => "Peer de-configured",
        (6, 4) => "Administrative reset",
        (6, 5) => "Connection rejected",
        (6, 6) => "Other configuration change",
        (6, 7) => "Connection collision resolution",
        (6, 8) => "Out of resources",
        (6, 9) => "Hard reset",
        (6, 10) => "BFD session down",
        _ => "",
    };
    if s.is_empty() { c.to_string() } else { format!("{c}: {s}") }
}

pub fn frame(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(HDR_LEN + body.len());
    v.extend_from_slice(&MARKER);
    v.extend_from_slice(&((HDR_LEN + body.len()) as u16).to_be_bytes());
    v.push(typ);
    v.extend_from_slice(body);
    v
}

/// Check header in `buf`; returns total message length if a full message is present.
pub fn check_header(buf: &[u8], max_len: usize) -> Result<Option<usize>, ProtoError> {
    if buf.len() < HDR_LEN {
        return Ok(None);
    }
    if buf[..16] != MARKER {
        return Err(ProtoError::new(1, 1, "bad marker"));
    }
    let len = u16::from_be_bytes([buf[16], buf[17]]) as usize;
    if len < HDR_LEN || len > max_len {
        return Err(ProtoError::new(1, 2, format!("bad length {len}")).with_data(buf[16..18].to_vec()));
    }
    Ok(if buf.len() >= len { Some(len) } else { None })
}

impl Message {
    pub fn encode(&self, ctx: &Ctx) -> Vec<u8> {
        match self {
            Message::Open(o) => frame(T_OPEN, &o.encode()),
            Message::Update(u) => frame(T_UPDATE, &u.encode(ctx)),
            Message::Notification(n) => {
                let mut b = vec![n.code, n.subcode];
                b.extend_from_slice(&n.data);
                frame(T_NOTIFICATION, &b)
            }
            Message::Keepalive => frame(T_KEEPALIVE, &[]),
            Message::RouteRefresh(r) => {
                let mut b = r.afi.to_be_bytes().to_vec();
                b.push(r.subtype);
                b.push(r.safi);
                frame(T_ROUTE_REFRESH, &b)
            }
        }
    }

    /// Decode one complete message (header included).
    pub fn decode(m: &[u8], ctx: &Ctx) -> Result<Message, ProtoError> {
        let typ = m[18];
        let body = &m[HDR_LEN..];
        match typ {
            T_OPEN => Ok(Message::Open(Open::decode(body)?)),
            T_UPDATE => Ok(Message::Update(Update::decode(body, ctx)?)),
            T_NOTIFICATION => {
                if body.len() < 2 {
                    return Err(ProtoError::new(1, 2, "short notification"));
                }
                Ok(Message::Notification(Notification {
                    code: body[0],
                    subcode: body[1],
                    data: body[2..].to_vec(),
                }))
            }
            T_KEEPALIVE => {
                if !body.is_empty() {
                    return Err(ProtoError::new(1, 2, "keepalive with body"));
                }
                Ok(Message::Keepalive)
            }
            T_ROUTE_REFRESH => {
                if body.len() != 4 {
                    return Err(ProtoError::new(7, 1, "bad route refresh length"));
                }
                Ok(Message::RouteRefresh(RouteRefresh {
                    afi: u16::from_be_bytes([body[0], body[1]]),
                    subtype: body[2],
                    safi: body[3],
                }))
            }
            t => Err(ProtoError::new(1, 3, format!("bad type {t}")).with_data(vec![t])),
        }
    }
}

impl Open {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![self.version];
        let as2 = if self.asn > 0xFFFF { 23456u16 } else { self.asn as u16 };
        b.extend_from_slice(&as2.to_be_bytes());
        b.extend_from_slice(&self.hold_time.to_be_bytes());
        b.extend_from_slice(&self.router_id.to_be_bytes());
        let mut capbuf = Vec::new();
        for c in &self.caps {
            c.encode(&mut capbuf);
        }
        if capbuf.len() + 2 <= 255 {
            if capbuf.is_empty() {
                b.push(0);
            } else {
                b.push((capbuf.len() + 2) as u8);
                b.push(2);
                b.push(capbuf.len() as u8);
                b.extend_from_slice(&capbuf);
            }
        } else {
            // RFC 9072 extended optional parameters length
            b.push(255);
            b.push(255);
            b.extend_from_slice(&((capbuf.len() + 3) as u16).to_be_bytes());
            b.push(2);
            b.extend_from_slice(&(capbuf.len() as u16).to_be_bytes());
            b.extend_from_slice(&capbuf);
        }
        b
    }

    pub fn decode(b: &[u8]) -> Result<Open, ProtoError> {
        if b.len() < 10 {
            return Err(ProtoError::new(1, 2, "short OPEN"));
        }
        let version = b[0];
        if version != 4 {
            return Err(ProtoError::new(2, 1, "unsupported version").with_data(vec![0, 4]));
        }
        let mut asn = u16::from_be_bytes([b[1], b[2]]) as u32;
        let hold_time = u16::from_be_bytes([b[3], b[4]]);
        let router_id = u32::from_be_bytes([b[5], b[6], b[7], b[8]]);
        let mut oplen = b[9] as usize;
        let mut p = &b[10..];
        let mut ext = false;
        if oplen == 255 && p.first() == Some(&255) {
            if p.len() < 3 {
                return Err(ProtoError::new(2, 0, "bad extended opt params"));
            }
            ext = true;
            oplen = u16::from_be_bytes([p[1], p[2]]) as usize;
            p = &p[3..];
        }
        if p.len() != oplen {
            return Err(ProtoError::new(2, 0, "bad optional parameters length"));
        }
        let mut caps = Vec::new();
        while !p.is_empty() {
            let (ptype, plen, hl) = if ext {
                if p.len() < 3 {
                    return Err(ProtoError::new(2, 0, "truncated param"));
                }
                (p[0], u16::from_be_bytes([p[1], p[2]]) as usize, 3)
            } else {
                if p.len() < 2 {
                    return Err(ProtoError::new(2, 0, "truncated param"));
                }
                (p[0], p[1] as usize, 2)
            };
            if p.len() < hl + plen {
                return Err(ProtoError::new(2, 0, "truncated param"));
            }
            let pv = &p[hl..hl + plen];
            if ptype != 2 {
                return Err(ProtoError::new(2, 4, "unsupported optional parameter"));
            }
            Cap::decode_all(pv, &mut caps)?;
            p = &p[hl + plen..];
        }
        for c in &caps {
            if let Cap::As4(a) = c {
                asn = *a;
            }
        }
        if hold_time == 1 || hold_time == 2 {
            return Err(ProtoError::new(2, 6, "unacceptable hold time"));
        }
        Ok(Open { version, asn, hold_time, router_id, caps })
    }
}

#[cfg(test)]
mod tests;
