//! BFD control packet (RFC 5880 section 4.1), without authentication.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BState {
    AdminDown = 0,
    Down = 1,
    Init = 2,
    Up = 3,
}

impl BState {
    pub fn from(v: u8) -> BState {
        match v & 3 {
            0 => BState::AdminDown,
            1 => BState::Down,
            2 => BState::Init,
            _ => BState::Up,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            BState::AdminDown => "AdminDown",
            BState::Down => "Down",
            BState::Init => "Init",
            BState::Up => "Up",
        }
    }
}

pub const DIAG_NONE: u8 = 0;
pub const DIAG_EXPIRED: u8 = 1;
pub const DIAG_NEIGHBOR_DOWN: u8 = 3;
pub const DIAG_ADMIN_DOWN: u8 = 7;

pub fn diag_name(d: u8) -> &'static str {
    match d {
        0 => "No diagnostic",
        1 => "Control detection time expired",
        2 => "Echo function failed",
        3 => "Neighbor signaled session down",
        4 => "Forwarding plane reset",
        5 => "Path down",
        6 => "Concatenated path down",
        7 => "Administratively down",
        8 => "Reverse concatenated path down",
        _ => "Unknown",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    pub diag: u8,
    pub state: BState,
    pub poll: bool,
    pub fin: bool,
    pub demand: bool,
    pub mult: u8,
    pub my_disc: u32,
    pub your_disc: u32,
    /// microseconds
    pub des_min_tx: u32,
    pub req_min_rx: u32,
    pub req_min_echo_rx: u32,
}

impl Packet {
    pub fn encode(&self) -> [u8; 24] {
        let mut b = [0u8; 24];
        b[0] = (1 << 5) | (self.diag & 0x1f);
        b[1] = ((self.state as u8) << 6) | ((self.poll as u8) << 5) | ((self.fin as u8) << 4) | ((self.demand as u8) << 1);
        b[2] = self.mult;
        b[3] = 24;
        b[4..8].copy_from_slice(&self.my_disc.to_be_bytes());
        b[8..12].copy_from_slice(&self.your_disc.to_be_bytes());
        b[12..16].copy_from_slice(&self.des_min_tx.to_be_bytes());
        b[16..20].copy_from_slice(&self.req_min_rx.to_be_bytes());
        b[20..24].copy_from_slice(&self.req_min_echo_rx.to_be_bytes());
        b
    }

    /// Decode and apply the reception checks of RFC 5880 section 6.8.6.
    pub fn decode(b: &[u8]) -> Result<Packet, &'static str> {
        if b.len() < 24 {
            return Err("packet too short");
        }
        if b[0] >> 5 != 1 {
            return Err("unsupported version");
        }
        let len = b[3] as usize;
        if len < 24 || len > b.len() {
            return Err("bad length");
        }
        let auth = b[1] & 0x04 != 0;
        if auth {
            return Err("authentication not supported");
        }
        let be = |o: usize| u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let p = Packet {
            diag: b[0] & 0x1f,
            state: BState::from(b[1] >> 6),
            poll: b[1] & 0x20 != 0,
            fin: b[1] & 0x10 != 0,
            demand: b[1] & 0x02 != 0,
            mult: b[2],
            my_disc: be(4),
            your_disc: be(8),
            des_min_tx: be(12),
            req_min_rx: be(16),
            req_min_echo_rx: be(20),
        };
        if b[1] & 0x01 != 0 {
            return Err("multipoint bit set");
        }
        if p.mult == 0 {
            return Err("zero detect multiplier");
        }
        if p.my_disc == 0 {
            return Err("zero my discriminator");
        }
        if p.your_disc == 0 && !matches!(p.state, BState::Down | BState::AdminDown) {
            return Err("zero your discriminator");
        }
        if p.poll && p.fin {
            return Err("poll and final both set");
        }
        Ok(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        let p = Packet {
            diag: DIAG_EXPIRED,
            state: BState::Up,
            poll: true,
            fin: false,
            demand: false,
            mult: 5,
            my_disc: 7,
            your_disc: 9,
            des_min_tx: 100_000,
            req_min_rx: 10_000,
            req_min_echo_rx: 0,
        };
        assert_eq!(Packet::decode(&p.encode()).unwrap(), p);
        let mut bad = p.encode();
        bad[2] = 0;
        assert!(Packet::decode(&bad).is_err());
    }
}
