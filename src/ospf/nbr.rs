//! OSPF neighbor data structure and states (RFC 2328 10).

use super::lsa::{Lsa, LsaHdr, LsaKey};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NState {
    Down,
    Init,
    TwoWay,
    ExStart,
    Exchange,
    Loading,
    Full,
}

impl NState {
    pub fn name(self) -> &'static str {
        match self {
            NState::Down => "Down",
            NState::Init => "Init",
            NState::TwoWay => "2-Way",
            NState::ExStart => "ExStart",
            NState::Exchange => "Exchange",
            NState::Loading => "Loading",
            NState::Full => "Full",
        }
    }
}

pub struct Nbr {
    pub rid: u32,
    pub addr: Ipv4Addr,
    pub prio: u8,
    pub dr: Ipv4Addr,
    pub bdr: Ipv4Addr,
    pub options: u8,
    pub state: NState,
    pub since: Instant,
    pub dead_at: Instant,
    // database exchange
    pub master: bool,
    pub dd_seq: u32,
    /// (flags, seq, options) of the last DBD received
    pub last_rx: Option<(u8, u32, u8)>,
    /// LSA headers still to describe
    pub summary: Vec<LsaHdr>,
    /// last DBD sent (encoded body parts) for retransmission / duplicate replies
    pub last_dbd: Option<(u8, Vec<LsaHdr>)>,
    pub dd_rxmt_at: Instant,
    pub req: BTreeMap<LsaKey, LsaHdr>,
    pub req_at: Instant,
    pub rxmt: BTreeMap<LsaKey, Lsa>,
    pub rxmt_at: Instant,
    pub crypto_seq: Option<u32>,
}

impl Nbr {
    pub fn new(rid: u32, addr: Ipv4Addr, now: Instant) -> Nbr {
        Nbr {
            rid,
            addr,
            prio: 0,
            dr: Ipv4Addr::UNSPECIFIED,
            bdr: Ipv4Addr::UNSPECIFIED,
            options: 0,
            state: NState::Down,
            since: now,
            dead_at: now,
            master: false,
            dd_seq: 0,
            last_rx: None,
            summary: vec![],
            last_dbd: None,
            dd_rxmt_at: now,
            req: BTreeMap::new(),
            req_at: now,
            rxmt: BTreeMap::new(),
            rxmt_at: now,
            crypto_seq: None,
        }
    }

    pub fn set_state(&mut self, s: NState, now: Instant) {
        if s != self.state {
            self.state = s;
            self.since = now;
        }
    }

    /// Forget the database exchange (adjacency torn down or restarted).
    pub fn reset_adjacency(&mut self) {
        self.summary.clear();
        self.req.clear();
        self.rxmt.clear();
        self.last_rx = None;
        self.last_dbd = None;
    }

    pub fn is_dr(&self) -> bool {
        self.dr == self.addr
    }
    pub fn is_bdr(&self) -> bool {
        self.bdr == self.addr
    }
}
