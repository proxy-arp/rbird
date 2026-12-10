//! OSPF interface state and DR/BDR election (RFC 2328 9).

use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IfState {
    Down,
    Loopback,
    Waiting,
    PtP,
    DrOther,
    Backup,
    Dr,
}

impl IfState {
    pub fn name(self) -> &'static str {
        match self {
            IfState::Down => "Down",
            IfState::Loopback => "Loopback",
            IfState::Waiting => "Waiting",
            IfState::PtP => "PtP",
            IfState::DrOther => "DROther",
            IfState::Backup => "Backup",
            IfState::Dr => "DR",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IfType {
    Broadcast,
    PtP,
    /// broadcast-capable link treated as point-to-multipoint (no DR)
    PtMp,
}

/// One router eligible for election: (router id, interface address, priority, declared DR, declared BDR).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Candidate {
    pub rid: u32,
    pub addr: Ipv4Addr,
    pub prio: u8,
    pub dr: Ipv4Addr,
    pub bdr: Ipv4Addr,
}

const NONE: Ipv4Addr = Ipv4Addr::UNSPECIFIED;

fn best<'a>(c: impl Iterator<Item = &'a Candidate>) -> Option<&'a Candidate> {
    c.max_by_key(|x| (x.prio, x.rid))
}

/// RFC 2328 9.4: elect (DR, BDR) addresses. `me` must be in `cands` (with our current view of DR/BDR);
/// only routers in state >= 2-Way with priority > 0 should be candidates.
pub fn elect(me: u32, cands: &[Candidate]) -> (Ipv4Addr, Ipv4Addr) {
    let mut cs: Vec<Candidate> = cands.iter().filter(|c| c.prio > 0).copied().collect();
    let round = |cs: &[Candidate]| -> (Ipv4Addr, Ipv4Addr) {
        // BDR: among routers not declaring themselves DR; prefer those declaring themselves BDR
        let not_dr: Vec<&Candidate> = cs.iter().filter(|c| c.dr != c.addr).collect();
        let bdr = best(not_dr.iter().copied().filter(|c| c.bdr == c.addr)).or_else(|| best(not_dr.iter().copied())).map(|c| c.addr).unwrap_or(NONE);
        let dr = best(cs.iter().filter(|c| c.dr == c.addr)).map(|c| c.addr).unwrap_or(bdr);
        (dr, bdr)
    };
    let (mut dr, mut bdr) = round(&cs);
    if let Some(m) = cs.iter().position(|c| c.rid == me) {
        let my_addr = cs[m].addr;
        let was = (cs[m].dr == my_addr, cs[m].bdr == my_addr);
        let now = (dr == my_addr, bdr == my_addr);
        if was != now {
            // step 4: our role changed, repeat with the new declarations
            cs[m].dr = dr;
            cs[m].bdr = bdr;
            (dr, bdr) = round(&cs);
        }
    }
    // a DR is never also BDR
    if dr == bdr && dr != NONE {
        bdr = NONE;
    }
    (dr, bdr)
}

/// Interface state from the election result.
pub fn state_after(my_addr: Ipv4Addr, dr: Ipv4Addr, bdr: Ipv4Addr) -> IfState {
    if dr == my_addr {
        IfState::Dr
    } else if bdr == my_addr {
        IfState::Backup
    } else {
        IfState::DrOther
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(rid: u32, prio: u8, dr: u8, bdr: u8) -> Candidate {
        let a = |x: u8| if x == 0 { NONE } else { Ipv4Addr::new(10, 0, 0, x) };
        Candidate { rid, addr: a(rid as u8), prio, dr: a(dr), bdr: a(bdr) }
    }

    #[test]
    fn fresh_election() {
        // nobody declared anything: highest becomes BDR, then DR (steps 2-4)
        let (dr, bdr) = elect(3, &[c(1, 1, 0, 0), c(2, 1, 0, 0), c(3, 1, 0, 0)]);
        assert_eq!((dr, bdr), (Ipv4Addr::new(10, 0, 0, 3), Ipv4Addr::new(10, 0, 0, 2)));
    }

    #[test]
    fn existing_dr_is_kept() {
        // router 9 joins with a higher id; DR 1 and BDR 2 stay (no preemption)
        let (dr, bdr) = elect(9, &[c(1, 1, 1, 2), c(2, 1, 1, 2), c(9, 1, 0, 0)]);
        assert_eq!((dr, bdr), (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)));
    }

    #[test]
    fn priority_zero_never_elected() {
        let (dr, bdr) = elect(5, &[c(5, 0, 0, 0), c(1, 1, 0, 0)]);
        assert_eq!((dr, bdr), (Ipv4Addr::new(10, 0, 0, 1), NONE));
    }
}
