//! `mrtdump`: BGP4MP records of received BGP messages and session state changes
//! (RFC 6396 section 4.4, RFC 8050 ADD-PATH subtypes).

use super::record;
use std::fs::File;
use std::io::Write;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub const BGP4MP: u16 = 16;
pub const STATE_CHANGE_AS4: u16 = 5;
pub const MESSAGE_AS4: u16 = 4;
pub const MESSAGE_AS4_ADDPATH: u16 = 9;

/// BGP FSM state codes used in STATE_CHANGE records.
pub const IDLE: u16 = 1;
pub const CONNECT: u16 = 2;
pub const ACTIVE: u16 = 3;
pub const OPENSENT: u16 = 4;
pub const OPENCONFIRM: u16 = 5;
pub const ESTABLISHED: u16 = 6;

/// What to dump (`mrtdump protocols { states, messages }` / `mrtdump all|off`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags {
    pub states: bool,
    pub messages: bool,
}

impl Flags {
    pub fn any(&self) -> bool {
        self.states || self.messages
    }
}

struct Writer {
    path: String,
    file: Option<File>,
    default: Flags,
}

static OUT: Mutex<Option<Writer>> = Mutex::new(None);

/// Apply the global `mrtdump "FILE"` / `mrtdump protocols` settings (startup and reconfigure).
pub fn configure(path: Option<&str>, default: Flags) {
    let mut g = OUT.lock().unwrap();
    match path {
        Some(p) => {
            let p = super::proto::expand_filename(p, "", SystemTime::now());
            let same = g.as_ref().is_some_and(|w| w.path == p);
            if same {
                g.as_mut().unwrap().default = default;
            } else {
                *g = Some(Writer { path: p, file: None, default });
            }
        }
        None => *g = None,
    }
}

fn write(rec: &[u8]) {
    let mut g = OUT.lock().unwrap();
    let Some(w) = g.as_mut() else { return };
    if w.file.is_none() {
        match std::fs::OpenOptions::new().create(true).append(true).open(&w.path) {
            Ok(f) => w.file = Some(f),
            Err(e) => {
                log::error!("mrtdump: cannot open {}: {e}", w.path);
                *g = None;
                return;
            }
        }
    }
    if let Err(e) = w.file.as_mut().unwrap().write_all(rec) {
        log::error!("mrtdump: write to {} failed: {e}", w.path);
        w.file = None;
    }
}

/// Per-session dump context.
pub struct Tap {
    flags: Flags,
    local_as: u32,
    peer_as: AtomicU32,
    peer: IpAddr,
    local: IpAddr,
    addpath: AtomicBool,
    state: AtomicU16,
}

/// Create a tap for one BGP session, or None when nothing is to be dumped.
/// `proto` is the protocol's own `mrtdump` setting, overriding the global default.
pub fn tap(proto: Option<Flags>, local_as: u32, peer_as: u32, peer: IpAddr, local: IpAddr, state: u16) -> Option<Arc<Tap>> {
    let g = OUT.lock().unwrap();
    let flags = proto.unwrap_or(g.as_ref()?.default);
    if g.is_none() || !flags.any() {
        return None;
    }
    Some(Arc::new(Tap {
        flags,
        local_as,
        peer_as: AtomicU32::new(peer_as),
        peer: peer.to_canonical(),
        local: local.to_canonical(),
        addpath: AtomicBool::new(false),
        state: AtomicU16::new(state),
    }))
}

fn ts() -> u32 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as u32).unwrap_or(0)
}

impl Tap {
    /// Update after OPEN negotiation.
    pub fn negotiated(&self, peer_as: u32, addpath: bool) {
        self.peer_as.store(peer_as, Ordering::Relaxed);
        self.addpath.store(addpath, Ordering::Relaxed);
    }

    fn header(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(64);
        b.extend_from_slice(&self.peer_as.load(Ordering::Relaxed).to_be_bytes());
        b.extend_from_slice(&self.local_as.to_be_bytes());
        b.extend_from_slice(&0u16.to_be_bytes()); // interface index
        let (afi, p, l) = match (self.peer, self.local) {
            (IpAddr::V4(p), IpAddr::V4(l)) => (1u16, p.octets().to_vec(), l.octets().to_vec()),
            (p, l) => {
                let v6 = |a: IpAddr| match a {
                    IpAddr::V4(a) => a.to_ipv6_mapped().octets().to_vec(),
                    IpAddr::V6(a) => a.octets().to_vec(),
                };
                (2u16, v6(p), v6(l))
            }
        };
        b.extend_from_slice(&afi.to_be_bytes());
        b.extend_from_slice(&p);
        b.extend_from_slice(&l);
        b
    }

    /// A complete received BGP message (with marker and header).
    pub fn message(&self, frame: &[u8]) {
        if !self.flags.messages {
            return;
        }
        let mut body = self.header();
        body.extend_from_slice(frame);
        let sub = if self.addpath.load(Ordering::Relaxed) { MESSAGE_AS4_ADDPATH } else { MESSAGE_AS4 };
        let mut rec = Vec::with_capacity(body.len() + 12);
        record(&mut rec, ts(), BGP4MP, sub, &body);
        write(&rec);
    }

    /// FSM transition to `new` (no record if the state did not change).
    pub fn state(&self, new: u16) {
        let old = self.state.swap(new, Ordering::Relaxed);
        if old == new || !self.flags.states {
            return;
        }
        let mut body = self.header();
        body.extend_from_slice(&old.to_be_bytes());
        body.extend_from_slice(&new.to_be_bytes());
        let mut rec = Vec::new();
        record(&mut rec, ts(), BGP4MP, STATE_CHANGE_AS4, &body);
        write(&rec);
    }
}
