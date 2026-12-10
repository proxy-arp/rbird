//! BFD (RFC 5880 / 5881 single-hop / 5883 multihop) engine.
//!
//! Protocols ask for a session with `request()`; the returned handle carries a watch
//! channel with the session state and removes the session when dropped. Sessions run
//! as independent tasks; incoming packets are demultiplexed by discriminator or address.

pub mod auth;
pub mod packet;
pub mod proto;
pub mod session;

use packet::BState;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

pub const PORT_SINGLE: u16 = 3784;
pub const PORT_MULTI: u16 = 4784;

/// Session timing options (microseconds, BIRD defaults).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opts {
    pub min_rx: u32,
    pub min_tx: u32,
    pub idle_tx: u32,
    pub mult: u8,
    pub passive: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Opts { min_rx: 10_000, min_tx: 100_000, idle_tx: 1_000_000, mult: 5, passive: false }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    pub peer: IpAddr,
    pub local: Option<IpAddr>,
    pub multihop: bool,
}

/// What `show bfd sessions` displays.
#[derive(Clone, Debug)]
pub struct Info {
    pub state: BState,
    pub remote_state: BState,
    pub diag: u8,
    pub remote_diag: u8,
    pub local_disc: u32,
    pub remote_disc: u32,
    pub since: SystemTime,
    /// current tx interval and detection time, microseconds
    pub tx_us: u64,
    pub detect_us: u64,
    pub owners: Vec<String>,
}

struct Sess {
    key: Key,
    info: Arc<Mutex<Info>>,
    rx: mpsc::UnboundedSender<(packet::Packet, Vec<u8>)>,
    state: watch::Receiver<BState>,
    task: tokio::task::JoinHandle<()>,
    refs: usize,
}

#[derive(Default)]
struct Engine {
    sessions: HashMap<Key, Sess>,
    by_disc: HashMap<u32, Key>,
    /// options from `protocol bfd` (interface / multihop blocks); None = defaults
    single: Opts,
    multi: Opts,
    configured: bool,
    single_auth: auth::Auth,
    multi_auth: auth::Auth,
    listen: Option<IpAddr>,
    started: bool,
}

fn eng() -> &'static Mutex<Engine> {
    static E: OnceLock<Mutex<Engine>> = OnceLock::new();
    E.get_or_init(Default::default)
}

/// Set options from the bfd protocol (called on start / reconfigure).
pub fn configure(single: Opts, multi: Opts, listen: Option<IpAddr>, auth: (auth::Auth, auth::Auth)) {
    let mut e = eng().lock().unwrap();
    e.single_auth = auth.0;
    e.multi_auth = auth.1;
    e.single = single;
    e.multi = multi;
    e.listen = listen;
    e.configured = true;
    if !e.started {
        e.started = true;
        for port in [PORT_SINGLE, PORT_MULTI] {
            tokio::spawn(listen_loop(port, listen));
        }
    }
}

pub fn is_configured() -> bool {
    eng().lock().unwrap().configured
}

async fn listen_loop(port: u16, listen: Option<IpAddr>) {
    let addrs: Vec<SocketAddr> = match listen {
        Some(a) => vec![SocketAddr::new(a, port)],
        None => vec![format!("0.0.0.0:{port}").parse().unwrap(), format!("[::]:{port}").parse().unwrap()],
    };
    for a in addrs {
        match UdpSocket::bind(a).await {
            Ok(s) => {
                tokio::spawn(async move {
                    let mut buf = [0u8; 128];
                    loop {
                        let Ok((n, from)) = s.recv_from(&mut buf).await else { continue };
                        dispatch(&buf[..n], from, port == PORT_MULTI);
                    }
                });
            }
            Err(e) => log::warn!("BFD: cannot bind {a}: {e}"),
        }
    }
}

fn dispatch(b: &[u8], from: SocketAddr, multihop: bool) {
    let p = match packet::Packet::decode(b) {
        Ok(p) => p,
        Err(e) => {
            log::debug!("BFD: bad packet from {from}: {e}");
            return;
        }
    };
    let ip = from.ip().to_canonical();
    let e = eng().lock().unwrap();
    let key = if p.your_disc != 0 {
        e.by_disc.get(&p.your_disc).cloned()
    } else {
        e.sessions.keys().find(|k| k.peer == ip && k.multihop == multihop).cloned()
    };
    match key.and_then(|k| e.sessions.get(&k)) {
        Some(s) if s.key.peer == ip => {
            let _ = s.rx.send((p, b.to_vec()));
        }
        _ => log::debug!("BFD: packet from {ip} for unknown session"),
    }
}

/// Handle to a requested session; dropping it releases the session.
pub struct Request {
    key: Key,
    owner: String,
    pub state: watch::Receiver<BState>,
}

impl Drop for Request {
    fn drop(&mut self) {
        let mut e = eng().lock().unwrap();
        let remove = match e.sessions.get_mut(&self.key) {
            Some(s) => {
                s.refs -= 1;
                s.info.lock().unwrap().owners.retain(|o| *o != self.owner);
                s.refs == 0
            }
            None => false,
        };
        if remove && let Some(s) = e.sessions.remove(&self.key) {
            let disc = s.info.lock().unwrap().local_disc;
            e.by_disc.remove(&disc);
            s.task.abort();
        }
    }
}

/// Ask for a BFD session to `key.peer` on behalf of `owner` (protocol name).
pub fn request(key: Key, owner: &str) -> Request {
    let mut e = eng().lock().unwrap();
    if let Some(s) = e.sessions.get_mut(&key) {
        s.refs += 1;
        s.info.lock().unwrap().owners.push(owner.to_string());
        return Request { key, owner: owner.to_string(), state: s.state.clone() };
    }
    let opts = if key.multihop { e.multi } else { e.single };
    let au = if key.multihop { e.multi_auth.clone() } else { e.single_auth.clone() };
    let mut disc;
    loop {
        disc = rand::random::<u32>();
        if disc != 0 && !e.by_disc.contains_key(&disc) {
            break;
        }
    }
    let info = Arc::new(Mutex::new(Info {
        state: BState::Down,
        remote_state: BState::Down,
        diag: 0,
        remote_diag: 0,
        local_disc: disc,
        remote_disc: 0,
        since: SystemTime::now(),
        tx_us: opts.idle_tx as u64,
        detect_us: 0,
        owners: vec![owner.to_string()],
    }));
    let (ptx, prx) = mpsc::unbounded_channel();
    let (stx, srx) = watch::channel(BState::Down);
    let task = tokio::spawn(session::run(key.clone(), opts, au, disc, info.clone(), prx, stx, e.listen));
    e.by_disc.insert(disc, key.clone());
    e.sessions.insert(key.clone(), Sess { key: key.clone(), info, rx: ptx, state: srx.clone(), task, refs: 1 });
    Request { key, owner: owner.to_string(), state: srx }
}

/// Snapshot for the CLI / web UI.
pub fn sessions() -> Vec<(Key, Info)> {
    let e = eng().lock().unwrap();
    let mut v: Vec<(Key, Info)> = e.sessions.values().map(|s| (s.key.clone(), s.info.lock().unwrap().clone())).collect();
    v.sort_by_key(|(k, _)| k.peer);
    v
}
