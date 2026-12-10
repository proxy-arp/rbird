//! Shared BGP listening sockets: incoming TCP connections are dispatched by peer address.

use crate::net::Prefix;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

pub type Incoming = (TcpStream, SocketAddr);

#[derive(Default)]
struct Registry {
    /// exact neighbor -> protocol inbox
    peers: HashMap<(u16, IpAddr), (usize, mpsc::UnboundedSender<Incoming>)>,
    /// dynamic BGP ranges
    ranges: Vec<(u16, Prefix, usize, mpsc::UnboundedSender<Incoming>)>,
    /// connections accepted by a range protocol, waiting for the spawned instance
    pending: HashMap<(u16, IpAddr), Incoming>,
    /// TCP-MD5 keys per (port, peer)
    keys: HashMap<(u16, IpAddr), String>,
    /// raw listening sockets per port (for installing keys)
    fds: HashMap<u16, Vec<crate::os::RawSock>>,
    /// running listeners per port
    listening: HashMap<u16, tokio::task::JoinHandle<()>>,
}

fn reg() -> &'static Mutex<Registry> {
    static R: OnceLock<Mutex<Registry>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(Registry::default()))
}

fn norm(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

async fn listen_loop(port: u16) {
    // Dual-stack: try [::]:port first (accepts v4-mapped on most systems), then 0.0.0.0
    let mut listeners = Vec::new();
    for addr in [format!("[::]:{port}"), format!("0.0.0.0:{port}")] {
        match TcpListener::bind(&addr).await {
            Ok(l) => listeners.push(l),
            Err(e) => log::debug!("BGP: cannot bind {addr}: {e}"),
        }
    }
    if listeners.is_empty() {
        log::error!("BGP: cannot listen on port {port}");
        return;
    }
    log::info!("BGP: listening on port {port}");
    {
        let mut r = reg().lock().unwrap();
        let fds: Vec<_> = listeners.iter().map(crate::os::raw).collect();
        // Replies (SYN-ACK) must leave with TTL 255 so GTSM peers accept them; accepted
        // sockets inherit it and get per-peer TTL options afterwards.
        for (fd, l) in fds.iter().zip(&listeners) {
            let v6 = l.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
            let _ = crate::os::set_ttl(*fd, v6, 255);
        }
        for ((p, ip), k) in r.keys.iter().filter(|(k, _)| k.0 == port) {
            for fd in &fds {
                if let Err(e) = crate::os::set_md5(*fd, *ip, Some(k)) {
                    log::error!("BGP: TCP-MD5 key for {ip} (port {p}): {e}");
                }
            }
        }
        r.fds.insert(port, fds);
    }
    let (tx, mut rx) = mpsc::unbounded_channel::<Incoming>();
    for l in listeners {
        let tx = tx.clone();
        tokio::spawn(async move {
            loop {
                match l.accept().await {
                    Ok(c) => {
                        if tx.send(c).is_err() {
                            return;
                        }
                    }
                    Err(e) => log::warn!("BGP: accept error: {e}"),
                }
            }
        });
    }
    while let Some((s, peer)) = rx.recv().await {
        let ip = norm(peer.ip());
        let target = {
            let r = reg().lock().unwrap();
            r.peers
                .get(&(port, ip))
                .map(|(_, t)| t.clone())
                .or_else(|| r.ranges.iter().find(|x| x.0 == port && x.1.contains_ip(&ip)).map(|x| x.3.clone()))
        };
        match target {
            Some(t) => {
                let _ = t.send((s, peer));
            }
            None => log::warn!("BGP: unexpected connect from unknown address {ip} (port {})", peer.port()),
        }
    }
}

/// Register a protocol for incoming connections. Starts the listener if needed.
pub fn register(port: u16, id: usize, peer: Option<IpAddr>, range: Option<Prefix>) -> mpsc::UnboundedReceiver<Incoming> {
    let (tx, rx) = mpsc::unbounded_channel();
    let mut r = reg().lock().unwrap();
    if let Some(ip) = peer {
        r.peers.insert((port, norm(ip)), (id, tx.clone()));
        if let Some(c) = r.pending.remove(&(port, norm(ip))) {
            let _ = tx.send(c);
        }
    }
    if let Some(p) = range {
        r.ranges.push((port, p, id, tx));
    }
    if !r.listening.contains_key(&port) {
        let h = tokio::spawn(listen_loop(port));
        r.listening.insert(port, h);
    }
    rx
}

pub fn unregister(id: usize) {
    let mut r = reg().lock().unwrap();
    r.peers.retain(|_, v| v.0 != id);
    r.ranges.retain(|x| x.2 != id);
}

/// Hand an accepted connection over to a (soon to be spawned) dynamic instance.
/// Ok(true): queued, caller must spawn an instance; Ok(false): delivered to an existing one;
/// Err: a hand-off for that address is already pending.
pub fn handoff(port: u16, c: Incoming) -> Result<bool, Incoming> {
    let ip = norm(c.1.ip());
    let mut r = reg().lock().unwrap();
    if r.pending.contains_key(&(port, ip)) {
        return Err(c);
    }
    if let Some((_, t)) = r.peers.get(&(port, ip)) {
        return t.send(c).map(|_| false).map_err(|e| e.0);
    }
    r.pending.insert((port, ip), c);
    Ok(true)
}

/// Drop a hand-off that was never picked up.
pub fn cancel_pending(port: u16, ip: IpAddr) {
    reg().lock().unwrap().pending.remove(&(port, norm(ip)));
}

/// Install / remove a TCP-MD5 key for a neighbor on the listening sockets.
pub fn set_key(port: u16, ip: IpAddr, key: Option<String>) {
    let mut r = reg().lock().unwrap();
    let ip = norm(ip);
    for fd in r.fds.get(&port).cloned().unwrap_or_default() {
        if let Err(e) = crate::os::set_md5(fd, ip, key.as_deref()) {
            log::error!("BGP: TCP-MD5 key for {ip} (port {port}): {e}");
        }
    }
    match key {
        Some(k) => r.keys.insert((port, ip), k),
        None => r.keys.remove(&(port, ip)),
    };
}
