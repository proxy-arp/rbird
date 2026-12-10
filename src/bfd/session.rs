//! One BFD session: RFC 5880 state machine, jittered transmission, detection timer,
//! slow timers while not Up and a Poll sequence when switching to fast timers.

use super::packet::{BState, DIAG_EXPIRED, DIAG_NEIGHBOR_DOWN, DIAG_NONE, Packet};
use super::{Info, Key, Opts, PORT_MULTI, PORT_SINGLE};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

async fn tx_socket(key: &Key, listen: Option<IpAddr>) -> std::io::Result<UdpSocket> {
    let local = key.local.or(listen).unwrap_or(match key.peer {
        IpAddr::V4(_) => "0.0.0.0".parse().unwrap(),
        IpAddr::V6(_) => "::".parse().unwrap(),
    });
    // RFC 5881: source port 49152..65535
    let mut last = None;
    for _ in 0..16 {
        let port = 49152 + rand::random::<u16>() % 16384;
        match UdpSocket::bind(SocketAddr::new(local, port)).await {
            Ok(s) => {
                // RFC 5881/5883: TTL 255
                if key.peer.is_ipv4() {
                    let _ = s.set_ttl(255);
                } else {
                    let _ = crate::os::set_ttl(crate::os::raw(&s), true, 255);
                }
                return Ok(s);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap())
}

struct St {
    state: BState,
    remote_state: BState,
    remote_disc: u32,
    diag: u8,
    remote_min_rx: u32,
    remote_des_tx: u32,
    remote_mult: u8,
    polling: bool,
    last_rx: Option<Instant>,
}

pub async fn run(
    key: Key,
    o: Opts,
    au: super::auth::Auth,
    disc: u32,
    info: Arc<Mutex<Info>>,
    mut rx: mpsc::UnboundedReceiver<(Packet, Vec<u8>)>,
    state_tx: watch::Sender<BState>,
    listen: Option<IpAddr>,
) {
    let sock = match tx_socket(&key, listen).await {
        Ok(s) => s,
        Err(e) => {
            log::error!("BFD {}: cannot open socket: {e}", key.peer);
            return;
        }
    };
    let dst = SocketAddr::new(key.peer, if key.multihop { PORT_MULTI } else { PORT_SINGLE });
    let mut s = St {
        state: BState::Down,
        remote_state: BState::Down,
        remote_disc: 0,
        diag: DIAG_NONE,
        remote_min_rx: 1,
        remote_des_tx: 0,
        remote_mult: 0,
        polling: false,
        last_rx: None,
    };
    let mut next_tx = Instant::now();
    let mut seq = super::auth::Seq::default();
    loop {
        // RFC 5880 6.8.3: at least 1 s while not Up
        let des_tx = if s.state == BState::Up { o.min_tx } else { o.idle_tx.max(1_000_000) };
        let interval = des_tx.max(s.remote_min_rx) as u64;
        let detect = (s.remote_mult as u64) * (o.min_rx.max(s.remote_des_tx) as u64);
        let deadline = s.last_rx.map(|t| t + Duration::from_micros(detect.max(1)));
        {
            let mut i = info.lock().unwrap();
            i.tx_us = interval;
            i.detect_us = detect;
        }
        let send_now = |s: &St, fin: bool| Packet {
            diag: s.diag,
            state: s.state,
            poll: s.polling && !fin,
            fin,
            demand: false,
            mult: o.mult,
            my_disc: disc,
            your_disc: s.remote_disc,
            des_min_tx: des_tx,
            req_min_rx: o.min_rx,
            req_min_echo_rx: 0,
        };
        tokio::select! {
            p = rx.recv() => {
                let Some((p, raw)) = p else { return };
                if let Err(e) = au.verify(&raw, &mut seq, p.mult) {
                    log::debug!("BFD {}: packet dropped: {e}", key.peer);
                    continue;
                }
                let old = s.state;
                s.remote_disc = p.my_disc;
                s.remote_state = p.state;
                s.remote_min_rx = p.req_min_rx;
                s.remote_des_tx = p.des_min_tx;
                s.remote_mult = p.mult;
                s.last_rx = Some(Instant::now());
                if p.fin {
                    s.polling = false;
                }
                match (s.state, p.state) {
                    (_, BState::AdminDown) => if s.state != BState::Down {
                        s.diag = DIAG_NEIGHBOR_DOWN;
                        s.state = BState::Down;
                    },
                    (BState::Down, BState::Down) => s.state = BState::Init,
                    (BState::Down, BState::Init) | (BState::Init, BState::Init | BState::Up) => s.state = BState::Up,
                    (BState::Up, BState::Down) => {
                        s.diag = DIAG_NEIGHBOR_DOWN;
                        s.state = BState::Down;
                    }
                    _ => {}
                }
                if s.state == BState::Up && old != BState::Up {
                    // switching to fast timers: Poll sequence (RFC 5880 6.8.3)
                    s.polling = true;
                    s.diag = DIAG_NONE;
                }
                if s.state != old {
                    transition(&key, &info, &state_tx, old, &s);
                    next_tx = Instant::now();
                }
                if p.poll {
                    // answer immediately with Final
                    let _ = sock.send_to(&au.sign(&send_now(&s, true).encode(), &mut seq), dst).await;
                }
            }
            _ = tokio::time::sleep_until(deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(3600))), if deadline.is_some() && matches!(s.state, BState::Init | BState::Up) => {
                let old = s.state;
                s.state = BState::Down;
                s.diag = DIAG_EXPIRED;
                s.remote_disc = 0;
                s.last_rx = None;
                seq.rcv = None;
                s.remote_min_rx = 1;
                transition(&key, &info, &state_tx, old, &s);
            }
            _ = tokio::time::sleep_until(next_tx) => {
                // passive: stay silent until the peer speaks (RFC 5880 6.1)
                if !(o.passive && s.remote_disc == 0) {
                    if let Err(e) = sock.send_to(&au.sign(&send_now(&s, false).encode(), &mut seq), dst).await {
                        log::debug!("BFD {}: send: {e}", key.peer);
                    }
                }
                // jitter: 75..100 % (75..90 % with multiplier 1)
                let max = if o.mult == 1 { 90 } else { 100 };
                let pct = 75 + rand::random::<u64>() % (max - 75 + 1);
                next_tx = Instant::now() + Duration::from_micros(interval * pct / 100);
            }
        }
    }
}

fn transition(key: &Key, info: &Arc<Mutex<Info>>, tx: &watch::Sender<BState>, old: BState, s: &St) {
    log::info!(
        "BFD session {}: {} -> {}{}",
        key.peer,
        old.name(),
        s.state.name(),
        if s.state == BState::Down { format!(" ({})", super::packet::diag_name(s.diag)) } else { String::new() }
    );
    {
        let mut i = info.lock().unwrap();
        i.state = s.state;
        i.remote_state = s.remote_state;
        i.diag = s.diag;
        i.remote_disc = s.remote_disc;
        i.since = SystemTime::now();
    }
    let _ = tx.send(s.state);
}
