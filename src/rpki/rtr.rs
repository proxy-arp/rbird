//! RPKI-to-Router client (RFC 8210 v1, falls back to RFC 6810 v0).

use super::Roa;
use crate::conf::{ProtoKind, RpkiConf};
use crate::net::Prefix;
use crate::proto::{Cmd, ProtoEnv, State, next_cmd};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SERIAL_NOTIFY: u8 = 0;
const SERIAL_QUERY: u8 = 1;
const RESET_QUERY: u8 = 2;
const CACHE_RESPONSE: u8 = 3;
const IPV4_PREFIX: u8 = 4;
const IPV6_PREFIX: u8 = 6;
const END_OF_DATA: u8 = 7;
const CACHE_RESET: u8 = 8;
const ROUTER_KEY: u8 = 9;
const ERROR_REPORT: u8 = 10;

struct Pdu {
    ver: u8,
    ty: u8,
    sess: u16,
    body: Vec<u8>,
}

async fn read_pdu(s: &mut TcpStream) -> std::io::Result<Pdu> {
    let mut h = [0u8; 8];
    s.read_exact(&mut h).await?;
    let len = u32::from_be_bytes([h[4], h[5], h[6], h[7]]) as usize;
    if !(8..=65536).contains(&len) {
        return Err(std::io::Error::other(format!("bad PDU length {len}")));
    }
    let mut body = vec![0u8; len - 8];
    s.read_exact(&mut body).await?;
    Ok(Pdu { ver: h[0], ty: h[1], sess: u16::from_be_bytes([h[2], h[3]]), body })
}

async fn send(s: &mut TcpStream, ver: u8, ty: u8, sess: u16, body: &[u8]) -> std::io::Result<()> {
    let mut m = vec![ver, ty];
    m.extend_from_slice(&sess.to_be_bytes());
    m.extend_from_slice(&((8 + body.len()) as u32).to_be_bytes());
    m.extend_from_slice(body);
    s.write_all(&m).await
}

fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Parse a prefix PDU: (announce, roa).
fn prefix_pdu(p: &Pdu) -> Option<(bool, Roa)> {
    let b = &p.body;
    let (addr, asn_off) = match p.ty {
        IPV4_PREFIX if b.len() >= 12 => (IpAddr::V4(Ipv4Addr::new(b[4], b[5], b[6], b[7])), 8),
        IPV6_PREFIX if b.len() >= 24 => (IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&b[4..20]).ok()?)), 20),
        _ => return None,
    };
    Some((b[0] & 1 == 1, Roa { prefix: Prefix::new(addr, b[1]), max_len: b[2], asn: be32(b, asn_off) }))
}

enum Outcome {
    Cmd(Cmd),
    Lost(String),
}

pub fn conf_of(env: &ProtoEnv) -> RpkiConf {
    match &env.conf.kind {
        ProtoKind::Rpki(c) => (**c).clone(),
        _ => unreachable!(),
    }
}

pub async fn run(mut env: ProtoEnv) {
    let c = conf_of(&env);
    for t in [&c.roa4, &c.roa6].into_iter().flatten() {
        super::ensure(t);
    }
    let mut enabled = !env.conf.disabled;
    let mut last_sync: Option<Instant> = None;
    let mut ver: u8 = 1;
    loop {
        if !enabled {
            flush(&env, &c);
            env.set_state(State::Down, "");
            match next_cmd(&mut env.cmd).await {
                Cmd::Enable | Cmd::Restart => enabled = true,
                Cmd::Shutdown => return,
                _ => {}
            }
            continue;
        }
        env.set_state(State::Start, "Connecting");
        let addr = format!("{}:{}", c.host, c.port);
        let out = tokio::select! {
            r = tokio::time::timeout(Duration::from_secs(30), TcpStream::connect(&addr)) => match r {
                Ok(Ok(s)) => session(&mut env, &c, s, &mut ver, &mut last_sync).await,
                Ok(Err(e)) => Outcome::Lost(format!("connect to {addr}: {e}")),
                Err(_) => Outcome::Lost(format!("connect to {addr}: timeout")),
            },
            cmd = next_cmd(&mut env.cmd) => Outcome::Cmd(cmd),
        };
        match out {
            Outcome::Cmd(Cmd::Shutdown) => {
                flush(&env, &c);
                return;
            }
            Outcome::Cmd(Cmd::Disable) => enabled = false,
            Outcome::Cmd(_) => {}
            Outcome::Lost(e) => {
                log::warn!("{}: {e}", env.conf.name);
                env.set_error(&e);
                env.set_state(State::Start, "Retry");
                let until = tokio::time::Instant::now() + Duration::from_secs(c.retry.max(1) as u64);
                loop {
                    // expire: drop ROAs if the cache has been unreachable too long
                    if last_sync.is_some_and(|t| t.elapsed().as_secs() > c.expire as u64) {
                        log::warn!("{}: ROA data expired", env.conf.name);
                        flush(&env, &c);
                        last_sync = None;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep_until(until) => break,
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                        cmd = next_cmd(&mut env.cmd) => match cmd {
                            Cmd::Shutdown => { flush(&env, &c); return; }
                            Cmd::Disable => { enabled = false; break; }
                            _ => break,
                        }
                    }
                }
            }
        }
    }
}

fn flush(env: &ProtoEnv, c: &RpkiConf) {
    for t in [&c.roa4, &c.roa6].into_iter().flatten() {
        super::modify(t, |tb| {
            let n = tb.len();
            tb.flush(env.id);
            n != tb.len()
        });
    }
}

fn table_for<'a>(c: &'a RpkiConf, r: &Roa) -> Option<&'a String> {
    if r.prefix.addr.is_ipv4() { c.roa4.as_ref() } else { c.roa6.as_ref() }
}

async fn session(env: &mut ProtoEnv, c: &RpkiConf, mut s: TcpStream, ver: &mut u8, last_sync: &mut Option<Instant>) -> Outcome {
    let _ = s.set_nodelay(true);
    let (mut sess, mut serial): (Option<u16>, u32) = (None, 0);
    let mut refresh = c.refresh;
    let mut pending: Vec<(bool, Roa)> = Vec::new();
    let mut resetting = true;
    if let Err(e) = send(&mut s, *ver, RESET_QUERY, 0, &[]).await {
        return Outcome::Lost(e.to_string());
    }
    env.set_state(State::Start, "Syncing");
    loop {
        let timer = tokio::time::sleep(Duration::from_secs(refresh.max(1) as u64));
        tokio::select! {
            p = read_pdu(&mut s) => {
                let p = match p { Ok(p) => p, Err(e) => return Outcome::Lost(format!("connection lost: {e}")) };
                if p.ver < *ver && p.ty != ERROR_REPORT {
                    log::info!("{}: cache speaks RTR v{}, downgrading", env.conf.name, p.ver);
                    *ver = p.ver;
                }
                match p.ty {
                    SERIAL_NOTIFY => if sess.is_some() {
                        let _ = send(&mut s, *ver, SERIAL_QUERY, sess.unwrap(), &serial.to_be_bytes()).await;
                    },
                    CACHE_RESPONSE => {
                        if sess.is_some_and(|x| x != p.sess) { resetting = true; }
                        sess = Some(p.sess);
                        pending.clear();
                    }
                    IPV4_PREFIX | IPV6_PREFIX => if let Some(x) = prefix_pdu(&p) { pending.push(x) },
                    ROUTER_KEY => {}
                    END_OF_DATA => {
                        if p.body.len() >= 4 { serial = be32(&p.body, 0); }
                        if *ver >= 1 && p.body.len() >= 16 { refresh = be32(&p.body, 4).clamp(1, 86400); }
                        apply(env, c, std::mem::take(&mut pending), resetting);
                        resetting = false;
                        *last_sync = Some(Instant::now());
                        let n4 = c.roa4.as_ref().map(|t| super::len(t)).unwrap_or(0);
                        let n6 = c.roa6.as_ref().map(|t| super::len(t)).unwrap_or(0);
                        env.status.lock().unwrap().details = vec![
                            format!("Cache server:     {}:{}", c.host, c.port),
                            format!("Protocol version: {}", *ver),
                            format!("Session ID:       {}", sess.unwrap_or(0)),
                            format!("Serial number:    {serial}"),
                            format!("Refresh / retry / expire: {refresh} / {} / {} s", c.retry, c.expire),
                            format!("ROAs: {n4} IPv4, {n6} IPv6"),
                        ];
                        env.set_state(State::Up, "Established");
                    }
                    CACHE_RESET => {
                        resetting = true;
                        let _ = send(&mut s, *ver, RESET_QUERY, 0, &[]).await;
                    }
                    ERROR_REPORT => {
                        if p.sess == 4 && *ver > 0 {
                            *ver = 0;
                            return Outcome::Lost("cache does not support RTR v1, retrying with v0".into());
                        }
                        return Outcome::Lost(format!("cache reported error code {}", p.sess));
                    }
                    t => return Outcome::Lost(format!("unexpected PDU type {t}")),
                }
            }
            _ = timer => if let Some(sid) = sess {
                if let Err(e) = send(&mut s, *ver, SERIAL_QUERY, sid, &serial.to_be_bytes()).await {
                    return Outcome::Lost(e.to_string());
                }
            },
            cmd = next_cmd(&mut env.cmd) => match cmd {
                Cmd::Reload(..) => { resetting = true; let _ = send(&mut s, *ver, RESET_QUERY, 0, &[]).await; }
                c => return Outcome::Cmd(c),
            }
        }
    }
}

fn apply(env: &ProtoEnv, c: &RpkiConf, items: Vec<(bool, Roa)>, reset: bool) {
    for t in [&c.roa4, &c.roa6].into_iter().flatten() {
        let mine: Vec<&(bool, Roa)> = items.iter().filter(|(_, r)| table_for(c, r) == Some(t)).collect();
        if mine.is_empty() && !reset {
            continue;
        }
        super::modify(t, |tb| {
            if reset {
                tb.flush(env.id);
            }
            for (ann, r) in mine {
                let mut r = *r;
                if c.ignore_max_length {
                    r.max_len = r.prefix.afi().max_len();
                }
                if *ann { tb.add(r, env.id) } else { tb.remove(r, env.id) }
            }
            true
        });
    }
}
