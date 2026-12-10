//! A single BGP session over an established TCP connection.

use super::End;
use super::listen::Incoming;
use super::open::{build_open, negotiate};
use crate::conf::BgpConf;
use crate::msg::*;
use crate::proto::channel::Channel;
use crate::proto::ProtoEnv;
use crate::mrt::bgp4mp::{self as mrt, Tap};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::sync::mpsc;

/// Graceful restart state kept across sessions.
#[derive(Default)]
pub struct GrState {
    pub deadline: Option<Instant>,
}

impl GrState {
    pub fn active(&self) -> bool {
        self.deadline.is_some()
    }
    pub async fn timer(&self) {
        match self.deadline {
            Some(d) => tokio::time::sleep_until(d.into()).await,
            None => std::future::pending().await,
        }
    }
}

pub(super) enum Rx {
    Frame(Vec<u8>),
    Err(ProtoError),
    Closed(String),
}

async fn reader(mut r: tokio::net::tcp::OwnedReadHalf, tx: mpsc::UnboundedSender<Rx>, tap: Option<Arc<Tap>>) {
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = vec![0u8; 65536];
    loop {
        loop {
            match check_header(&buf, MAX_EXT_LEN) {
                Ok(Some(len)) => {
                    let f: Vec<u8> = buf.drain(..len).collect();
                    if let Some(t) = &tap {
                        t.message(&f);
                    }
                    if tx.send(Rx::Frame(f)).is_err() {
                        return;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let _ = tx.send(Rx::Err(e));
                    return;
                }
            }
        }
        match r.read(&mut tmp).await {
            Ok(0) => {
                let _ = tx.send(Rx::Closed("Connection closed".into()));
                return;
            }
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) => {
                let _ = tx.send(Rx::Closed(format!("Connection lost: {e}")));
                return;
            }
        }
    }
}

pub(super) struct S<'a> {
    pub w: OwnedWriteHalf,
    pub ctx: Ctx,
    pub env: &'a mut ProtoEnv,
}

impl S<'_> {
    pub async fn send(&mut self, m: &Message) -> Result<(), String> {
        let b = m.encode(&self.ctx);
        self.w.write_all(&b).await.map_err(|e| format!("write: {e}"))
    }
    pub async fn send_raw(&mut self, msgs: Vec<Vec<u8>>) -> Result<(), String> {
        for b in msgs {
            self.w.write_all(&b).await.map_err(|e| format!("write: {e}"))?;
        }
        Ok(())
    }
    pub async fn notify(&mut self, e: &ProtoError) {
        let n = Notification { code: e.code, subcode: e.subcode, data: e.data.clone() };
        let _ = self.send(&Message::Notification(n)).await;
        let _ = self.w.shutdown().await;
    }
}

pub(super) fn err_end(msg: String, rcvd: bool, gr_ok: bool) -> End {
    End::Error { msg, notif_rcvd: rcvd, gr_ok }
}

/// BGP Identifier from the OPEN waiting on `sock`, without consuming it (None if none arrives in 3 s).
async fn peek_open_id(sock: &TcpStream) -> Option<u32> {
    let mut b = [0u8; 29];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let n = tokio::time::timeout_at(deadline, sock.peek(&mut b)).await.ok()?.ok()?;
        if n == 0 {
            return None;
        }
        if n >= 29 {
            return (b[18] == 1).then(|| u32::from_be_bytes([b[24], b[25], b[26], b[27]]));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Close a losing colliding connection with Cease / Connection Collision Resolution.
fn reject_collision(mut sock: TcpStream) {
    let b = Message::Notification(Notification { code: 6, subcode: 7, data: vec![] }).encode(&Ctx::default());
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        let _ = sock.write_all(&b).await;
    });
}

pub async fn run(
    env: &mut ProtoEnv,
    c: &BgpConf,
    stream: TcpStream,
    incoming: &mut mpsc::UnboundedReceiver<Incoming>,
    gr: &mut GrState,
) -> End {
    let peer_addr = stream.peer_addr().map(|a| a.ip().to_canonical()).unwrap_or(std::net::Ipv4Addr::UNSPECIFIED.into());
    let local_addr = stream.local_addr().map(|a| a.ip()).unwrap_or(std::net::Ipv4Addr::UNSPECIFIED.into());
    let (r, w) = stream.into_split();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let peer_as0 = match c.neighbor_as {
        Some(crate::conf::NeighborAs::Asn(a)) => a,
        Some(crate::conf::NeighborAs::Internal) => c.local_as,
        _ => 0,
    };
    let tap = mrt::tap(c.mrtdump, c.local_as, peer_as0, peer_addr, local_addr, if c.passive { mrt::ACTIVE } else { mrt::CONNECT });
    let st = |s: u16| {
        if let Some(t) = &tap {
            t.state(s);
        }
    };
    let rtask = tokio::spawn(reader(r, tx, tap.clone()));
    let router_id = env.conf.router_id.unwrap_or(env.ctx.router_id);
    let restarting = gr.active();
    let chans: Vec<Arc<Channel>> = if restarting {
        env.channels.lock().unwrap().clone()
    } else {
        env.open_channels(100)
    };
    let mut s = S { w, ctx: Ctx::default(), env };
    let ours = build_open(c, &chans, router_id, &s.env.ctx.hostname, crate::gr::recovering());
    let end = async {
        s.send(&Message::Open(ours.clone())).await.map_err(|e| err_end(e, false, true))?;
        s.env.set_info("OpenSent");
        st(mrt::OPENSENT);
        let hold0 = Duration::from_secs(c.startup_hold_time.max(1) as u64);
        // Wait for OPEN
        let peer_open = loop {
            tokio::select! {
                m = rx.recv() => match m {
                    Some(Rx::Frame(f)) => match Message::decode(&f, &s.ctx) {
                        Ok(Message::Open(o)) => break o,
                        Ok(Message::Notification(n)) => return Err(err_end(format!("Received: {}", notif_name(n.code, n.subcode)), true, false)),
                        Ok(_) => { let e = ProtoError::new(5, 1, "unexpected message in OpenSent"); s.notify(&e).await; return Err(err_end(e.to_string(), false, false)); }
                        Err(e) => { s.notify(&e).await; return Err(err_end(e.to_string(), false, false)); }
                    },
                    Some(Rx::Err(e)) => { s.notify(&e).await; return Err(err_end(e.to_string(), false, false)); }
                    Some(Rx::Closed(m)) => return Err(err_end(m, false, true)),
                    None => return Err(err_end("reader stopped".into(), false, true)),
                },
                Some((sock, from)) = incoming.recv() => {
                    // RFC 4271 6.8: the connection of the router with the higher BGP Identifier wins
                    match peek_open_id(&sock).await {
                        Some(remote) if router_id < remote => {
                            s.notify(&ProtoError::new(6, 7, "")).await;
                            return Err(End::Takeover(sock));
                        }
                        _ => {
                            log::debug!("{}: rejecting colliding connection from {from}", s.env.conf.name);
                            reject_collision(sock);
                        }
                    }
                }
                _ = tokio::time::sleep(hold0) => { let e = ProtoError::new(4, 0, "hold timer expired"); s.notify(&e).await; return Err(err_end(e.to_string(), false, false)); }
                cmd = crate::proto::next_cmd(&mut s.env.cmd) => { s.notify(&ProtoError::new(6, 2, "")).await; return Err(End::Cmd(cmd)); }
            }
        };
        let n = match negotiate(c, &ours, &peer_open, &chans) {
            Ok(n) => n,
            Err(e) => {
                s.notify(&e).await;
                return Err(err_end(e.to_string(), false, false));
            }
        };
        s.ctx = n.ctx();
        if let Some(t) = &tap {
            t.negotiated(n.peer_as, n.addpath_rx.iter().chain(&n.addpath_tx).any(|x| *x));
        }
        s.send(&Message::Keepalive).await.map_err(|e| err_end(e, false, true))?;
        s.env.set_info("OpenConfirm");
        st(mrt::OPENCONFIRM);
        Ok(n)
    }
    .await;
    let n = match end {
        Ok(n) => n,
        Err(e) => {
            rtask.abort();
            st(mrt::IDLE);
            return e;
        }
    };
    let addrs = (peer_addr, local_addr, router_id);
    let r = super::session2::established(&mut s, c, n, &chans, &mut rx, incoming, gr, addrs, tap.clone()).await;
    rtask.abort();
    st(mrt::IDLE);
    r
}
