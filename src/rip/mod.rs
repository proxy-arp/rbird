//! RIP protocol (RIPv2 RFC 2453, RIPng RFC 2080), modelled on BIRD's `protocol rip`.

pub mod db;
mod io;
pub mod packet;

use crate::attrs::igp;
use crate::conf::{ProtoKind, RipConf};
use crate::net::Prefix;
use crate::proto::{Cmd, ProtoEnv, State, next_cmd};
use crate::rib::{Route, Source};
use db::{Db, Learned};
use packet::{CMD_REQUEST, CMD_RESPONSE, Packet};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const PREFERENCE: u32 = 120;

fn conf_of(env: &ProtoEnv) -> RipConf {
    match &env.conf.kind {
        ProtoKind::Rip(c) => (**c).clone(),
        _ => unreachable!(),
    }
}

/// Is this a prefix RIP may carry? (no multicast, loopback, link-local, class E)
pub fn valid_net(p: &Prefix) -> bool {
    match p.addr {
        IpAddr::V4(a) => {
            let o = a.octets()[0];
            !(a.is_multicast() || a.is_loopback() || o >= 240 || (o == 0 && p.len != 0))
        }
        IpAddr::V6(a) => !(a.is_multicast() || a.is_loopback() || a.is_unicast_link_local()),
    }
}

/// Metric and tag of a route exported from the table (`rip_metric` / `rip_tag`, default 1 / 0).
fn local_of(r: &Route, inf: u8) -> Option<(u8, u16)> {
    let m = r.attrs.igp_get(igp::RIP_METRIC).unwrap_or(1).clamp(1, inf as u32) as u8;
    let t = r.attrs.igp_get(igp::RIP_TAG).unwrap_or(0) as u16;
    (m < inf).then_some((m, t))
}

pub async fn run(mut env: ProtoEnv) {
    let c = conf_of(&env);
    let mut enabled = !env.conf.disabled;
    if !crate::os::sock::SUPPORTED {
        log::warn!("{}: RIP needs Linux (per-interface multicast sockets); protocol stays down", env.conf.name);
    }
    loop {
        if !enabled || !crate::os::sock::SUPPORTED {
            env.set_state(State::Down, "");
            match next_cmd(&mut env.cmd).await {
                Cmd::Enable | Cmd::Restart => enabled = true,
                Cmd::Shutdown => return,
                _ => {}
            }
            continue;
        }
        env.set_state(State::Start, "");
        let chans = env.open_channels(PREFERENCE);
        let Some(ch) = chans.first().cloned() else {
            env.set_state(State::Down, "no channel configured");
            match next_cmd(&mut env.cmd).await {
                Cmd::Shutdown => return,
                Cmd::Disable => enabled = false,
                _ => {}
            }
            continue;
        };
        let stop = io::Engine::new(&env, &c, ch.clone()).run(&mut env).await;
        env.close_channels();
        match stop {
            Cmd::Disable => enabled = false,
            Cmd::Shutdown => return,
            _ => {}
        }
    }
}

/// Install / withdraw the best route of `net` in the table.
fn sync_table(env: &ProtoEnv, ch: &crate::proto::channel::Channel, db: &Db, net: &Prefix) {
    match db.best(net) {
        Some(l) => {
            let mut r = Route::new(*net, env.id, &env.conf.name, Source::Rip);
            r.gw = Some(l.next_hop);
            r.from = Some(l.next_hop);
            r.ifname = Some(l.ifname.clone());
            r.preference = PREFERENCE;
            let mut a = crate::attrs::Attrs::default();
            a.igp_set(igp::RIP_METRIC, Some(l.metric as u32));
            a.igp_set(igp::RIP_TAG, Some(l.tag as u32));
            r.attrs = Arc::new(a);
            ch.import(r);
        }
        None => ch.withdraw(net, 0),
    }
}

/// A received packet, after decoding and source checks.
pub(crate) struct Rx {
    pub ifindex: u32,
    pub src: SocketAddr,
    pub data: Vec<u8>,
}

/// Turn received RTEs into database updates. Returns changed nets.
pub(crate) fn process_response(
    db: &mut Db,
    p: &Packet,
    src: IpAddr,
    ifindex: u32,
    ifname: &str,
    cost: u8,
    timeout: u32,
    garbage: u32,
    nh_ok: impl Fn(IpAddr) -> bool,
) -> Vec<Prefix> {
    let now = Instant::now();
    let inf = db.infinity;
    let mut out = Vec::new();
    for r in &p.rtes {
        let Some(net) = r.net else { continue };
        if !valid_net(&net) || r.metric == 0 || r.metric > inf {
            continue;
        }
        let metric = (r.metric as u32 + cost as u32).min(inf as u32) as u8;
        let next_hop = r.next_hop.filter(|n| nh_ok(*n)).unwrap_or(src);
        let l = Learned {
            metric,
            tag: r.tag,
            next_hop,
            ifindex,
            ifname: ifname.to_string(),
            expires: now + Duration::from_secs(timeout as u64),
            garbage: None,
            garbage_time: Duration::from_secs(garbage as u64),
        };
        if db.learn(net, src, l) {
            out.push(net);
        }
    }
    out
}

pub(crate) fn is_request_all(p: &Packet) -> bool {
    p.cmd == CMD_REQUEST && p.rtes.len() == 1 && p.rtes[0].net.is_none()
}

pub(crate) fn request_all(ng: bool) -> Packet {
    Packet { cmd: CMD_REQUEST, version: if ng { 1 } else { 2 }, rtes: vec![packet::Rte { net: None, tag: 0, metric: 16, next_hop: None }] }
}

pub(crate) fn response(version: u8, rtes: Vec<packet::Rte>) -> Packet {
    Packet { cmd: CMD_RESPONSE, version, rtes }
}

pub(crate) type Neighbors = HashMap<IpAddr, (u32, Instant, Option<u32>)>;
