//! Babel routing protocol (RFC 8966), modelled on BIRD's `protocol babel`.

pub mod db;
pub mod encode;
mod io;
pub mod neigh;
pub mod packet;
mod proc;

use crate::attrs::igp;
use crate::conf::{BabelConf, ProtoKind};
use crate::net::{Afi, Prefix};
use crate::proto::channel::Channel;
use crate::proto::{Cmd, ProtoEnv, State, next_cmd};
use crate::rib::{Route, Source};
use db::{Db, NKey};
use std::net::IpAddr;
use std::sync::Arc;

pub const PREFERENCE: u32 = 130;

fn conf_of(env: &ProtoEnv) -> BabelConf {
    match &env.conf.kind {
        ProtoKind::Babel(c) => (**c).clone(),
        _ => unreachable!(),
    }
}

/// 64-bit Babel router id from the 32-bit router id (or random).
pub fn router_id(rid: u32, randomize: bool) -> u64 {
    if randomize { rand::random::<u64>() | 1 } else { ((rid as u64) << 32) | rid as u64 }
}

/// Is this a prefix Babel may carry?
pub fn valid_net(p: &Prefix) -> bool {
    match p.addr {
        IpAddr::V4(a) => !(a.is_multicast() || a.is_loopback()),
        IpAddr::V6(a) => !(a.is_multicast() || a.is_loopback() || a.is_unicast_link_local()),
    }
}

/// Metric of a route exported from the table (`babel_metric`, default 0).
pub fn local_metric(r: &Route) -> u16 {
    r.attrs.igp_get(igp::BABEL_METRIC).unwrap_or(0).min(packet::INFINITY as u32 - 1) as u16
}

pub(crate) struct Chans {
    pub v4: Option<Arc<Channel>>,
    pub v6: Option<Arc<Channel>>,
}

impl Chans {
    pub fn of(&self, p: &Prefix) -> Option<&Arc<Channel>> {
        if p.addr.is_ipv4() { self.v4.as_ref() } else { self.v6.as_ref() }
    }
}

/// Install or withdraw the selected route of `p`.
pub(crate) fn sync_table(env: &ProtoEnv, ch: &Chans, db: &Db, p: &Prefix, cost: &dyn Fn(NKey) -> u16, ifname: &dyn Fn(u32) -> String) {
    let Some(c) = ch.of(p) else { return };
    match db.best(p, cost) {
        Some((r, metric)) => {
            let mut rt = Route::new(*p, env.id, &env.conf.name, Source::Babel);
            rt.gw = Some(r.next_hop);
            rt.from = Some(IpAddr::V6(r.from.1));
            rt.ifname = Some(ifname(r.from.0));
            rt.preference = PREFERENCE;
            let mut a = crate::attrs::Attrs::default();
            a.igp_set(igp::BABEL_METRIC, Some(metric as u32));
            rt.attrs = Arc::new(a);
            c.import(rt);
        }
        None => c.withdraw(p, 0),
    }
}

pub async fn run(mut env: ProtoEnv) {
    let c = conf_of(&env);
    let mut enabled = !env.conf.disabled;
    if !crate::os::sock::SUPPORTED {
        log::warn!("{}: Babel needs Linux (per-interface multicast sockets); protocol stays down", env.conf.name);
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
        let ch = Chans {
            v4: chans.iter().find(|c| c.conf.afi == Afi::Ipv4).cloned(),
            v6: chans.iter().find(|c| c.conf.afi == Afi::Ipv6).cloned(),
        };
        if ch.v4.is_none() && ch.v6.is_none() {
            env.set_state(State::Down, "no channel configured");
            match next_cmd(&mut env.cmd).await {
                Cmd::Shutdown => return,
                Cmd::Disable => enabled = false,
                _ => {}
            }
            continue;
        }
        let rid = router_id(env.ctx.router_id, c.randomize_router_id);
        let stop = io::Engine::new(&c, ch, rid).run(&mut env).await;
        env.close_channels();
        match stop {
            Cmd::Disable => enabled = false,
            Cmd::Shutdown => return,
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests;
