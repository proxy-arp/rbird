//! Router Advertisement daemon (RFC 4861, RFC 4191, RFC 8106), modelled on BIRD's `protocol radv`.

mod io;
pub mod packet;

use crate::attrs::igp;
use crate::conf::{ProtoKind, RadvConf, RadvIfConf, RadvPrefixConf};
use crate::net::{Prefix, mask_ip};
use crate::proto::{Cmd, ProtoEnv, State, next_cmd};
use crate::rib::Route;
use packet::{PrefixOpt, Ra};
use std::net::{IpAddr, Ipv6Addr};

/// RAdv does not import routes; the value only matters for the channel default.
pub const PREFERENCE: u32 = 0;

fn conf_of(env: &ProtoEnv) -> RadvConf {
    match &env.conf.kind {
        ProtoKind::Radv(c) => (**c).clone(),
        _ => unreachable!(),
    }
}

/// A route propagated as an RFC 4191 Route Information option.
#[derive(Clone, Debug, PartialEq)]
pub struct RaRoute {
    pub net: Prefix,
    pub preference: i8,
    pub lifetime: Option<u32>,
}

/// `ra_preference` (BIRD encoding) and `ra_lifetime` of an exported route.
pub fn ra_route_of(r: &Route) -> RaRoute {
    let preference = match r.attrs.igp_get(igp::RA_PREFERENCE) {
        Some(0x08) => 1,
        Some(0x18) => -1,
        _ => 0,
    };
    RaRoute { net: r.net, preference, lifetime: r.attrs.igp_get(igp::RA_LIFETIME) }
}

/// Which prefix configuration applies to an interface prefix (first match wins,
/// unmatched prefixes get defaults; `skip` suppresses).
fn prefix_conf(ic: &RadvIfConf, net: &Prefix) -> Option<RadvPrefixConf> {
    match ic.prefixes.iter().find(|p| p.prefix.contains(net)) {
        Some(p) if p.skip => None,
        Some(p) => Some(RadvPrefixConf { prefix: *net, ..p.clone() }),
        None => Some(RadvPrefixConf::new(*net)),
    }
}

/// Everything an advertisement depends on.
pub struct RaInput<'a> {
    pub conf: &'a RadvConf,
    pub ic: &'a RadvIfConf,
    pub addrs: &'a [(IpAddr, u8)],
    pub iface_mtu: u32,
    /// trigger route present (or no trigger configured)
    pub active: bool,
    pub routes: &'a [RaRoute],
    /// final advertisement on shutdown (RFC 4861 6.2.5)
    pub shutdown: bool,
}

pub fn build_ra(i: &RaInput) -> Ra {
    let ic = i.ic;
    let mut prefixes: Vec<PrefixOpt> = Vec::new();
    for (a, len) in i.addrs {
        let IpAddr::V6(v6) = a else { continue };
        if v6.is_unicast_link_local() || v6.is_multicast() || v6.is_loopback() || *len > 128 {
            continue;
        }
        let net = Prefix::new(mask_ip(a, *len), *len);
        let Some(pc) = prefix_conf(ic, &net) else { continue };
        let IpAddr::V6(p6) = net.addr else { continue };
        if prefixes.iter().any(|p| p.prefix == p6 && p.len == net.len) {
            continue;
        }
        let (valid, preferred) = if i.shutdown { (pc.valid, 0) } else { (pc.valid, pc.preferred) };
        prefixes.push(PrefixOpt { prefix: p6, len: net.len, onlink: pc.onlink, autonomous: pc.autonomous, valid, preferred });
    }
    let life = |l: Option<u32>| l.unwrap_or(3 * ic.max_ra_int);
    let rdnss: Vec<(u32, Vec<Ipv6Addr>)> =
        ic.rdnss.iter().chain(i.conf.rdnss.iter().filter(|_| !ic.rdnss_local)).map(|d| (life(d.lifetime), d.servers.clone())).collect();
    let dnssl: Vec<(u32, Vec<String>)> =
        ic.dnssl.iter().chain(i.conf.dnssl.iter().filter(|_| !ic.dnssl_local)).map(|d| (life(d.lifetime), d.domains.clone())).collect();
    let lifetime = if i.shutdown || (!i.active && ic.default_sensitive) { 0 } else { ic.default_life() as u16 };
    let mut ra = Ra {
        hop_limit: ic.hop_limit,
        managed: ic.managed,
        other: ic.other_config,
        preference: if lifetime == 0 { 0 } else { ic.default_preference },
        lifetime,
        reachable: ic.reachable_time,
        retrans: ic.retrans_timer,
        mac: None,
        mtu: ic.link_mtu,
        prefixes,
        rdnss,
        dnssl,
        routes: vec![],
    };
    // Route Information options, as many as fit in the link MTU
    let mtu = if i.iface_mtu >= 1280 { i.iface_mtu } else { 1280 } as usize;
    let mut room = mtu.saturating_sub(40 + ra.encode().len());
    for r in i.routes {
        let IpAddr::V6(p6) = r.net.addr else { continue };
        let sz = if r.net.len == 0 { 8 } else if r.net.len <= 64 { 16 } else { 24 };
        if sz > room {
            break;
        }
        room -= sz;
        let l = if i.shutdown || (!i.active && ic.route_sensitive) { 0 } else { r.lifetime.unwrap_or(ic.route_life()) };
        ra.routes.push((p6, r.net.len, r.preference, l));
    }
    ra
}

pub async fn run(mut env: ProtoEnv) {
    let c = conf_of(&env);
    let mut enabled = !env.conf.disabled;
    if !crate::os::sock::SUPPORTED {
        log::warn!("{}: RAdv needs Linux (raw ICMPv6 sockets per interface); protocol stays down", env.conf.name);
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
        let ch = chans.first().cloned();
        let stop = io::Engine::new(&c, ch).run(&mut env).await;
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
