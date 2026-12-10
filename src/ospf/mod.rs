//! OSPFv2 (RFC 2328), modelled on BIRD's `protocol ospf`.

mod dbd;
mod flood;
mod hello;
pub mod hmac;
pub mod iface;
mod io;
pub mod lsa;
pub mod lsdb;
mod nbr;
mod orig;
pub mod packet;
pub mod show;
pub mod spf;

use crate::attrs::igp;
use crate::conf::{OspfConf, ProtoKind};
use crate::net::{Afi, Prefix};
use crate::proto::{Cmd, ProtoEnv, State, next_cmd};
use crate::rib::{Route, Source};
use io::Engine;
use spf::{AreaInput, LocalIf, RType};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

pub const PREFERENCE: u32 = 150;

/// Default type 2 metric of exported routes without `ospf_metric1/2` (as in BIRD).
const DEFAULT_E2: u32 = 10000;

fn conf_of(env: &ProtoEnv) -> OspfConf {
    match &env.conf.kind {
        ProtoKind::Ospf(c) => (**c).clone(),
        _ => unreachable!(),
    }
}

impl Engine {
    pub fn export_changed(&mut self, net: &Prefix) {
        let IpAddr::V4(a) = net.addr else { return };
        let key = (u32::from(a), net.len);
        let v = self.ch.export_net(net, false).first().map(|r| {
            let tag = r.attrs.igp_get(igp::OSPF_TAG).unwrap_or(0);
            match (r.attrs.igp_get(igp::OSPF_METRIC1), r.attrs.igp_get(igp::OSPF_METRIC2)) {
                (_, Some(m2)) => (true, m2.min(lsa::LS_INFINITY - 1), tag),
                (Some(m1), None) => (false, m1.min(lsa::LS_INFINITY - 1), tag),
                (None, None) => (true, DEFAULT_E2, tag),
            }
        });
        let prev = match v {
            Some(x) => self.exports.insert(key, x),
            None => self.exports.remove(&key),
        };
        if prev != v {
            crate::proto::channel::count_export(&self.ch, prev.is_some(), v.is_some());
            self.schedule_orig();
        }
    }

    pub fn export_all(&mut self) {
        for net in self.ch.table.nets() {
            self.export_changed(&net);
        }
    }

    /// Routing table calculation and synchronisation with the RIB.
    pub fn run_spf(&mut self, env: &ProtoEnv) {
        let inputs: Vec<AreaInput> = self
            .areas
            .iter()
            .map(|(id, a)| AreaInput {
                id: *id,
                db: &a.db,
                ifaces: self.ifs.values().filter(|i| i.area == *id).map(|i| LocalIf { ifindex: i.index, addr: i.addr, len: i.len }).collect(),
            })
            .collect();
        let (table, rtrs) = spf::calculate(self.rid, &inputs, &self.ext, self.conf.ecmp);
        self.asbrs = rtrs.iter().filter(|(_, r)| r.flags & 2 != 0).map(|((a, id), r)| (*a, *id, r.dist)).collect();
        self.asbrs.sort();
        for (k, _) in self.table.iter().filter(|(k, _)| !table.contains_key(k)) {
            self.ch.withdraw(&Prefix::new(IpAddr::V4(Ipv4Addr::from(k.0)), k.1), 0);
        }
        for (k, r) in &table {
            if self.table.get(k) == Some(r) {
                continue;
            }
            let Some(nh) = r.nhs.first() else { continue };
            let net = Prefix::new(IpAddr::V4(Ipv4Addr::from(k.0)), k.1);
            let src = match r.typ {
                RType::Intra => Source::Ospf,
                RType::Inter => Source::OspfIa,
                RType::Ext1 => Source::OspfExt1,
                RType::Ext2 => Source::OspfExt2,
            };
            let mut rt = Route::new(net, env.id, &env.conf.name, src);
            rt.gw = nh.gw.map(IpAddr::V4);
            rt.from = rt.gw;
            rt.ifname = self.ifs.get(&nh.ifindex).map(|i| i.name.clone());
            rt.preference = PREFERENCE;
            let mut a = crate::attrs::Attrs::default();
            a.igp_set(igp::OSPF_METRIC1, Some(r.metric));
            if let Some(m2) = r.metric2 {
                a.igp_set(igp::OSPF_METRIC2, Some(m2));
            }
            if matches!(r.typ, RType::Ext1 | RType::Ext2) {
                a.igp_set(igp::OSPF_TAG, Some(r.tag));
            }
            a.igp_set(igp::OSPF_ROUTER_ID, Some(r.rid));
            rt.attrs = Arc::new(a);
            self.ch.import(rt);
        }
        self.table = table;
    }
}

pub async fn run(mut env: ProtoEnv) {
    let c = conf_of(&env);
    let mut enabled = !env.conf.disabled;
    if c.v3 {
        log::warn!("{}: OSPFv3 is not implemented yet; protocol stays down", env.conf.name);
    } else if !crate::os::sock::SUPPORTED {
        log::warn!("{}: OSPF needs Linux (raw IP sockets per interface); protocol stays down", env.conf.name);
    }
    loop {
        if !enabled || c.v3 || !crate::os::sock::SUPPORTED {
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
        let Some(ch) = chans.iter().find(|c| c.conf.afi == Afi::Ipv4).cloned() else {
            env.set_state(State::Down, "no ipv4 channel configured");
            match next_cmd(&mut env.cmd).await {
                Cmd::Shutdown => return,
                Cmd::Disable => enabled = false,
                _ => {}
            }
            continue;
        };
        let stop = Engine::new(&c, ch, env.ctx.router_id).run(&mut env).await;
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
