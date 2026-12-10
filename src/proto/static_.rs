//! Static protocol.

use super::{Cmd, ProtoEnv, State, next_cmd};
use crate::conf::{ProtoKind, StaticDest, StaticRoute};
use crate::filter::{Filter, Stmt, run_filter};
use crate::rib::{Dest, Route, Source};
use std::sync::Arc;

fn build(env: &ProtoEnv, sr: &StaticRoute) -> Route {
    let mut r = Route::new(sr.net, env.id, &env.conf.name, Source::Static);
    match &sr.dest {
        StaticDest::Via(hops) => {
            let (gw, iface, _) = &hops[0];
            r.gw = Some(*gw);
            r.ifname = iface.clone();
        }
        StaticDest::Recursive(ip) => {
            r.gw = Some(*ip);
            // Resolve via table: use igp metric of the covering route if any
            if let Some(t) = env.ctx.tables.get(match ip {
                std::net::IpAddr::V4(_) => "master4",
                std::net::IpAddr::V6(_) => "master6",
            }) && let Some(b) = t.lookup(ip)
            {
                r.igp_metric = b.igp_metric.or(Some(0));
                if b.gw.is_some() {
                    r.gw = b.gw;
                }
            }
        }
        StaticDest::Blackhole => r.dest = Dest::Blackhole,
        StaticDest::Unreachable => r.dest = Dest::Unreachable,
        StaticDest::Prohibit => r.dest = Dest::Prohibit,
        StaticDest::Iface(i) => r.ifname = Some(i.clone()),
    }
    if let Some(body) = &sr.attrs {
        let mut b: Vec<Stmt> = (**body).clone();
        b.push(Stmt::Accept(None));
        run_filter(&Filter::Inline(Arc::new(b)), &mut r, &env.ctx.funcs);
    }
    r
}

fn announce(env: &ProtoEnv) {
    let ProtoKind::Static { routes, .. } = &env.conf.kind else { return };
    let chans = env.open_channels(super::default_pref(&env.conf.kind));
    for sr in routes {
        if let Some(ch) = chans.iter().find(|c| c.conf.afi == sr.net.afi()) {
            ch.import(build(env, sr));
        } else {
            log::warn!("{}: no channel for {}", env.conf.name, sr.net);
        }
    }
}

pub async fn run(mut env: ProtoEnv) {
    let mut enabled = !env.conf.disabled;
    loop {
        if enabled {
            env.set_state(State::Start, "");
            announce(&env);
            env.set_state(State::Up, "");
        } else {
            env.set_state(State::Down, "");
        }
        loop {
            match next_cmd(&mut env.cmd).await {
                Cmd::Enable if !enabled => {
                    enabled = true;
                    break;
                }
                Cmd::Disable if enabled => {
                    enabled = false;
                    env.close_channels();
                    break;
                }
                Cmd::Restart => {
                    env.close_channels();
                    enabled = true;
                    break;
                }
                Cmd::Reload(imp, _) if enabled && imp => {
                    for c in env.channels.lock().unwrap().iter() {
                        c.reload_import();
                    }
                }
                Cmd::Shutdown => {
                    env.close_channels();
                    env.set_state(State::Down, "");
                    return;
                }
                _ => {}
            }
        }
    }
}
