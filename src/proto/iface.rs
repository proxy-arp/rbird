//! Device and Direct protocols: interface scanning and connected-network routes.

use super::{Cmd, ProtoEnv, State, next_cmd};
use crate::conf::ProtoKind;
use crate::net::Prefix;
use crate::os::kroute::{self, Iface};
use crate::rib::{Route, Source};
use std::collections::HashMap;
use std::time::Duration;

fn iface_line(i: &Iface) -> String {
    let addrs: Vec<String> = i.addrs.iter().map(|(a, l)| format!("{a}/{l}")).collect();
    format!(
        "{} (index {}) {}{} MTU {} {}",
        i.name,
        i.index,
        if i.up { "up" } else { "down" },
        if i.loopback { " loopback" } else { "" },
        i.mtu,
        addrs.join(" ")
    )
}

/// BIRD-style interface pattern list: "eth*", "-lo", "*"; empty list = all.
pub fn iface_match(pats: &[String], name: &str) -> bool {
    if pats.is_empty() {
        return true;
    }
    for p in pats {
        let (neg, p) = p.strip_prefix('-').map(|x| (true, x)).unwrap_or((false, p.as_str()));
        if crate::filter::ops_glob(p, name) {
            return !neg;
        }
    }
    false
}

pub async fn run(mut env: ProtoEnv) {
    let (scan_time, pats, direct) = match &env.conf.kind {
        ProtoKind::Device { scan_time } => (*scan_time, vec![], false),
        ProtoKind::Direct { interfaces } => (10, interfaces.clone(), true),
        _ => return,
    };
    if !kroute::SUPPORTED {
        log::warn!("{}: interface scanning needs Linux; no interfaces will be seen", env.conf.name);
    }
    let mut enabled = !env.conf.disabled;
    loop {
        if !enabled {
            env.set_state(State::Down, "");
            match next_cmd(&mut env.cmd).await {
                Cmd::Enable | Cmd::Restart => enabled = true,
                Cmd::Shutdown => return,
                _ => {}
            }
            continue;
        }
        let chans = env.open_channels(super::default_pref(&env.conf.kind));
        env.set_state(State::Up, "");
        let mut tick = tokio::time::interval(Duration::from_secs(scan_time.max(1) as u64));
        // direct routes we announced: net -> ifname
        let mut have: HashMap<Prefix, String> = HashMap::new();
        let mut last: Vec<Iface> = vec![];
        let stop = loop {
            tokio::select! {
                _ = tick.tick(), if kroute::SUPPORTED => {
                    let Ok(Ok(ifs)) = tokio::task::spawn_blocking(kroute::interfaces).await else { continue };
                    if ifs != last {
                        for i in &ifs {
                            if last.iter().find(|o| o.index == i.index).is_none_or(|o| o.up != i.up) {
                                log::info!("{}: interface {} {}", env.conf.name, i.name, if i.up { "up" } else { "down" });
                            }
                        }
                        env.status.lock().unwrap().details = ifs.iter().map(iface_line).collect();
                        last = ifs.clone();
                    }
                    if direct {
                        let mut want: HashMap<Prefix, String> = HashMap::new();
                        for i in ifs.iter().filter(|i| i.up && iface_match(&pats, &i.name)) {
                            for (a, l) in &i.addrs {
                                let net = Prefix::new(*a, *l);
                                // skip host routes and IPv6 link-local
                                if net.len == net.afi().max_len() || matches!(a, std::net::IpAddr::V6(v) if v.segments()[0] & 0xffc0 == 0xfe80) {
                                    continue;
                                }
                                want.entry(net).or_insert_with(|| i.name.clone());
                            }
                        }
                        for (net, _) in have.iter().filter(|(n, _)| !want.contains_key(n)) {
                            for c in &chans { c.withdraw(net, 0); }
                        }
                        for (net, ifn) in &want {
                            if have.get(net) == Some(ifn) { continue; }
                            for c in chans.iter().filter(|c| c.conf.afi == net.afi()) {
                                let mut r = Route::new(*net, env.id, &env.conf.name, Source::Device);
                                r.ifname = Some(ifn.clone());
                                r.scope = 253;
                                c.import(r);
                            }
                        }
                        have = want;
                    }
                }
                cmd = next_cmd(&mut env.cmd) => match cmd {
                    Cmd::Reload(..) => {}
                    c => break c,
                }
            }
        };
        env.close_channels();
        match stop {
            Cmd::Disable => enabled = false,
            Cmd::Shutdown => return,
            _ => {}
        }
    }
}
