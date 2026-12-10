//! Kernel protocol: syncs the best routes of a table into the OS routing table (Linux
//! netlink), periodically rescans it, optionally learns foreign routes (`learn`), and
//! removes its routes on shutdown unless `persist`.

use super::{Cmd, ProtoEnv, State, next_cmd};
use crate::conf::ProtoKind;
use crate::net::Prefix;
use crate::os::kroute::{self, KDest, KRoute, MAIN_TABLE};
use crate::rib::{Dest, Route, Source};
use std::collections::HashMap;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

fn to_kernel(r: &Route, table: u32, metric: u32) -> KRoute {
    let dest = match r.dest {
        Dest::Unicast => KDest::Unicast,
        Dest::Blackhole => KDest::Blackhole,
        Dest::Unreachable => KDest::Unreachable,
        Dest::Prohibit => KDest::Prohibit,
    };
    let ifindex = r.ifname.as_deref().and_then(kroute::ifindex);
    KRoute { net: r.net, dest, gw: r.gw, ifindex, metric: Some(metric), table }
}

/// Run blocking kernel operations off the async runtime.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.expect("kernel worker panicked")
}

pub async fn run(mut env: ProtoEnv) {
    let ProtoKind::Kernel { persist, learn, scan_time, kernel_table, metric } = env.conf.kind.clone() else { return };
    let table = kernel_table.unwrap_or(MAIN_TABLE);
    env.status.lock().unwrap().details = vec![
        format!("Kernel table: {table}"),
        format!("Persist: {persist}, learn: {learn}, scan time: {scan_time} s, metric: {metric}"),
    ];
    if !kroute::SUPPORTED {
        log::warn!("{}: OS routing table sync needs Linux; running as export-only view", env.conf.name);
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
        env.set_state(State::Start, "");
        let chans = env.open_channels(super::default_pref(&env.conf.kind));
        let Some(ch) = chans.first().cloned() else {
            env.set_state(State::Up, "no channel");
            match next_cmd(&mut env.cmd).await {
                Cmd::Shutdown => return,
                Cmd::Disable => enabled = false,
                _ => {}
            }
            continue;
        };
        let v6 = ch.conf.afi == crate::net::Afi::Ipv6;
        let mut rx = ch.subscribe();
        // installed: what we believe is in the kernel
        let mut fib: HashMap<Prefix, KRoute> = HashMap::new();
        let mut errors = 0u64;
        for net in ch.table.nets() {
            if net.addr.is_ipv6() != v6 {
                continue;
            }
            if let Some(r) = ch.export_net(&net, false).into_iter().next() {
                fib.insert(net, to_kernel(&r, table, metric));
            }
        }
        if kroute::SUPPORTED {
            let all: Vec<KRoute> = fib.values().cloned().collect();
            errors += blocking(move || all.iter().filter(|k| kroute::replace(k).is_err()).count() as u64).await;
        }
        ch.stats.exported.store(fib.len() as u64, Relaxed);
        env.set_state(State::Up, "");
        let mut scan = tokio::time::interval(Duration::from_secs(scan_time.max(1) as u64));
        let mut learned: HashMap<Prefix, KRoute> = HashMap::new();
        let mut recover_pending = crate::gr::recovering();
        let stop = loop {
            tokio::select! {
                _ = crate::gr::done(), if recover_pending => {
                    recover_pending = false;
                    scan.reset_immediately();
                }
                c = rx.recv() => {
                    let Some(c) = c else { break Cmd::Restart };
                    if c.net.addr.is_ipv6() != v6 { continue; }
                    let new = ch.export_net(&c.net, false).into_iter().next().map(|r| to_kernel(&r, table, metric));
                    match new {
                        Some(k) if fib.get(&c.net) != Some(&k) => {
                            ch.stats.export_updates.fetch_add(1, Relaxed);
                            if kroute::SUPPORTED {
                                let kk = k.clone();
                                if let Err(e) = blocking(move || kroute::replace(&kk)).await {
                                    errors += 1;
                                    log::warn!("{}: cannot install {}: {e}", env.conf.name, k.net);
                                }
                            }
                            fib.insert(c.net, k);
                        }
                        Some(_) => {}
                        None => if let Some(old) = fib.remove(&c.net) {
                            ch.stats.export_withdraws.fetch_add(1, Relaxed);
                            if kroute::SUPPORTED {
                                if let Err(e) = blocking(move || kroute::delete(&old)).await {
                                    errors += 1;
                                    log::warn!("{}: cannot remove {}: {e}", env.conf.name, c.net);
                                }
                            }
                        }
                    }
                    ch.stats.exported.store(fib.len() as u64, Relaxed);
                }
                _ = scan.tick(), if kroute::SUPPORTED => {
                    let snapshot = fib.clone();
                    // during our graceful restart recovery, keep routes left by the previous run
                    let recovering = crate::gr::recovering();
                    if recovering {
                        recover_pending = true;
                    }
                    let res = blocking(move || -> std::io::Result<(Vec<KRoute>, u64)> {
                        let cur = kroute::dump(v6, table)?;
                        let mut fixed = 0;
                        // remove our stale routes, reinstall missing / changed ones
                        for (k, ours) in &cur {
                            if *ours && !recovering && snapshot.get(&k.net).is_none_or(|w| w.gw != k.gw || w.dest != k.dest) {
                                let _ = kroute::delete(k);
                                fixed += 1;
                            }
                        }
                        for w in snapshot.values() {
                            if !cur.iter().any(|(k, ours)| *ours && k.net == w.net && k.gw == w.gw && k.dest == w.dest) {
                                let _ = kroute::replace(w);
                                fixed += 1;
                            }
                        }
                        Ok((cur.into_iter().filter(|(_, o)| !o).map(|(k, _)| k).collect(), fixed))
                    }).await;
                    match res {
                        Ok((foreign, fixed)) => {
                            if fixed > 0 {
                                log::info!("{}: kernel scan fixed {fixed} routes", env.conf.name);
                            }
                            if learn {
                                sync_learned(&env, &ch, &mut learned, foreign);
                            }
                        }
                        Err(e) => log::warn!("{}: kernel scan failed: {e}", env.conf.name),
                    }
                    env.set_info(if errors > 0 { "install errors, see log" } else { "" });
                }
                cmd = next_cmd(&mut env.cmd) => match cmd {
                    Cmd::Reload(..) => {}
                    c => break c,
                }
            }
        };
        if kroute::SUPPORTED && !persist && !crate::gr::stopping() {
            let all: Vec<KRoute> = fib.into_values().collect();
            blocking(move || all.iter().for_each(|k| drop(kroute::delete(k)))).await;
        }
        env.close_channels();
        match stop {
            Cmd::Disable => enabled = false,
            Cmd::Shutdown => return,
            _ => {}
        }
    }
}

/// Import foreign kernel routes (`learn`) as RTS_INHERIT routes.
fn sync_learned(env: &ProtoEnv, ch: &super::channel::Channel, learned: &mut HashMap<Prefix, KRoute>, cur: Vec<KRoute>) {
    let now: HashMap<Prefix, KRoute> = cur.into_iter().map(|k| (k.net, k)).collect();
    for (net, _) in learned.iter().filter(|(n, _)| !now.contains_key(n)) {
        ch.withdraw(net, 0);
    }
    for (net, k) in &now {
        if learned.get(net) == Some(k) {
            continue;
        }
        let mut r = Route::new(*net, env.id, &env.conf.name, Source::Kernel);
        r.gw = k.gw;
        r.ifname = k.ifindex.and_then(kroute::ifname);
        r.igp_metric = k.metric;
        r.dest = match k.dest {
            KDest::Unicast => Dest::Unicast,
            KDest::Blackhole => Dest::Blackhole,
            KDest::Unreachable => Dest::Unreachable,
            KDest::Prohibit => Dest::Prohibit,
        };
        ch.import(r);
    }
    *learned = now;
}
