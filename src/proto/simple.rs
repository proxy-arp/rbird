//! Device, Direct and Kernel protocols.
//!
//! This build runs on platforms where touching the OS routing table is not
//! available, so `kernel` acts as an export sink: it keeps a synced FIB view
//! (shown via `show route export <proto>`) and logs changes when debugging.

use super::{Cmd, ProtoEnv, State, next_cmd};
use crate::conf::ProtoKind;
use crate::net::Prefix;
use crate::rib::Route;
use std::collections::HashMap;
use std::sync::atomic::Ordering::Relaxed;

pub async fn run(mut env: ProtoEnv) {
    let mut enabled = !env.conf.disabled;
    let is_kernel = matches!(env.conf.kind, ProtoKind::Kernel { .. });
    if is_kernel && let ProtoKind::Kernel { persist, .. } = env.conf.kind {
        env.status.lock().unwrap().details = vec![format!("Persist: {persist}")];
    }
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
        env.set_state(State::Up, "");
        if !is_kernel || chans.is_empty() {
            loop {
                match next_cmd(&mut env.cmd).await {
                    Cmd::Disable => {
                        env.close_channels();
                        enabled = false;
                        break;
                    }
                    Cmd::Restart => {
                        env.close_channels();
                        break;
                    }
                    Cmd::Shutdown => {
                        env.close_channels();
                        return;
                    }
                    _ => {}
                }
            }
            continue;
        }
        // Kernel: export sink over all channels
        let ch = chans[0].clone();
        let mut rx = ch.subscribe();
        let mut fib: HashMap<Prefix, Route> = HashMap::new();
        for net in ch.table.nets() {
            if let Some(r) = ch.export_net(&net, false).into_iter().next() {
                fib.insert(net, r);
            }
        }
        ch.stats.exported.store(fib.len() as u64, Relaxed);
        let debug = env.conf.debug;
        let stop = loop {
            tokio::select! {
                c = rx.recv() => {
                    let Some(c) = c else { break Cmd::Restart };
                    match ch.export_net(&c.net, false).into_iter().next() {
                        Some(r) => {
                            if debug { log::debug!("{}: kernel <- {} via {:?}", env.conf.name, r.net, r.gw); }
                            ch.stats.export_updates.fetch_add(1, Relaxed);
                            fib.insert(c.net, r);
                        }
                        None => {
                            if fib.remove(&c.net).is_some() {
                                ch.stats.export_withdraws.fetch_add(1, Relaxed);
                                if debug { log::debug!("{}: kernel remove {}", env.conf.name, c.net); }
                            }
                        }
                    }
                    ch.stats.exported.store(fib.len() as u64, Relaxed);
                }
                cmd = next_cmd(&mut env.cmd) => match cmd {
                    Cmd::Reload(..) => {}
                    c => break c,
                }
            }
        };
        match stop {
            Cmd::Disable => {
                env.close_channels();
                enabled = false;
            }
            Cmd::Shutdown => {
                env.close_channels();
                return;
            }
            _ => env.close_channels(),
        }
    }
}
