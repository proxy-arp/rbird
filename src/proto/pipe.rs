//! Pipe protocol: exchanges routes between two tables.

use super::channel::Channel;
use super::{Cmd, ProtoEnv, State, next_cmd};
use crate::conf::ProtoKind;
use crate::rib::Table;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

/// Push the export result for `net` from `src` channel into table `dst`.
fn sync(src: &Channel, dst: &Table, id: usize, net: &crate::net::Prefix) {
    match src.export_net(net, false).into_iter().next() {
        Some(mut r) => {
            r.proto_id = id;
            r.path_id = 0;
            if dst.update(r) {
                src.stats.export_updates.fetch_add(1, Relaxed);
            }
        }
        None => {
            if dst.withdraw(net, id, 0) {
                src.stats.export_withdraws.fetch_add(1, Relaxed);
            }
        }
    }
}

pub async fn run(mut env: ProtoEnv) {
    let ProtoKind::Pipe(pc) = env.conf.kind.clone() else { return };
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
        let Some(cc) = env.conf.channels.first().cloned() else { return };
        let (Some(ta), Some(tb)) = (env.ctx.tables.get(&cc.table).cloned(), env.ctx.tables.get(&pc.peer_table).cloned())
        else {
            env.set_error("unknown table");
            env.set_state(State::Down, "Error: unknown table");
            enabled = false;
            continue;
        };
        env.set_state(State::Start, "");
        let funcs = env.ctx.funcs.clone();
        // a: primary -> peer (export filter); b: peer -> primary (import filter)
        let a = Arc::new(Channel::new(cc.clone(), ta.clone(), env.id, &env.conf.name, funcs.clone(), 0));
        let mut cb = cc.clone();
        cb.table = pc.peer_table.clone();
        cb.export = cc.import.clone();
        let b = Arc::new(Channel::new(cb, tb.clone(), env.id, &env.conf.name, funcs, 0));
        *env.channels.lock().unwrap() = vec![a.clone(), b.clone()];
        let mut ra = a.subscribe();
        let mut rb = b.subscribe();
        for n in ta.nets() {
            sync(&a, &tb, env.id, &n);
        }
        for n in tb.nets() {
            sync(&b, &ta, env.id, &n);
        }
        env.set_state(State::Up, "");
        let stop = loop {
            tokio::select! {
                Some(c) = ra.recv() => sync(&a, &tb, env.id, &c.net),
                Some(c) = rb.recv() => sync(&b, &ta, env.id, &c.net),
                cmd = next_cmd(&mut env.cmd) => match cmd {
                    Cmd::Reload(..) | Cmd::Enable => {
                        for n in ta.nets() { sync(&a, &tb, env.id, &n); }
                        for n in tb.nets() { sync(&b, &ta, env.id, &n); }
                    }
                    c => break c,
                }
            }
        };
        ta.unsubscribe(env.id);
        tb.unsubscribe(env.id);
        ta.flush_proto(env.id, |_| true);
        tb.flush_proto(env.id, |_| true);
        match stop {
            Cmd::Disable => enabled = false,
            Cmd::Shutdown => {
                env.set_state(State::Down, "");
                return;
            }
            _ => {}
        }
    }
}
