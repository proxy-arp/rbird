//! `protocol bfd`: engine options and static neighbors.

use super::{Key, Opts, Request};
use crate::conf::{BfdConf, ProtoKind};
use crate::proto::{Cmd, ProtoEnv, State, next_cmd};

pub fn conf_of(env: &ProtoEnv) -> BfdConf {
    match &env.conf.kind {
        ProtoKind::Bfd(c) => (**c).clone(),
        _ => unreachable!(),
    }
}

fn opts_line(name: &str, o: &Opts) -> String {
    format!(
        "{name}: min rx {} ms, min tx {} ms, idle tx {} ms, multiplier {}{}",
        o.min_rx / 1000,
        o.min_tx / 1000,
        o.idle_tx / 1000,
        o.mult,
        if o.passive { ", passive" } else { "" }
    )
}

pub async fn run(mut env: ProtoEnv) {
    let c = conf_of(&env);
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
        super::configure(c.single, c.multi, c.listen, (c.single_auth.clone(), c.multi_auth.clone()));
        let reqs: Vec<Request> = c
            .neighbors
            .iter()
            .map(|n| super::request(Key { peer: n.peer, local: n.local, multihop: n.multihop }, &env.conf.name))
            .collect();
        env.status.lock().unwrap().details = vec![opts_line("Single-hop", &c.single), opts_line("Multihop", &c.multi)];
        env.set_state(State::Up, "");
        let stop = loop {
            match next_cmd(&mut env.cmd).await {
                Cmd::Reload(..) => {}
                c => break c,
            }
        };
        drop(reqs);
        match stop {
            Cmd::Disable => enabled = false,
            Cmd::Shutdown => return,
            _ => {}
        }
    }
}
