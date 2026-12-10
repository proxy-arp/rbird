//! Dynamic BGP (`neighbor range`): the range protocol accepts connections and asks the
//! daemon to spawn a separate instance per remote address (like BIRD's dynbgpN).

use super::listen;
use crate::conf::{ProtoConf, ProtoKind};
use crate::proto::{Cmd, ProtoEnv, State};
use std::net::IpAddr;
use std::sync::OnceLock;
use tokio::sync::mpsc;

/// Request to the daemon: start this (already prepared) protocol configuration.
pub struct SpawnReq {
    pub parent: String,
    pub conf: ProtoConf,
    pub port: u16,
    pub peer: IpAddr,
}

static SPAWNER: OnceLock<mpsc::UnboundedSender<SpawnReq>> = OnceLock::new();

/// Called once by the daemon; returns the request stream.
pub fn init() -> mpsc::UnboundedReceiver<SpawnReq> {
    let (tx, rx) = mpsc::unbounded_channel();
    let _ = SPAWNER.set(tx);
    rx
}

/// Build the child configuration (name is assigned by the daemon).
pub fn child_conf(parent: &ProtoConf, peer: IpAddr) -> ProtoConf {
    let mut c = parent.clone();
    if let ProtoKind::Bgp(b) = &mut c.kind {
        b.neighbor_ip = Some(peer);
        b.neighbor_range = None;
        b.passive = true;
        b.dyn_parent = Some(parent.name.clone());
    }
    c.disabled = false;
    c
}

/// Name of the n-th dynamic instance.
pub fn child_name(prefix: &str, digits: u8, n: u32) -> String {
    format!("{prefix}{n:0w$}", w = digits as usize)
}

/// Main loop of a range protocol: never establishes a session itself.
pub async fn run_parent(mut env: ProtoEnv, mut incoming: mpsc::UnboundedReceiver<listen::Incoming>, port: u16) {
    let mut enabled = !env.conf.disabled;
    loop {
        env.set_state(if enabled { State::Start } else { State::Down }, if enabled { "Passive" } else { "" });
        tokio::select! {
            Some(c) = incoming.recv() => {
                let peer = c.1.ip();
                if !enabled {
                    continue;
                }
                match listen::handoff(port, c) {
                    Ok(true) => {
                        let req = SpawnReq { parent: env.conf.name.clone(), conf: child_conf(&env.conf, peer), port, peer };
                        match SPAWNER.get() {
                            Some(tx) if tx.send(req).is_ok() => log::info!("{}: incoming connection from {peer}, spawning instance", env.conf.name),
                            _ => listen::cancel_pending(port, peer),
                        }
                    }
                    Ok(false) => {}
                    Err(_) => log::debug!("{}: duplicate connection from {peer} dropped", env.conf.name),
                }
            }
            cmd = crate::proto::next_cmd(&mut env.cmd) => match cmd {
                Cmd::Disable => enabled = false,
                Cmd::Enable | Cmd::Restart => enabled = true,
                Cmd::Shutdown => break,
                Cmd::Reload(..) => {}
            }
        }
    }
    listen::unregister(env.id);
    env.set_state(State::Down, "");
}
