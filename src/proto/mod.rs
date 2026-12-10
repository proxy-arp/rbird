//! Protocol runtime: common state, commands and spawning.

pub mod channel;
pub mod pipe;
pub mod iface;
pub mod kernel;
pub mod static_;

use crate::conf::{ProtoConf, ProtoKind};
use crate::filter::Funcs;
use crate::rib::Table;
use channel::Channel;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use tokio::sync::mpsc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Down,
    Start,
    Up,
    Stop,
}

impl State {
    pub fn name(&self) -> &'static str {
        match self {
            State::Down => "down",
            State::Start => "start",
            State::Up => "up",
            State::Stop => "stop",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Cmd {
    Enable,
    Disable,
    Restart,
    /// Reload routes: (import, export)
    Reload(bool, bool),
    Shutdown,
}

#[derive(Debug, Clone)]
pub struct Status {
    pub state: State,
    pub info: String,
    pub since: SystemTime,
    pub last_error: Option<String>,
    /// Free-form detail lines for `show protocols all`
    pub details: Vec<String>,
}

impl Status {
    fn new() -> Self {
        Status { state: State::Down, info: String::new(), since: SystemTime::now(), last_error: None, details: vec![] }
    }
}

/// Shared resources available to every protocol.
#[derive(Clone)]
pub struct Ctx {
    pub tables: Arc<HashMap<String, Table>>,
    pub funcs: Arc<Funcs>,
    pub router_id: u32,
    pub hostname: String,
}

pub struct Handle {
    pub id: usize,
    pub conf: ProtoConf,
    pub status: Arc<Mutex<Status>>,
    pub channels: Arc<Mutex<Vec<Arc<Channel>>>>,
    pub cmd: mpsc::UnboundedSender<Cmd>,
    pub task: tokio::task::JoinHandle<()>,
}

/// Everything a protocol task gets.
pub struct ProtoEnv {
    pub id: usize,
    pub conf: ProtoConf,
    pub ctx: Ctx,
    pub status: Arc<Mutex<Status>>,
    pub channels: Arc<Mutex<Vec<Arc<Channel>>>>,
    pub cmd: mpsc::UnboundedReceiver<Cmd>,
}

impl ProtoEnv {
    pub fn set_state(&self, st: State, info: &str) {
        let mut s = self.status.lock().unwrap();
        if s.state != st {
            s.since = SystemTime::now();
            log::info!("{}: state changed to {}", self.conf.name, st.name());
        }
        s.state = st;
        s.info = info.to_string();
    }
    pub fn set_info(&self, info: &str) {
        self.status.lock().unwrap().info = info.to_string();
    }
    pub fn set_error(&self, e: &str) {
        self.status.lock().unwrap().last_error = Some(e.to_string());
    }

    /// (Re)create channels with fresh state.
    pub fn open_channels(&self, default_pref: u32) -> Vec<Arc<Channel>> {
        let mut v = Vec::new();
        for c in &self.conf.channels {
            let Some(t) = self.ctx.tables.get(&c.table) else {
                log::error!("{}: unknown table {}", self.conf.name, c.table);
                continue;
            };
            v.push(Arc::new(Channel::new(
                c.clone(),
                t.clone(),
                self.id,
                &self.conf.name,
                self.ctx.funcs.clone(),
                default_pref,
            )));
        }
        *self.channels.lock().unwrap() = v.clone();
        v
    }

    pub fn close_channels(&self) {
        for c in self.channels.lock().unwrap().iter() {
            c.table.unsubscribe(self.id);
            c.flush();
        }
    }
}

/// Default route preferences per protocol type (BIRD values).
pub fn default_pref(k: &ProtoKind) -> u32 {
    match k {
        ProtoKind::Device { .. } | ProtoKind::Direct { .. } => 240,
        ProtoKind::Static { .. } => 200,
        ProtoKind::Kernel { .. } => 10,
        ProtoKind::Bgp(_) => 100,
        ProtoKind::Rip(_) => crate::rip::PREFERENCE,
        ProtoKind::Radv(_) => crate::radv::PREFERENCE,
        ProtoKind::Babel(_) => crate::babel::PREFERENCE,
        ProtoKind::Ospf(_) => crate::ospf::PREFERENCE,
        ProtoKind::Pipe(_) | ProtoKind::Rpki(_) | ProtoKind::Bfd(_) | ProtoKind::Mrt(_) => 0,
    }
}

pub fn spawn(id: usize, conf: ProtoConf, ctx: Ctx) -> Handle {
    let (tx, rx) = mpsc::unbounded_channel();
    let status = Arc::new(Mutex::new(Status::new()));
    let channels = Arc::new(Mutex::new(Vec::new()));
    let env = ProtoEnv { id, conf: conf.clone(), ctx, status: status.clone(), channels: channels.clone(), cmd: rx };
    let task = match &conf.kind {
        ProtoKind::Static { .. } => tokio::spawn(static_::run(env)),
        ProtoKind::Bgp(_) => tokio::spawn(crate::bgp::run(env)),
        ProtoKind::Pipe(_) => tokio::spawn(pipe::run(env)),
        ProtoKind::Rpki(_) => tokio::spawn(crate::rpki::rtr::run(env)),
        ProtoKind::Bfd(_) => tokio::spawn(crate::bfd::proto::run(env)),
        ProtoKind::Mrt(_) => tokio::spawn(crate::mrt::proto::run(env)),
        ProtoKind::Rip(_) => tokio::spawn(crate::rip::run(env)),
        ProtoKind::Radv(_) => tokio::spawn(crate::radv::run(env)),
        ProtoKind::Babel(_) => tokio::spawn(crate::babel::run(env)),
        ProtoKind::Ospf(_) => tokio::spawn(crate::ospf::run(env)),
        ProtoKind::Kernel { .. } => tokio::spawn(kernel::run(env)),
        _ => tokio::spawn(iface::run(env)),
    };
    Handle { id, conf, status, channels, cmd: tx, task }
}

/// Wait helper: returns the next command, or None if the sender is gone.
pub async fn next_cmd(rx: &mut mpsc::UnboundedReceiver<Cmd>) -> Cmd {
    rx.recv().await.unwrap_or(Cmd::Shutdown)
}
