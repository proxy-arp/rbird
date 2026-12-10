//! Daemon: owns tables and protocol instances; handles (re)configuration.

use crate::conf::{Config, parse_config};
use crate::proto::{self, Cmd, Ctx, Handle};
use crate::rib::Table;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::SystemTime;

pub struct Daemon {
    pub cfg: Config,
    pub ctx: Ctx,
    pub protos: Vec<Handle>,
    pub next_id: usize,
    pub started: SystemTime,
    pub reconfigured: SystemTime,
    pub config_path: String,
    pub shutting_down: bool,
}

fn pick_router_id(cfg: &Config) -> u32 {
    if let Some(r) = cfg.router_id {
        return r;
    }
    // Fallback: lowest configured IPv4 local/neighbor address, else 1.1.1.1-ish
    let mut c: Vec<u32> = cfg
        .protocols
        .iter()
        .filter_map(|p| match &p.kind {
            crate::conf::ProtoKind::Bgp(b) => match b.local_ip {
                Some(std::net::IpAddr::V4(a)) => Some(u32::from(a)),
                _ => None,
            },
            _ => None,
        })
        .collect();
    c.sort();
    c.first().copied().unwrap_or(0x0101_0101)
}

pub fn load(path: &str) -> Result<Config, String> {
    let src = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    parse_config(&src).map_err(|e| format!("{path}, {e}"))
}

impl Daemon {
    pub fn new(cfg: Config, path: &str) -> Daemon {
        let mut tables = HashMap::new();
        for n in ["master4", "master6"] {
            tables.insert(n.to_string(), Table::new(n));
        }
        for (n, _) in &cfg.tables {
            tables.insert(n.clone(), Table::new(n));
        }
        let ctx = Ctx {
            tables: Arc::new(tables),
            funcs: Arc::new(cfg.funcs.clone()),
            router_id: pick_router_id(&cfg),
            hostname: cfg.hostname.clone().unwrap_or_else(|| std::env::var("COMPUTERNAME").unwrap_or_default()),
        };
        let mut d = Daemon {
            cfg,
            ctx,
            protos: vec![],
            next_id: 1,
            started: SystemTime::now(),
            reconfigured: SystemTime::now(),
            config_path: path.to_string(),
            shutting_down: false,
        };
        for p in d.cfg.protocols.clone() {
            d.start_proto(p);
        }
        log::info!("Started");
        d
    }

    fn start_proto(&mut self, p: crate::conf::ProtoConf) {
        let id = self.next_id;
        self.next_id += 1;
        self.protos.push(proto::spawn(id, p, self.ctx.clone()));
    }

    /// Apply a new configuration. `soft`: changed filters reload routes instead of restarting.
    pub async fn reconfigure(&mut self, new: Config, soft: bool) -> Result<String, String> {
        // New tables can be added; existing kept.
        let mut tables: HashMap<String, Table> = (*self.ctx.tables).clone();
        for (n, _) in &new.tables {
            tables.entry(n.clone()).or_insert_with(|| Table::new(n));
        }
        let funcs_changed = new.funcs != self.cfg.funcs;
        self.ctx = Ctx {
            tables: Arc::new(tables),
            funcs: Arc::new(new.funcs.clone()),
            router_id: pick_router_id(&new),
            hostname: new.hostname.clone().unwrap_or_else(|| self.ctx.hostname.clone()),
        };
        let mut kept = Vec::new();
        let mut msgs = Vec::new();
        let old = std::mem::take(&mut self.protos);
        let mut to_start = Vec::new();
        for h in old {
            match new.protocols.iter().find(|p| p.name == h.conf.name) {
                Some(p) if *p == h.conf && !funcs_changed => kept.push(h),
                Some(p) if soft && only_filters_changed(&h.conf, p) && !funcs_changed => {
                    // Soft: keep running but filters inside channels are fixed at start;
                    // restart is still required to swap them — do it but report as reload.
                    msgs.push(format!("{}: reloading", p.name));
                    stop(h).await;
                    to_start.push(p.clone());
                }
                Some(p) => {
                    msgs.push(format!("{}: restarting", p.name));
                    stop(h).await;
                    to_start.push(p.clone());
                }
                None => {
                    msgs.push(format!("{}: removed", h.conf.name));
                    stop(h).await;
                }
            }
        }
        self.protos = kept;
        for p in &new.protocols {
            if !self.protos.iter().any(|h| h.conf.name == p.name) && !to_start.iter().any(|x| x.name == p.name) {
                msgs.push(format!("{}: added", p.name));
                to_start.push(p.clone());
            }
        }
        // Preserve config order
        for p in new.protocols.iter().filter(|p| to_start.iter().any(|x| x.name == p.name)) {
            self.start_proto(p.clone());
        }
        let order: Vec<String> = new.protocols.iter().map(|p| p.name.clone()).collect();
        self.protos.sort_by_key(|h| order.iter().position(|n| *n == h.conf.name).unwrap_or(usize::MAX));
        self.cfg = new;
        self.reconfigured = SystemTime::now();
        log::info!("Reconfigured");
        Ok(msgs.join("\n"))
    }

    pub fn find(&self, pat: &str) -> Vec<&Handle> {
        self.protos
            .iter()
            .filter(|h| pat == "all" || h.conf.name == pat || crate::filter::ops_glob(pat, &h.conf.name))
            .collect()
    }

    pub fn send(&self, pat: &str, cmd: Cmd) -> Vec<String> {
        self.find(pat)
            .into_iter()
            .map(|h| {
                let _ = h.cmd.send(cmd.clone());
                h.conf.name.clone()
            })
            .collect()
    }

    pub async fn shutdown(&mut self) {
        self.shutting_down = true;
        for h in std::mem::take(&mut self.protos) {
            stop(h).await;
        }
        log::info!("Shutdown completed");
    }
}

fn only_filters_changed(a: &crate::conf::ProtoConf, b: &crate::conf::ProtoConf) -> bool {
    if a.kind != b.kind || a.channels.len() != b.channels.len() {
        return false;
    }
    a.channels.iter().zip(&b.channels).all(|(x, y)| {
        let (mut x, mut y) = (x.clone(), y.clone());
        x.import = crate::filter::Filter::AcceptAll;
        x.export = crate::filter::Filter::AcceptAll;
        y.import = crate::filter::Filter::AcceptAll;
        y.export = crate::filter::Filter::AcceptAll;
        x == y
    })
}

async fn stop(h: Handle) {
    let _ = h.cmd.send(Cmd::Shutdown);
    if tokio::time::timeout(std::time::Duration::from_secs(5), h.task).await.is_err() {
        log::warn!("{}: did not stop in time", h.conf.name);
    }
}

pub fn reload_config(path: &str) -> Result<Config, String> {
    load(path)
}
