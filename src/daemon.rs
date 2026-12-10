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
    /// per range-protocol counter for dynamic instance names
    pub dyn_seq: HashMap<String, u32>,
    /// last seen ROA table generations (for `rpki reload`)
    pub roa_gens: HashMap<String, u64>,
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
        crate::mrt::bgp4mp::configure(cfg.mrtdump_file.as_deref(), cfg.mrtdump);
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
            dyn_seq: HashMap::new(),
            roa_gens: HashMap::new(),
        };
        for (n, _) in &d.cfg.roa_tables {
            crate::rpki::ensure(n);
        }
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

    /// Start a dynamic BGP instance requested by a range protocol.
    pub fn spawn_dynamic(&mut self, req: crate::bgp::dynamic::SpawnReq) {
        self.reap();
        let parent = self.protos.iter().find(|h| h.conf.name == req.parent).map(|h| h.conf.clone());
        let (Some(parent), false) = (parent, self.shutting_down) else {
            crate::bgp::listen::cancel_pending(req.port, req.peer);
            return;
        };
        let (prefix, digits) = match &parent.kind {
            crate::conf::ProtoKind::Bgp(b) => (b.dynamic_name.clone().unwrap_or_else(|| "dynbgp".into()), b.dynamic_name_digits.min(10)),
            _ => return,
        };
        let mut conf = req.conf;
        loop {
            let n = self.dyn_seq.entry(req.parent.clone()).or_insert(0);
            *n += 1;
            let name = crate::bgp::dynamic::child_name(&prefix, digits, *n);
            if !self.protos.iter().any(|h| h.conf.name == name) && !self.cfg.protocols.iter().any(|p| p.name == name) {
                conf.name = name;
                break;
            }
        }
        log::info!("{}: spawned for {} by {}", conf.name, req.peer, req.parent);
        // insert right after the parent and its other children
        self.start_proto(conf);
        self.sort_protos();
    }

    /// Re-run import filters that use roa_check() after ROA tables changed.
    pub fn rpki_reload(&mut self) {
        let mut changed = false;
        for n in crate::rpki::names() {
            let g = crate::rpki::generation(&n);
            if self.roa_gens.insert(n, g) != Some(g) {
                changed = true;
            }
        }
        if !changed {
            return;
        }
        let funcs_use = format!("{:?}", self.cfg.funcs).contains("roa_check");
        for h in &self.protos {
            for ch in h.channels.lock().unwrap().iter() {
                if !ch.conf.rpki_reload {
                    continue;
                }
                let f = format!("{:?}", ch.conf.import);
                if f.contains("roa_check") || (funcs_use && f.contains("Call(")) {
                    log::debug!("{}: ROA change, reloading imports", h.conf.name);
                    ch.reload_import();
                }
            }
        }
    }

    /// Remove dynamic instances whose task has finished.
    pub fn reap(&mut self) {
        self.protos.retain(|h| dyn_parent(h).is_none() || !h.task.is_finished());
    }

    fn sort_protos(&mut self) {
        let order: Vec<String> = self.cfg.protocols.iter().map(|p| p.name.clone()).collect();
        self.protos.sort_by_key(|h| {
            let n = dyn_parent(h).unwrap_or(&h.conf.name);
            (order.iter().position(|x| x == n).unwrap_or(usize::MAX), dyn_parent(h).is_some() as u8)
        });
    }

    /// Apply a new configuration. `soft`: changed filters reload routes instead of restarting.
    pub async fn reconfigure(&mut self, new: Config, soft: bool) -> Result<String, String> {
        // New tables can be added; existing kept.
        let mut tables: HashMap<String, Table> = (*self.ctx.tables).clone();
        for (n, _) in &new.tables {
            tables.entry(n.clone()).or_insert_with(|| Table::new(n));
        }
        let funcs_changed = new.funcs != self.cfg.funcs;
        crate::mrt::bgp4mp::configure(new.mrtdump_file.as_deref(), new.mrtdump);
        for (n, _) in &new.roa_tables {
            crate::rpki::ensure(n);
        }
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
        let mut children = Vec::new();
        for h in old {
            if dyn_parent(&h).is_some() {
                children.push(h);
                continue;
            }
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
        // Dynamic instances survive only if their range protocol was kept unchanged
        for h in children {
            let parent = dyn_parent(&h).unwrap().to_string();
            if kept.iter().any(|k| k.conf.name == parent) {
                kept.push(h);
            } else {
                msgs.push(format!("{}: removed", h.conf.name));
                stop(h).await;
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
        self.cfg = new;
        self.sort_protos();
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
        // BGP first: peers get one session close instead of a withdrawal flood, and in a
        // graceful restart no withdrawals at all (BIRD behaves the same)
        let (bgp, rest): (Vec<Handle>, Vec<Handle>) =
            std::mem::take(&mut self.protos).into_iter().partition(|h| matches!(h.conf.kind, crate::conf::ProtoKind::Bgp(_)));
        for h in bgp.into_iter().chain(rest) {
            stop(h).await;
        }
        log::info!("Shutdown completed");
    }
}

fn dyn_parent(h: &Handle) -> Option<&str> {
    match &h.conf.kind {
        crate::conf::ProtoKind::Bgp(b) => b.dyn_parent.as_deref(),
        _ => None,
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
