//! Channels: connect a protocol to a table, applying filters and limits.

use crate::conf::{ChannelConf, Limit, LimitAction};
use crate::filter::{Funcs, Verdict, run_filter};
use crate::net::Prefix;
use crate::rib::{Change, Route, Table};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

#[derive(Default, Debug)]
pub struct ChanStats {
    pub imported: AtomicU64,
    pub filtered: AtomicU64,
    pub exported: AtomicU64,
    pub import_updates: AtomicU64,
    pub import_withdraws: AtomicU64,
    pub import_rejected: AtomicU64,
    pub export_updates: AtomicU64,
    pub export_withdraws: AtomicU64,
    pub export_rejected: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum LimitHit {
    None,
    Warn,
    Block,
    Restart,
    Disable,
}

pub struct Channel {
    pub conf: ChannelConf,
    pub table: Table,
    pub proto_id: usize,
    pub proto_name: String,
    pub funcs: Arc<Funcs>,
    pub stats: ChanStats,
    pub default_pref: u32,
    /// Routes accepted into the table from this channel: (net, path_id)
    accepted: Mutex<HashMap<(Prefix, u32), ()>>,
    /// Routes rejected by import filter (kept if `import keep filtered`)
    filtered: Mutex<HashMap<(Prefix, u32), Route>>,
    /// Raw received routes (Adj-RIB-In) for soft reconfiguration / `import table`
    adj_in: Mutex<HashMap<(Prefix, u32), Route>>,
    warned: Mutex<[bool; 3]>,
}

fn limit_hit(l: Option<Limit>, n: usize, warned: &mut bool) -> LimitHit {
    let Some(l) = l else { return LimitHit::None };
    if n < l.max as usize {
        *warned = false;
        return LimitHit::None;
    }
    match l.action {
        LimitAction::Warn => {
            if !*warned {
                *warned = true;
                return LimitHit::Warn;
            }
            LimitHit::None
        }
        LimitAction::Block => LimitHit::Block,
        LimitAction::Restart => LimitHit::Restart,
        LimitAction::Disable => LimitHit::Disable,
    }
}

impl Channel {
    pub fn new(conf: ChannelConf, table: Table, proto_id: usize, proto_name: &str, funcs: Arc<Funcs>, pref: u32) -> Self {
        Channel {
            default_pref: conf.preference.unwrap_or(pref),
            conf,
            table,
            proto_id,
            proto_name: proto_name.to_string(),
            funcs,
            stats: ChanStats::default(),
            accepted: Mutex::new(HashMap::new()),
            filtered: Mutex::new(HashMap::new()),
            adj_in: Mutex::new(HashMap::new()),
            warned: Mutex::new([false; 3]),
        }
    }

    /// Import a route from the protocol. Returns limit status.
    pub fn import(&self, mut r: Route) -> LimitHit {
        self.stats.import_updates.fetch_add(1, Relaxed);
        r.proto_id = self.proto_id;
        r.proto_name = self.proto_name.clone();
        r.preference = self.default_pref;
        let key = (r.net, r.path_id);
        {
            let mut adj = self.adj_in.lock().unwrap();
            let is_new = !adj.contains_key(&key);
            if is_new {
                let mut w = self.warned.lock().unwrap();
                let hit = limit_hit(self.conf.receive_limit, adj.len(), &mut w[0]);
                if hit != LimitHit::None && hit != LimitHit::Warn {
                    return hit;
                }
                if hit == LimitHit::Warn {
                    log::warn!("{}: receive limit reached", self.proto_name);
                }
            }
            adj.insert(key, r.clone());
        }
        self.filter_in(r)
    }

    fn filter_in(&self, mut r: Route) -> LimitHit {
        let key = (r.net, r.path_id);
        let verdict = run_filter(&self.conf.import, &mut r, &self.funcs);
        if verdict == Verdict::Reject {
            self.stats.import_rejected.fetch_add(1, Relaxed);
            if self.accepted.lock().unwrap().remove(&key).is_some() {
                self.table.withdraw(&key.0, self.proto_id, key.1);
            }
            if self.conf.import_keep_filtered {
                self.filtered.lock().unwrap().insert(key, r);
            }
            return LimitHit::None;
        }
        self.filtered.lock().unwrap().remove(&key);
        let mut acc = self.accepted.lock().unwrap();
        if !acc.contains_key(&key) {
            let mut w = self.warned.lock().unwrap();
            let hit = limit_hit(self.conf.import_limit, acc.len(), &mut w[1]);
            match hit {
                LimitHit::None => {}
                LimitHit::Warn => log::warn!("{}: import limit reached", self.proto_name),
                h => return h,
            }
        }
        acc.insert(key, ());
        drop(acc);
        self.table.update(r);
        LimitHit::None
    }

    pub fn withdraw(&self, net: &Prefix, path_id: u32) {
        self.stats.import_withdraws.fetch_add(1, Relaxed);
        let key = (*net, path_id);
        self.adj_in.lock().unwrap().remove(&key);
        self.filtered.lock().unwrap().remove(&key);
        if self.accepted.lock().unwrap().remove(&key).is_some() {
            self.table.withdraw(net, self.proto_id, path_id);
        }
    }

    /// Re-run import filters over Adj-RIB-In (soft reconfiguration inbound).
    pub fn reload_import(&self) {
        let routes: Vec<Route> = self.adj_in.lock().unwrap().values().cloned().collect();
        for r in routes {
            self.filter_in(r);
        }
    }

    /// Remove everything this channel imported.
    pub fn flush(&self) {
        self.accepted.lock().unwrap().clear();
        self.filtered.lock().unwrap().clear();
        self.adj_in.lock().unwrap().clear();
        self.table.flush_proto(self.proto_id, |_| true);
    }

    pub fn imported_count(&self) -> usize {
        self.accepted.lock().unwrap().len()
    }
    pub fn filtered_count(&self) -> usize {
        self.filtered.lock().unwrap().len()
    }
    pub fn filtered_routes(&self) -> Vec<Route> {
        self.filtered.lock().unwrap().values().cloned().collect()
    }
    pub fn adj_in_routes(&self) -> Vec<Route> {
        self.adj_in.lock().unwrap().values().cloned().collect()
    }

    /// Subscribe to table changes for export.
    pub fn subscribe(&self) -> mpsc::UnboundedReceiver<Change> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.table.subscribe(self.proto_id, tx);
        rx
    }

    /// Compute export candidates for `net`: best route (or all routes when `all`),
    /// excluding routes from this protocol, after export filter.
    pub fn export_net(&self, net: &Prefix, all: bool) -> Vec<Route> {
        let routes = self.table.all(net);
        let mut out = Vec::new();
        for (i, r) in routes.into_iter().enumerate() {
            if !all && i > 0 {
                break;
            }
            if r.proto_id == self.proto_id {
                continue;
            }
            let mut r = r;
            match run_filter(&self.conf.export, &mut r, &self.funcs) {
                Verdict::Accept => out.push(r),
                Verdict::Reject => {
                    self.stats.export_rejected.fetch_add(1, Relaxed);
                }
            }
        }
        out
    }

    pub fn export_limit_hit(&self, exported: usize) -> LimitHit {
        let mut w = self.warned.lock().unwrap();
        limit_hit(self.conf.export_limit, exported, &mut w[2])
    }
}

/// Export accounting for protocols that keep their own set of exported routes
/// (IGPs), given the previous and new exported state of one network.
pub fn count_export(ch: &Channel, was: bool, now: bool) {
    let s = &ch.stats;
    match (was, now) {
        (false, true) => {
            s.export_updates.fetch_add(1, Relaxed);
            s.exported.fetch_add(1, Relaxed);
        }
        (true, true) => {
            s.export_updates.fetch_add(1, Relaxed);
        }
        (true, false) => {
            s.export_withdraws.fetch_add(1, Relaxed);
            s.exported.fetch_sub(1, Relaxed);
        }
        (false, false) => {}
    }
}
