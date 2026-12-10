//! Per-session export state (Adj-RIB-Out) and update generation.

use super::export::{ExportCtx, announce, pack, withdraw};
use crate::attrs::Attrs;
use crate::msg::{Ctx, Nlri};
use crate::net::{Afi, Prefix};
use crate::proto::channel::{Channel, LimitHit};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

#[derive(Default)]
pub struct AdjOut {
    /// (afi, net) -> path_id -> attrs
    pub routes: HashMap<(Afi, Prefix), HashMap<u32, Attrs>>,
    pub count: [usize; 2],
}

fn ai(a: Afi) -> usize {
    if a == Afi::Ipv4 { 0 } else { 1 }
}

pub struct Exporter<'a> {
    pub x: ExportCtx<'a>,
    pub ctx: Ctx,
    pub chans: Vec<Arc<Channel>>,
}

impl Exporter<'_> {
    fn path_id(r: &crate::rib::Route) -> u32 {
        ((r.proto_id as u32 & 0xFFFF) << 16) | (r.path_id & 0xFFFF)
    }

    /// Compute messages for a set of changed nets in one family.
    pub fn changes(&self, adj: &mut AdjOut, ch: &Channel, nets: &BTreeSet<Prefix>) -> (Vec<Vec<u8>>, LimitHit) {
        let afi = ch.conf.afi;
        let tx_all = self.ctx.tx(afi);
        let mut groups: HashMap<Attrs, Vec<Nlri>> = HashMap::new();
        let mut wd: Vec<Nlri> = Vec::new();
        let mut hit = LimitHit::None;
        for net in nets {
            let mut new: HashMap<u32, Attrs> = HashMap::new();
            for r in ch.export_net(net, tx_all) {
                if let Some(a) = self.x.prepare(&r, &ch.conf) {
                    let id = if tx_all { Self::path_id(&r) } else { 0 };
                    new.entry(id).or_insert(a);
                }
                if !tx_all && !new.is_empty() {
                    break;
                }
            }
            let key = (afi, *net);
            let old = adj.routes.remove(&key).unwrap_or_default();
            for id in old.keys() {
                if !new.contains_key(id) {
                    wd.push(Nlri { prefix: *net, path_id: *id });
                    adj.count[ai(afi)] -= 1;
                    ch.stats.export_withdraws.fetch_add(1, Relaxed);
                }
            }
            let mut sent: HashMap<u32, Attrs> = HashMap::new();
            for (id, a) in new {
                if old.get(&id) == Some(&a) {
                    sent.insert(id, a);
                    continue;
                }
                if !old.contains_key(&id) {
                    match ch.export_limit_hit(adj.count[ai(afi)]) {
                        LimitHit::None => {}
                        LimitHit::Warn => log::warn!("{}: export limit reached", ch.proto_name),
                        LimitHit::Block => continue,
                        h => {
                            hit = h;
                            continue;
                        }
                    }
                    adj.count[ai(afi)] += 1;
                }
                ch.stats.export_updates.fetch_add(1, Relaxed);
                groups.entry(a.clone()).or_default().push(Nlri { prefix: *net, path_id: id });
                sent.insert(id, a);
            }
            if !sent.is_empty() {
                adj.routes.insert(key, sent);
            }
        }
        ch.stats.exported.store(adj.count[ai(afi)] as u64, Relaxed);
        let mut out = Vec::new();
        if !wd.is_empty() {
            pack(withdraw(afi, wd), &self.ctx, &mut out);
        }
        for (a, nlri) in groups {
            pack(announce(afi, nlri, a, self.x.n), &self.ctx, &mut out);
        }
        (out, hit)
    }

    /// Full export of a channel (initial sync or route refresh).
    pub fn full(&self, adj: &mut AdjOut, ch: &Channel) -> (Vec<Vec<u8>>, LimitHit) {
        let mut nets: BTreeSet<Prefix> = ch.table.nets().into_iter().collect();
        nets.extend(adj.routes.keys().filter(|k| k.0 == ch.conf.afi).map(|k| k.1));
        self.changes(adj, ch, &nets)
    }
}
