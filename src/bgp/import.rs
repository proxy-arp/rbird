//! Processing received UPDATEs into channel imports.

use super::open::Negotiated;
use crate::attrs::{Attrs, C_LLGR_STALE, SegType};
use crate::conf::BgpConf;
use crate::msg::{Nlri, Update};
use crate::net::Afi;
use crate::proto::channel::{Channel, LimitHit};
use crate::rib::{BgpSrc, Route, Source};
use std::net::IpAddr;
use std::sync::Arc;

pub struct ImportCtx<'a> {
    pub c: &'a BgpConf,
    pub n: &'a Negotiated,
    pub peer_addr: IpAddr,
    pub router_id: u32,
    pub cluster_id: u32,
    pub chans: &'a [Arc<Channel>],
    pub proto_id: usize,
    pub proto_name: &'a str,
}

impl ImportCtx<'_> {
    fn chan(&self, afi: Afi) -> Option<&Arc<Channel>> {
        self.chans.iter().find(|c| c.conf.afi == afi && self.n.afs.contains(&afi))
    }

    /// Returns a reason if the route must be dropped (loop etc.).
    fn check(&self, a: &Attrs) -> Option<&'static str> {
        let c = self.c;
        let allow = c.allow_local_as.unwrap_or(0) as usize;
        if a.as_path.count(c.local_as) > allow {
            return Some("AS path loop");
        }
        if let Some(conf) = c.confederation
            && a.as_path.count(conf) > allow
        {
            return Some("AS path loop (confederation)");
        }
        if !c.allow_as_sets && a.as_path.segs.iter().any(|s| s.typ == SegType::Set) {
            return Some("AS_SET not allowed");
        }
        if !self.n.ibgp {
            if c.enforce_first_as && a.as_path.first() != Some(self.n.peer_as) && !c.rs_client {
                return Some("first AS mismatch");
            }
        } else {
            if a.originator_id == Some(self.router_id) {
                return Some("originator ID loop");
            }
            if a.cluster_list.contains(&self.cluster_id) {
                return Some("cluster list loop");
            }
        }
        None
    }

    fn build(&self, net: Nlri, a: &Arc<Attrs>, nh: Option<IpAddr>, ch: &Channel) -> Route {
        let mut r = Route::new(net.prefix, self.proto_id, self.proto_name, Source::Bgp);
        r.path_id = net.path_id;
        r.attrs = a.clone();
        r.from = Some(self.peer_addr);
        r.gw = nh;
        // Recursive next hop (iBGP / multihop): IGP metric from covering route
        let recursive = ch.conf.gateway_recursive.unwrap_or(self.n.ibgp || self.c.multihop.is_some());
        if recursive && let Some(gw) = nh {
            let t = match gw {
                IpAddr::V4(_) if ch.conf.afi == Afi::Ipv4 => Some(&ch.table),
                IpAddr::V6(_) if ch.conf.afi == Afi::Ipv6 => Some(&ch.table),
                _ => None,
            };
            r.igp_metric = t.and_then(|t| t.lookup(&gw)).map(|b| b.igp_metric.unwrap_or(0));
        }
        r.bgp = Some(BgpSrc {
            ibgp: self.n.ibgp,
            peer_as: self.n.peer_as,
            peer_id: self.n.peer_id,
            peer_addr: self.peer_addr,
            med_metric: self.c.med_metric,
            deterministic_med: self.c.deterministic_med,
            prefer_older: self.c.prefer_older,
            stale: false,
            llgr_stale: a.has_community(C_LLGR_STALE),
            from_rr_client: self.c.rr_client,
        });
        r
    }

    fn fix_attrs(&self, mut a: Attrs) -> Attrs {
        if !self.n.ibgp {
            if !self.c.allow_local_pref {
                a.local_pref = None;
            }
        }
        if a.local_pref.is_none() {
            a.local_pref = Some(self.c.default_local_pref);
        }
        a
    }

    /// Process one UPDATE. Returns a limit action if a limit was hit, plus EoR AFI if any.
    pub fn update(&self, u: Update, stale: &mut std::collections::HashSet<(Afi, Nlri)>) -> (LimitHit, Option<Afi>) {
        if let Some(afi) = u.is_end_of_rib() {
            return (LimitHit::None, Some(afi));
        }
        let mut wd: Vec<(Afi, Nlri)> = u.withdrawn.iter().map(|n| (Afi::Ipv4, *n)).collect();
        if let Some(m) = &u.mp_unreach {
            wd.extend(m.nlri.iter().map(|n| (m.afi, *n)));
        }
        let mut reach: Vec<(Afi, Nlri, Option<IpAddr>)> = Vec::new();
        let attrs = u.attrs.clone().unwrap_or_default();
        reach.extend(u.nlri.iter().map(|n| (Afi::Ipv4, *n, attrs.next_hop)));
        let mut ll = None;
        if let Some(m) = &u.mp_reach {
            ll = m.next_hop_ll;
            let nh = m.next_hop.or(m.next_hop_ll);
            reach.extend(m.nlri.iter().map(|n| (m.afi, *n, nh)));
        }
        let drop_reason = if u.treat_as_withdraw { Some("malformed attributes") } else { self.check(&attrs) };
        if let Some(why) = drop_reason {
            if !reach.is_empty() {
                log::debug!("{}: {} routes ignored: {why}", self.proto_name, reach.len());
            }
            wd.extend(reach.drain(..).map(|(a, n, _)| (a, n)));
        }
        for (afi, n) in wd {
            stale.remove(&(afi, n));
            if let Some(ch) = self.chan(afi) {
                ch.withdraw(&n.prefix, n.path_id);
            }
        }
        if reach.is_empty() {
            return (LimitHit::None, None);
        }
        let mut a = self.fix_attrs(attrs);
        a.next_hop_ll = ll;
        let a = Arc::new(a);
        for (afi, n, nh) in reach {
            stale.remove(&(afi, n));
            let Some(ch) = self.chan(afi) else { continue };
            let r = self.build(n, &a, nh, ch);
            match ch.import(r) {
                LimitHit::None | LimitHit::Warn => {}
                LimitHit::Block => continue,
                h => return (h, None),
            }
        }
        (LimitHit::None, None)
    }
}
