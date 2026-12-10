//! Routing tables with BIRD-style best route selection.

use crate::attrs::Attrs;
use crate::net::Prefix;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use tokio::sync::mpsc::UnboundedSender;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Dest {
    Unicast,
    Blackhole,
    Unreachable,
    Prohibit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    Device,
    Static,
    Bgp,
    Kernel,
    Pipe,
    Aggregated,
    Rip,
    Ospf,
    OspfIa,
    OspfExt1,
    OspfExt2,
    Babel,
}

impl Source {
    pub fn name(&self) -> &'static str {
        match self {
            Source::Device => "RTS_DEVICE",
            Source::Static => "RTS_STATIC",
            Source::Bgp => "RTS_BGP",
            Source::Kernel => "RTS_INHERIT",
            Source::Pipe => "RTS_PIPE",
            Source::Aggregated => "RTS_AGGREGATED",
            Source::Rip => "RTS_RIP",
            Source::Ospf => "RTS_OSPF",
            Source::OspfIa => "RTS_OSPF_IA",
            Source::OspfExt1 => "RTS_OSPF_EXT1",
            Source::OspfExt2 => "RTS_OSPF_EXT2",
            Source::Babel => "RTS_BABEL",
        }
    }
}

/// BGP-specific info about where the route was learned, used for selection.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BgpSrc {
    pub ibgp: bool,
    pub peer_as: u32,
    pub peer_id: u32,
    pub peer_addr: IpAddr,
    pub med_metric: bool,
    pub deterministic_med: bool,
    pub prefer_older: bool,
    pub stale: bool,
    pub llgr_stale: bool,
    pub from_rr_client: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Route {
    pub net: Prefix,
    /// Originating protocol id (index in protocol list) + path id
    pub proto_id: usize,
    pub proto_name: String,
    pub path_id: u32,
    pub source: Source,
    pub dest: Dest,
    pub gw: Option<IpAddr>,
    pub ifname: Option<String>,
    pub from: Option<IpAddr>,
    pub preference: u32,
    pub igp_metric: Option<u32>,
    pub scope: u8,
    pub attrs: Arc<Attrs>,
    pub bgp: Option<BgpSrc>,
    pub since: SystemTime,
}

impl Route {
    pub fn new(net: Prefix, proto_id: usize, proto_name: &str, source: Source) -> Route {
        Route {
            net,
            proto_id,
            proto_name: proto_name.to_string(),
            path_id: 0,
            source,
            dest: Dest::Unicast,
            gw: None,
            ifname: None,
            from: None,
            preference: 100,
            igp_metric: None,
            scope: 0,
            attrs: Arc::new(Attrs::default()),
            bgp: None,
            since: SystemTime::now(),
        }
    }
    pub fn same_src(&self, o: &Route) -> bool {
        self.proto_id == o.proto_id && self.path_id == o.path_id
    }
    /// Equality ignoring timestamp (to suppress no-op updates).
    pub fn same_content(&self, o: &Route) -> bool {
        self.dest == o.dest
            && self.gw == o.gw
            && self.ifname == o.ifname
            && self.preference == o.preference
            && self.igp_metric == o.igp_metric
            && self.attrs == o.attrs
            && self.bgp == o.bgp
            && self.from == o.from
    }
}

/// BGP decision process (BIRD bgp_rte_better). Returns Greater if `a` is better.
pub fn bgp_cmp(a: &Route, b: &Route) -> Ordering {
    let (Some(sa), Some(sb)) = (&a.bgp, &b.bgp) else { return Ordering::Equal };
    let (x, y) = (&a.attrs, &b.attrs);
    // Stale routes are worse (LLGR)
    if sa.llgr_stale != sb.llgr_stale {
        return if sa.llgr_stale { Ordering::Less } else { Ordering::Greater };
    }
    let lp = |r: &Attrs| r.local_pref.unwrap_or(100);
    let c = lp(x).cmp(&lp(y));
    if c != Ordering::Equal {
        return c;
    }
    let c = y.as_path.length().cmp(&x.as_path.length());
    if c != Ordering::Equal {
        return c;
    }
    let c = y.origin.cmp(&x.origin);
    if c != Ordering::Equal {
        return c;
    }
    // MED: compared only when neighbor AS is the same (unless med_metric)
    let same_nb = x.as_path.first_any() == y.as_path.first_any();
    if same_nb || sa.med_metric {
        let c = y.med.unwrap_or(0).cmp(&x.med.unwrap_or(0));
        if c != Ordering::Equal {
            return c;
        }
    }
    if sa.ibgp != sb.ibgp {
        return if sa.ibgp { Ordering::Less } else { Ordering::Greater };
    }
    let im = |r: &Route| r.igp_metric.unwrap_or(0);
    let c = im(b).cmp(&im(a));
    if c != Ordering::Equal {
        return c;
    }
    if sa.prefer_older && sb.prefer_older {
        let c = b.since.cmp(&a.since);
        if c != Ordering::Equal {
            return c;
        }
    }
    let rid = |r: &Attrs, s: &BgpSrc| r.originator_id.unwrap_or(s.peer_id);
    let c = rid(y, sb).cmp(&rid(x, sa));
    if c != Ordering::Equal {
        return c;
    }
    let c = y.cluster_list.len().cmp(&x.cluster_list.len());
    if c != Ordering::Equal {
        return c;
    }
    let key = |ip: &IpAddr| crate::net::ip_to_u128(ip);
    key(&sb.peer_addr).cmp(&key(&sa.peer_addr))
}

/// Generic route comparison (BIRD rte_better). Greater = `a` better.
pub fn rte_cmp(a: &Route, b: &Route) -> Ordering {
    let c = a.preference.cmp(&b.preference);
    if c != Ordering::Equal {
        return c;
    }
    let ok = |r: &Route| r.dest == Dest::Unicast || r.dest != Dest::Unreachable;
    if ok(a) != ok(b) {
        return ok(a).cmp(&ok(b));
    }
    if a.source == Source::Bgp && b.source == Source::Bgp {
        return bgp_cmp(a, b);
    }
    // Same preference, different protocols: lower protocol id wins (stable)
    b.proto_id.cmp(&a.proto_id)
}

/// Change notification sent to channels subscribed to a table.
#[derive(Clone, Debug)]
pub struct Change {
    pub net: Prefix,
}

#[derive(Default)]
pub struct TableInner {
    /// Routes per net, best first.
    pub nets: BTreeMap<Prefix, Vec<Route>>,
    pub subs: Vec<(usize, UnboundedSender<Change>)>,
}

#[derive(Clone)]
pub struct Table {
    pub name: String,
    pub inner: Arc<Mutex<TableInner>>,
}

impl Table {
    pub fn new(name: &str) -> Table {
        Table { name: name.to_string(), inner: Arc::new(Mutex::new(TableInner::default())) }
    }

    pub fn subscribe(&self, proto_id: usize, tx: UnboundedSender<Change>) {
        let mut t = self.inner.lock().unwrap();
        t.subs.retain(|(id, _)| *id != proto_id);
        t.subs.push((proto_id, tx));
    }
    pub fn unsubscribe(&self, proto_id: usize) {
        self.inner.lock().unwrap().subs.retain(|(id, _)| *id != proto_id);
    }

    fn notify(t: &mut TableInner, net: Prefix) {
        t.subs.retain(|(_, tx)| tx.send(Change { net }).is_ok());
    }

    /// Insert or replace route from the same source. Returns true if anything changed.
    pub fn update(&self, r: Route) -> bool {
        let mut t = self.inner.lock().unwrap();
        let net = r.net;
        let list = t.nets.entry(net).or_default();
        if let Some(i) = list.iter().position(|x| x.same_src(&r)) {
            if list[i].same_content(&r) {
                return false;
            }
            list.remove(i);
        }
        let pos = list.iter().position(|x| rte_cmp(&r, x) == Ordering::Greater).unwrap_or(list.len());
        list.insert(pos, r);
        Self::notify(&mut t, net);
        true
    }

    pub fn withdraw(&self, net: &Prefix, proto_id: usize, path_id: u32) -> bool {
        let mut t = self.inner.lock().unwrap();
        let Some(list) = t.nets.get_mut(net) else { return false };
        let n = list.len();
        list.retain(|x| !(x.proto_id == proto_id && x.path_id == path_id));
        if list.len() == n {
            return false;
        }
        if list.is_empty() {
            t.nets.remove(net);
        }
        Self::notify(&mut t, *net);
        true
    }

    /// Remove all routes of a protocol (e.g. session down). Optional filter on stale flag.
    pub fn flush_proto(&self, proto_id: usize, only: impl Fn(&Route) -> bool) -> usize {
        let mut t = self.inner.lock().unwrap();
        let mut changed = Vec::new();
        t.nets.retain(|net, list| {
            let n = list.len();
            list.retain(|x| !(x.proto_id == proto_id && only(x)));
            if list.len() != n {
                changed.push(*net);
            }
            !list.is_empty()
        });
        for n in &changed {
            Self::notify(&mut t, *n);
        }
        changed.len()
    }

    /// Modify routes of a protocol in place (e.g. mark stale for graceful restart).
    pub fn modify_proto(&self, proto_id: usize, f: impl Fn(&mut Route)) {
        let mut t = self.inner.lock().unwrap();
        let mut changed = Vec::new();
        for (net, list) in t.nets.iter_mut() {
            let mut any = false;
            for r in list.iter_mut().filter(|r| r.proto_id == proto_id) {
                f(r);
                any = true;
            }
            if any {
                list.sort_by(|a, b| rte_cmp(b, a));
                changed.push(*net);
            }
        }
        for n in changed {
            Self::notify(&mut t, n);
        }
    }

    pub fn best(&self, net: &Prefix) -> Option<Route> {
        self.inner.lock().unwrap().nets.get(net).and_then(|l| l.first().cloned())
    }
    pub fn all(&self, net: &Prefix) -> Vec<Route> {
        self.inner.lock().unwrap().nets.get(net).cloned().unwrap_or_default()
    }
    pub fn nets(&self) -> Vec<Prefix> {
        self.inner.lock().unwrap().nets.keys().copied().collect()
    }
    pub fn snapshot(&self) -> Vec<(Prefix, Vec<Route>)> {
        self.inner.lock().unwrap().nets.iter().map(|(k, v)| (*k, v.clone())).collect()
    }
    /// Longest-prefix match for an address.
    pub fn lookup(&self, ip: &IpAddr) -> Option<Route> {
        let t = self.inner.lock().unwrap();
        let max = crate::net::Afi::of(ip).max_len();
        (0..=max).rev().find_map(|l| t.nets.get(&Prefix::new(*ip, l)).and_then(|v| v.first().cloned()))
    }
    pub fn count(&self) -> (usize, usize) {
        let t = self.inner.lock().unwrap();
        (t.nets.len(), t.nets.values().map(|v| v.len()).sum())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn bgp_route(lp: u32, path: &[u32], peer: &str) -> Route {
        let mut r = Route::new("10.0.0.0/8".parse().unwrap(), 1, "b", Source::Bgp);
        let a = Attrs {
            local_pref: Some(lp),
            as_path: crate::attrs::AsPath::from_seq(path),
            ..Default::default()
        };
        r.attrs = Arc::new(a);
        r.bgp = Some(BgpSrc {
            ibgp: false,
            peer_as: path[0],
            peer_id: 1,
            peer_addr: peer.parse().unwrap(),
            med_metric: false,
            deterministic_med: false,
            prefer_older: false,
            stale: false,
            llgr_stale: false,
            from_rr_client: false,
        });
        r
    }
    #[test]
    fn best_selection() {
        let t = Table::new("master4");
        let mut a = bgp_route(100, &[1, 2, 3], "192.0.2.1");
        a.proto_id = 1;
        let mut b = bgp_route(100, &[4, 5], "192.0.2.2");
        b.proto_id = 2;
        let mut c = bgp_route(200, &[6, 7, 8, 9], "192.0.2.3");
        c.proto_id = 3;
        t.update(a);
        t.update(b);
        assert_eq!(t.best(&"10.0.0.0/8".parse().unwrap()).unwrap().proto_id, 2);
        t.update(c);
        assert_eq!(t.best(&"10.0.0.0/8".parse().unwrap()).unwrap().proto_id, 3);
        t.withdraw(&"10.0.0.0/8".parse().unwrap(), 3, 0);
        assert_eq!(t.best(&"10.0.0.0/8".parse().unwrap()).unwrap().proto_id, 2);
        assert_eq!(t.count(), (1, 2));
    }
}
