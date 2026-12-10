use super::*;

fn l(metric: u8, nh: &str, ifindex: u32, now: Instant) -> Learned {
    Learned {
        metric,
        tag: 0,
        next_hop: nh.parse().unwrap(),
        ifindex,
        ifname: format!("eth{ifindex}"),
        expires: now + Duration::from_secs(180),
        garbage: None,
        garbage_time: Duration::from_secs(120),
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn net() -> Prefix {
    "10.1.0.0/16".parse().unwrap()
}

#[test]
fn best_path_and_tie_stability() {
    let now = Instant::now();
    let mut d = Db::new(16);
    assert!(d.learn(net(), ip("10.0.0.2"), l(3, "10.0.0.2", 1, now)));
    // worse route does not change the best
    assert!(!d.learn(net(), ip("10.0.1.2"), l(5, "10.0.1.2", 2, now)));
    assert_eq!(d.best(&net()).unwrap().next_hop, ip("10.0.0.2"));
    // equal metric from a lower address: keep current
    assert!(!d.learn(net(), ip("10.0.0.1"), l(3, "10.0.0.1", 1, now)));
    assert_eq!(d.best(&net()).unwrap().next_hop, ip("10.0.0.2"));
    // better metric wins
    assert!(d.learn(net(), ip("10.0.1.2"), l(2, "10.0.1.2", 2, now)));
    assert_eq!(d.best(&net()).unwrap().metric, 2);
    // current best withdraws (infinity): fall back to the best remaining (metric 3, lowest address)
    assert!(d.learn(net(), ip("10.0.1.2"), l(16, "10.0.1.2", 2, now)));
    assert_eq!(d.best(&net()).unwrap().next_hop, ip("10.0.0.1"));
}

#[test]
fn infinity_for_unknown_route_is_ignored() {
    let now = Instant::now();
    let mut d = Db::new(16);
    assert!(!d.learn(net(), ip("10.0.0.2"), l(16, "10.0.0.2", 1, now)));
    assert!(d.nets.is_empty());
}

#[test]
fn timeout_garbage_delete() {
    let now = Instant::now();
    let mut d = Db::new(16);
    d.learn(net(), ip("10.0.0.2"), l(3, "10.0.0.2", 1, now));
    d.clear_changed();
    // before timeout nothing happens
    assert!(d.tick(now + Duration::from_secs(100)).is_empty());
    // timeout: route unreachable, advertised as infinity (poison), table withdraw
    assert_eq!(d.tick(now + Duration::from_secs(181)), vec![net()]);
    assert!(d.best(&net()).is_none());
    let adv = d.adverts(2, true, true, true);
    assert_eq!(adv.len(), 1);
    assert_eq!(adv[0].metric, 16);
    // garbage collection removes it completely
    d.tick(now + Duration::from_secs(181 + 121));
    assert!(d.nets.is_empty());
}

#[test]
fn refresh_keeps_route_alive() {
    let now = Instant::now();
    let mut d = Db::new(16);
    d.learn(net(), ip("10.0.0.2"), l(3, "10.0.0.2", 1, now));
    let later = now + Duration::from_secs(150);
    assert!(!d.learn(net(), ip("10.0.0.2"), l(3, "10.0.0.2", 1, later)));
    assert!(d.tick(now + Duration::from_secs(200)).is_empty());
    assert!(d.best(&net()).is_some());
}

#[test]
fn split_horizon_poison_reverse() {
    let now = Instant::now();
    let mut d = Db::new(16);
    d.learn(net(), ip("10.0.0.2"), l(3, "10.0.0.2", 1, now));
    assert_eq!(d.adverts(1, true, true, false)[0].metric, 16);
    assert!(d.adverts(1, true, false, false).is_empty());
    assert_eq!(d.adverts(1, false, false, false)[0].metric, 3);
    assert_eq!(d.adverts(2, true, true, false)[0].metric, 3);
}

#[test]
fn local_route_overrides_and_tombstone() {
    let mut d = Db::new(16);
    d.set_local(net(), Some((1, 7)));
    let a = d.adverts(1, true, true, false);
    assert_eq!((a[0].metric, a[0].tag), (1, 7));
    assert!(d.any_changed());
    d.clear_changed();
    d.set_local(net(), None);
    // withdrawn local route is advertised as unreachable
    let a = d.adverts(1, true, true, true);
    assert_eq!(a[0].metric, 16);
}

#[test]
fn flush_iface() {
    let now = Instant::now();
    let mut d = Db::new(16);
    d.learn(net(), ip("10.0.0.2"), l(3, "10.0.0.2", 1, now));
    d.learn(net(), ip("10.0.1.2"), l(5, "10.0.1.2", 2, now));
    assert_eq!(d.flush_iface(1), vec![net()]);
    assert_eq!(d.best(&net()).unwrap().ifindex, 2);
}
