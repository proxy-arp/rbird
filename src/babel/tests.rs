use super::db::{Db, Learn};
use super::encode::Builder;
use super::neigh::{LinkKind, Neigh};
use super::packet::{INFINITY, Tlv, parse, seqno_lt};
use crate::net::Prefix;
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

fn pfx(s: &str) -> Prefix {
    let (a, l) = s.split_once('/').unwrap();
    Prefix::new(a.parse().unwrap(), l.parse().unwrap())
}

const LL: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);

#[test]
fn seqno_order() {
    assert!(seqno_lt(1, 2));
    assert!(seqno_lt(0xfff0, 3));
    assert!(!seqno_lt(3, 0xfff0));
    assert!(!seqno_lt(5, 5));
}

#[test]
fn roundtrip() {
    let mut b = Builder::new(1500);
    b.hello(false, 7, 400);
    b.ihu(96, 1200, LL);
    b.update(&pfx("10.1.0.0/16"), 96, 3, 1600, 0x0102030405060708, Some("10.0.0.1".parse().unwrap()));
    b.update(&pfx("10.2.0.0/24"), 192, 3, 1600, 0x0102030405060708, None);
    b.update(&pfx("2001:db8::/32"), 0, 9, 1600, 0x1111, None);
    b.route_req(None);
    b.seqno_req(&pfx("2001:db8::/32"), 10, 64, 0x1111);
    let pk = b.finish();
    assert_eq!(pk.len(), 1);
    let t = parse(&pk[0], IpAddr::V6(LL)).unwrap();
    assert_eq!(t[0], Tlv::Hello { unicast: false, seqno: 7, interval: 400 });
    assert_eq!(t[1], Tlv::Ihu { rxcost: 96, interval: 1200, addr: Some(IpAddr::V6(LL)) });
    assert_eq!(t[2], Tlv::Update { interval: 1600, seqno: 3, metric: 96, prefix: Some(pfx("10.1.0.0/16")), router_id: 0x0102030405060708, next_hop: Some("10.0.0.1".parse().unwrap()) });
    // v4-via-v6: next hop is the sender's link-local address
    assert_eq!(t[3], Tlv::Update { interval: 1600, seqno: 3, metric: 192, prefix: Some(pfx("10.2.0.0/24")), router_id: 0x0102030405060708, next_hop: Some(IpAddr::V6(LL)) });
    assert!(matches!(t[4], Tlv::Update { router_id: 0x1111, metric: 0, .. }));
    assert_eq!(t[5], Tlv::RouteReq { prefix: None });
    assert_eq!(t[6], Tlv::SeqnoReq { seqno: 10, hop_count: 64, router_id: 0x1111, prefix: pfx("2001:db8::/32") });
}

#[test]
fn compressed_prefix_and_mandatory_subtlv() {
    // Update with "set default prefix" flag, then one omitting 3 bytes of it
    let mut body = vec![6, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
    body.extend_from_slice(&[8, 16, 2, 0x80, 48, 0, 0, 100, 0, 1, 0, 10, 0x20, 0x01, 0x0d, 0xb8, 0, 1]);
    body.extend_from_slice(&[8, 13, 2, 0, 48, 3, 0, 100, 0, 1, 0, 10, 0xb8, 0, 2]);
    // mandatory unknown sub-TLV (type 200): ignored
    body.extend_from_slice(&[8, 18, 2, 0, 48, 0, 0, 100, 0, 1, 0, 10, 0x20, 0x01, 0x0d, 0xb8, 0, 3, 200, 0]);
    let mut p = vec![42, 2];
    p.extend_from_slice(&(body.len() as u16).to_be_bytes());
    p.extend_from_slice(&body);
    let t = parse(&p, IpAddr::V6(LL)).unwrap();
    assert_eq!(t.len(), 2);
    assert!(matches!(&t[1], Tlv::Update { prefix: Some(x), router_id: 9, .. } if *x == pfx("2001:db8:2::/48")));
}

#[test]
fn split_by_mtu() {
    let mut b = Builder::new(1280);
    for n in 0..200u32 {
        b.update(&Prefix::new(IpAddr::V4((0x0a000000 | (n << 8)).into()), 24), 1, 1, 100, 7, Some("10.0.0.1".parse().unwrap()));
    }
    let pk = b.finish();
    assert!(pk.len() > 1);
    let mut n = 0;
    for p in &pk {
        assert!(p.len() <= 1280 - 48);
        n += parse(p, IpAddr::V6(LL)).unwrap().len();
    }
    assert_eq!(n, 200);
}

#[test]
fn neighbor_costs() {
    let now = Instant::now();
    let mut n = Neigh::new(LL, now);
    n.hello(1, 400, now);
    assert_eq!(n.rxcost(LinkKind::Wired, 96), INFINITY);
    n.hello(2, 400, now);
    assert_eq!(n.rxcost(LinkKind::Wired, 96), 96);
    assert_eq!(n.cost(LinkKind::Wired, 96), INFINITY, "no IHU yet");
    n.ihu(96, 400, now);
    assert_eq!(n.cost(LinkKind::Wired, 96), 96);
    // two missed hellos: 1 of last 3 -> unreachable
    assert!(n.tick(now + Duration::from_millis(10_000)));
    assert_eq!(n.rxcost(LinkKind::Wired, 96), INFINITY);
    assert!(!n.tick(now + Duration::from_secs(120)));
}

#[test]
fn feasibility_and_selection() {
    let now = Instant::now();
    let mut db = Db::new(1);
    let p = pfx("10.9.0.0/16");
    let (a, b) = ((1, LL), (1, Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 3)));
    let nh = IpAddr::V6(LL);
    let hold = Duration::from_secs(60);
    let cost = |k: (u32, Ipv6Addr)| if k == a { 96 } else { 10 };
    assert_eq!(db.learn(p, a, 77, 5, 100, nh, hold, now), Learn::Changed);
    db.select(&p, &cost);
    assert_eq!(db.entries[&p].adv, Some((77, 5, 196)));
    db.note_sent(&p, 77, 5, 196, now);
    // worse metric with same seqno from another neighbor is unfeasible
    assert_eq!(db.learn(p, b, 77, 5, 300, nh, hold, now), Learn::Unfeasible { router_id: 77, seqno: 6 });
    // a newer seqno is feasible and better (300 + 10 > 196, so not selected)
    assert_eq!(db.learn(p, b, 77, 6, 150, nh, hold, now), Learn::Changed);
    db.select(&p, &cost);
    assert_eq!(db.entries[&p].adv, Some((77, 6, 160)));
    // retraction of the selected route falls back to a
    db.learn(p, b, 77, 6, INFINITY, nh, hold, now);
    db.select(&p, &cost);
    assert_eq!(db.entries[&p].adv, Some((77, 5, 196)));
    // local route wins and is advertised with our router id
    db.set_local(p, Some(0));
    db.select(&p, &cost);
    assert_eq!(db.entries[&p].adv, Some((1, db.seqno, 0)));
}

#[test]
fn parse_config() {
    let src = r#"
router id 1.1.1.1;
protocol babel {
  ipv4 { import all; export all; };
  ipv6 { import all; export all; };
  randomize router id yes;
  interface "eth*" { type wired; rxcost 64; hello interval 2 s; update interval 8 s; next hop ipv4 10.0.0.1; };
  interface "wl*" { type wireless; hello interval 500 ms; };
}
"#;
    let cfg = crate::conf::parse_config(src).unwrap();
    let crate::conf::ProtoKind::Babel(b) = &cfg.protocols[0].kind else { panic!() };
    assert!(b.randomize_router_id);
    assert_eq!((b.ifaces[0].rxcost(), b.ifaces[0].hello_interval, b.ifaces[0].update_ms()), (64, 2000, 8000));
    assert_eq!(b.ifaces[0].next_hop_v4, Some("10.0.0.1".parse().unwrap()));
    assert_eq!((b.ifaces[1].rxcost(), b.ifaces[1].hello_interval, b.ifaces[1].update_ms()), (256, 500, 2000));
    assert_eq!(cfg.protocols[0].channels.len(), 2);
}
