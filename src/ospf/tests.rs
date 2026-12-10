use super::iface::IfType;
use super::lsa::*;
use super::lsdb::Lsdb;
use super::packet::{Auth, CryptoAlg, Hello, Packet, parse};
use super::packet::Body as PBody;
use super::spf::{AreaInput, LocalIf, Nh, RType, calculate};
use std::net::Ipv4Addr;
use std::time::Instant;

fn ip(s: &str) -> u32 {
    u32::from(s.parse::<Ipv4Addr>().unwrap())
}

#[test]
fn lsa_checksum_and_roundtrip() {
    let l = Lsa::new(OPT_E, LsaKey { typ: T_ROUTER, id: ip("1.1.1.1"), adv: ip("1.1.1.1") }, INITIAL_SEQ, Body::Router { flags: 2, links: vec![RtLink { typ: LinkType::Stub, id: ip("10.0.0.0"), data: ip("255.255.255.0"), metric: 10 }] });
    let raw = l.encode();
    assert!(fletcher_ok(&raw));
    assert_eq!(raw.len(), 36);
    let (p, n) = Lsa::parse(&raw).unwrap();
    assert_eq!((p, n), (l.clone(), 36));
    // the age is not covered by the checksum
    let mut aged = raw.clone();
    aged[1] = 77;
    assert!(fletcher_ok(&aged));
    // anything else is
    let mut bad = raw;
    bad[30] ^= 1;
    assert!(Lsa::parse(&bad).is_none());
}

#[test]
fn lsa_ordering() {
    let h = |seq: u32, age: u16| LsaHdr { age, options: 0, key: LsaKey { typ: 1, id: 1, adv: 1 }, seq, checksum: 5, length: 20 };
    use std::cmp::Ordering::*;
    assert_eq!(h(INITIAL_SEQ + 1, 0).compare(&h(INITIAL_SEQ, 0)), Greater);
    assert_eq!(h(INITIAL_SEQ, MAX_AGE).compare(&h(INITIAL_SEQ, 10)), Greater);
    assert_eq!(h(INITIAL_SEQ, 10).compare(&h(INITIAL_SEQ, 2000)), Greater);
    assert_eq!(h(INITIAL_SEQ, 10).compare(&h(INITIAL_SEQ, 500)), Equal);
}

#[test]
fn packets_with_auth() {
    let hello = Packet {
        router_id: ip("1.1.1.1"),
        area: 0,
        body: PBody::Hello(Hello { mask: "255.255.255.0".parse().unwrap(), hello_interval: 10, options: OPT_E, priority: 1, dead_interval: 40, dr: Ipv4Addr::UNSPECIFIED, bdr: Ipv4Addr::UNSPECIFIED, neighbors: vec![ip("2.2.2.2")] }),
    };
    for auth in [
        Auth::None,
        Auth::Simple(b"secret".to_vec()),
        Auth::Crypto(vec![(3, b"k".to_vec(), CryptoAlg::Md5)]),
        Auth::Crypto(vec![(4, b"a-rather-long-key-longer-than-sha256-output-0123456789".to_vec(), CryptoAlg::HmacSha256)]),
    ] {
        let raw = hello.encode(&auth, 42);
        let (p, seq) = parse(&raw, &auth, None).unwrap();
        assert_eq!(p, hello);
        assert_eq!(seq, if matches!(auth, Auth::Crypto(_)) { 42 } else { 0 });
        let mut bad = raw.clone();
        bad[30] ^= 1;
        assert!(parse(&bad, &auth, None).is_err(), "{auth:?} must detect tampering");
        if matches!(auth, Auth::Crypto(_)) {
            assert!(parse(&raw, &auth, Some(43)).is_err(), "replay must be rejected");
        }
    }
    assert!(parse(&hello.encode(&Auth::None, 0), &Auth::Simple(b"x".to_vec()), None).is_err());
    let lsu = Packet { router_id: 1, area: 0, body: PBody::Lsu(vec![Lsa::new(0, LsaKey { typ: T_EXTERNAL, id: ip("203.0.113.0"), adv: 1 }, INITIAL_SEQ, Body::External { mask: ip("255.255.255.0"), e2: true, metric: 100, fwd: Ipv4Addr::UNSPECIFIED, tag: 7 })]) };
    assert_eq!(parse(&lsu.encode(&Auth::None, 0), &Auth::None, None).unwrap().0, lsu);
}

fn rtr(adv: &str, flags: u8, links: Vec<(LinkType, &str, &str, u16)>) -> Lsa {
    let links = links.into_iter().map(|(typ, id, data, metric)| RtLink { typ, id: ip(id), data: ip(data), metric }).collect();
    Lsa::new(OPT_E, LsaKey { typ: T_ROUTER, id: ip(adv), adv: ip(adv) }, INITIAL_SEQ, Body::Router { flags, links })
}

#[test]
fn spf_topology() {
    use LinkType::*;
    let now = Instant::now();
    let mut db = Lsdb::default();
    db.install(rtr("1.1.1.1", 0, vec![(Transit, "10.0.0.2", "10.0.0.1", 10), (Stub, "192.168.1.0", "255.255.255.0", 1)]), now);
    db.install(rtr("2.2.2.2", 0, vec![(Transit, "10.0.0.2", "10.0.0.2", 10), (PtP, "3.3.3.3", "10.1.0.1", 5), (Stub, "10.1.0.0", "255.255.255.252", 5)]), now);
    db.install(rtr("3.3.3.3", 2, vec![(PtP, "2.2.2.2", "10.1.0.2", 5), (Stub, "172.16.0.0", "255.255.0.0", 20)]), now);
    db.install(Lsa::new(OPT_E, LsaKey { typ: T_NETWORK, id: ip("10.0.0.2"), adv: ip("2.2.2.2") }, INITIAL_SEQ, Body::Network { mask: ip("255.255.255.0"), routers: vec![ip("2.2.2.2"), ip("1.1.1.1")] }), now);
    // a router that does not link back must be ignored
    db.install(rtr("9.9.9.9", 0, vec![(PtP, "1.1.1.1", "10.9.0.1", 1), (Stub, "10.99.0.0", "255.255.0.0", 1)]), now);
    let mut ext = Lsdb::default();
    let e = |net: &str, e2: bool, metric: u32| Lsa::new(OPT_E, LsaKey { typ: T_EXTERNAL, id: ip(net), adv: ip("3.3.3.3") }, INITIAL_SEQ, Body::External { mask: ip("255.255.255.0"), e2, metric, fwd: Ipv4Addr::UNSPECIFIED, tag: 0 });
    ext.install(e("203.0.113.0", true, 100), now);
    ext.install(e("198.51.100.0", false, 7), now);
    let ifaces = vec![LocalIf { ifindex: 7, addr: "10.0.0.1".parse().unwrap(), len: 24 }, LocalIf { ifindex: 8, addr: "192.168.1.1".parse().unwrap(), len: 24 }];
    let (t, rtrs) = calculate(ip("1.1.1.1"), &[AreaInput { id: 0, db: &db, ifaces }], &ext, 4);
    let via = vec![Nh { ifindex: 7, gw: Some("10.0.0.2".parse().unwrap()) }];
    let r = |net: &str, len: u8| t.get(&(ip(net), len)).cloned().unwrap_or_else(|| panic!("{net}/{len} missing"));
    assert_eq!((r("10.0.0.0", 24).metric, r("10.0.0.0", 24).nhs.clone()), (10, vec![Nh { ifindex: 7, gw: None }]));
    assert_eq!((r("192.168.1.0", 24).metric, r("192.168.1.0", 24).nhs.clone()), (1, vec![Nh { ifindex: 8, gw: None }]));
    assert_eq!((r("10.1.0.0", 30).metric, r("10.1.0.0", 30).nhs.clone()), (15, via.clone()));
    assert_eq!((r("172.16.0.0", 16).metric, r("172.16.0.0", 16).nhs.clone()), (35, via.clone()));
    assert_eq!(rtrs[&(0, ip("3.3.3.3"))].dist, 15);
    let e2 = r("203.0.113.0", 24);
    assert_eq!((e2.typ, e2.metric, e2.metric2), (RType::Ext2, 15, Some(100)));
    let e1 = r("198.51.100.0", 24);
    assert_eq!((e1.typ, e1.metric, e1.nhs), (RType::Ext1, 22, via));
    assert!(!t.contains_key(&(ip("10.99.0.0"), 16)), "no back link, no route");
}

#[test]
fn spf_ecmp() {
    use LinkType::*;
    let now = Instant::now();
    let mut db = Lsdb::default();
    db.install(rtr("1.1.1.1", 0, vec![(PtP, "2.2.2.2", "10.0.1.1", 10), (PtP, "3.3.3.3", "10.0.2.1", 10)]), now);
    db.install(rtr("2.2.2.2", 0, vec![(PtP, "1.1.1.1", "10.0.1.2", 10), (PtP, "4.4.4.4", "10.0.3.1", 10)]), now);
    db.install(rtr("3.3.3.3", 0, vec![(PtP, "1.1.1.1", "10.0.2.2", 10), (PtP, "4.4.4.4", "10.0.4.1", 10)]), now);
    db.install(rtr("4.4.4.4", 0, vec![(PtP, "2.2.2.2", "10.0.3.2", 10), (PtP, "3.3.3.3", "10.0.4.2", 10), (Stub, "10.4.0.0", "255.255.0.0", 1)]), now);
    let ifaces = vec![LocalIf { ifindex: 1, addr: "10.0.1.1".parse().unwrap(), len: 30 }, LocalIf { ifindex: 2, addr: "10.0.2.1".parse().unwrap(), len: 30 }];
    let (t, _) = calculate(ip("1.1.1.1"), &[AreaInput { id: 0, db: &db, ifaces }], &Lsdb::default(), 4);
    let r = &t[&(ip("10.4.0.0"), 16)];
    assert_eq!(r.metric, 21);
    assert_eq!(r.nhs, vec![Nh { ifindex: 1, gw: Some("10.0.1.2".parse().unwrap()) }, Nh { ifindex: 2, gw: Some("10.0.2.2".parse().unwrap()) }]);
}

#[test]
fn parse_config() {
    let src = r#"
router id 1.1.1.1;
protocol ospf v2 o1 {
  ipv4 { import all; export where source = RTS_STATIC; };
  ecmp yes limit 8;
  area 0 {
    interface "eth0" { cost 20; hello 5; dead count 3; priority 0; type ptp; authentication cryptographic; password "k1" { id 2; algorithm hmac sha256; }; };
    interface "lo" { stub; };
  };
  area 0.0.0.1 {
    stub; default cost 50;
    networks { 10.1.0.0/16; 10.2.0.0/16 hidden; };
    interface "eth1" { password "x"; authentication simple; };
  };
}
"#;
    let cfg = crate::conf::parse_config(src).unwrap();
    let crate::conf::ProtoKind::Ospf(o) = &cfg.protocols[0].kind else { panic!() };
    assert_eq!(cfg.protocols[0].name, "o1");
    assert!(!o.v3);
    assert_eq!(o.ecmp, 8);
    let i0 = &o.areas[0].ifaces[0];
    assert_eq!((i0.cost, i0.hello, i0.dead_interval(), i0.priority, i0.typ), (20, 5, 15, 0, Some(IfType::PtP)));
    assert_eq!(i0.auth, Auth::Crypto(vec![(2, b"k1".to_vec(), CryptoAlg::HmacSha256)]));
    assert!(o.areas[0].ifaces[1].stub);
    let a1 = &o.areas[1];
    assert_eq!((a1.id, a1.stub, a1.default_cost, a1.networks.len()), (1, true, Some(50), 2));
    assert_eq!(a1.ifaces[0].auth, Auth::Simple(b"x".to_vec()));
}
