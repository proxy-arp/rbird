use super::*;
use crate::conf::{RadvDnssl, RadvRdnss};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn pfx(s: &str) -> Prefix {
    let (a, l) = s.split_once('/').unwrap();
    Prefix::new(ip(a), l.parse().unwrap())
}

fn input<'a>(c: &'a RadvConf, ic: &'a RadvIfConf, addrs: &'a [(IpAddr, u8)], routes: &'a [RaRoute]) -> RaInput<'a> {
    RaInput { conf: c, ic, addrs, iface_mtu: 1500, active: true, routes, shutdown: false }
}

#[test]
fn prefixes_from_interface() {
    let c = RadvConf::default();
    let mut ic = RadvIfConf::default();
    ic.prefixes.push(RadvPrefixConf { skip: true, ..RadvPrefixConf::new(pfx("2001:db8:ff::/48")) });
    let mut p2 = RadvPrefixConf::new(pfx("2001:db8:1::/48"));
    p2.autonomous = false;
    p2.valid = 3600;
    ic.prefixes.push(p2);
    let addrs = [(ip("fe80::1"), 64), (ip("2001:db8::1"), 64), (ip("2001:db8::2"), 64), (ip("2001:db8:1::1"), 64), (ip("2001:db8:ff::1"), 64), (ip("10.0.0.1"), 24)];
    let ra = build_ra(&input(&c, &ic, &addrs, &[]));
    assert_eq!(ra.prefixes.len(), 2);
    assert_eq!(ra.prefixes[0].prefix, "2001:db8::".parse::<Ipv6Addr>().unwrap());
    assert!(ra.prefixes[0].autonomous && ra.prefixes[0].valid == 86400 && ra.prefixes[0].preferred == 14400);
    assert!(!ra.prefixes[1].autonomous && ra.prefixes[1].valid == 3600);
    assert_eq!(ra.lifetime, 1800);
    assert_eq!(ra.hop_limit, 64);
}

#[test]
fn trigger_and_shutdown() {
    let c = RadvConf::default();
    let ic = RadvIfConf { default_preference: 1, ..Default::default() };
    let addrs = [(ip("2001:db8::1"), 64)];
    let mut i = input(&c, &ic, &addrs, &[]);
    assert_eq!((build_ra(&i).lifetime, build_ra(&i).preference), (1800, 1));
    i.active = false;
    assert_eq!(build_ra(&i).lifetime, 0);
    i.active = true;
    i.shutdown = true;
    let ra = build_ra(&i);
    assert_eq!(ra.lifetime, 0);
    assert_eq!(ra.prefixes[0].preferred, 0);
}

#[test]
fn dns_options_and_local() {
    let c = RadvConf {
        rdnss: vec![RadvRdnss { lifetime: None, servers: vec!["2001:db8::53".parse().unwrap()] }],
        dnssl: vec![RadvDnssl { lifetime: Some(60), domains: vec!["example.org".into()] }],
        ..Default::default()
    };
    let mut ic = RadvIfConf { max_ra_int: 100, ..Default::default() };
    ic.rdnss.push(RadvRdnss { lifetime: Some(10), servers: vec!["2001:db8::54".parse().unwrap()] });
    let ra = build_ra(&input(&c, &ic, &[], &[]));
    assert_eq!(ra.rdnss.len(), 2);
    assert_eq!(ra.rdnss[1].0, 300);
    assert_eq!(ra.dnssl, vec![(60, vec!["example.org".to_string()])]);
    ic.rdnss_local = true;
    assert_eq!(build_ra(&input(&c, &ic, &[], &[])).rdnss.len(), 1);
}

#[test]
fn routes_fit_mtu() {
    let c = RadvConf::default();
    let ic = RadvIfConf::default();
    let routes: Vec<RaRoute> = (0..200u16).map(|n| RaRoute { net: Prefix::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, n, 0, 0, 0, 0, 0)), 48), preference: 0, lifetime: None }).collect();
    let mut i = input(&c, &ic, &[], &routes);
    i.iface_mtu = 1280;
    let ra = build_ra(&i);
    assert!(ra.encode().len() + 40 <= 1280);
    assert_eq!(ra.routes.len(), (1280 - 40 - 16) / 16);
    assert_eq!(ra.routes[0].3, 1800);
}

#[test]
fn intervals() {
    let ic = RadvIfConf::default();
    assert_eq!((ic.min_int(), ic.default_life(), ic.route_life()), (200, 1800, 1800));
    let ic = RadvIfConf { max_ra_int: 4, ..Default::default() };
    assert_eq!(ic.min_int(), 3);
}

#[test]
fn parse_config() {
    let src = r#"
router id 1.1.1.1;
protocol radv {
  propagate routes yes;
  trigger 2001:db8::/32;
  rdnss 2001:db8::53;
  dnssl { lifetime 600; domain "example.org"; domain "example.net"; };
  ipv6 { export all; };
  interface "eth*" {
    max ra interval 60; min ra interval 20; min delay 5;
    managed yes; other config; link mtu 1480; current hop limit 32;
    default lifetime 900 sensitive no; default preference high;
    route lifetime 300 sensitive yes;
    rdnss local yes;
    prefix 2001:db8:1::/64 { autonomous no; valid lifetime 7200; preferred lifetime 3600; };
    prefix ::/0 { skip; };
  };
}
"#;
    let cfg = crate::conf::parse_config(src).unwrap();
    let ProtoKind::Radv(r) = &cfg.protocols[0].kind else { panic!() };
    assert!(r.propagate_routes);
    assert_eq!(r.trigger, Some(pfx("2001:db8::/32")));
    assert_eq!(r.dnssl[0].domains.len(), 2);
    let i = &r.ifaces[0];
    assert_eq!((i.max_ra_int, i.min_int(), i.min_delay, i.link_mtu, i.hop_limit), (60, 20, 5, 1480, 32));
    assert!(i.managed && i.other_config && i.rdnss_local && !i.default_sensitive && i.route_sensitive);
    assert_eq!((i.default_life(), i.default_preference, i.route_life()), (900, 1, 300));
    assert_eq!(i.prefixes.len(), 2);
    assert!(!i.prefixes[0].autonomous && i.prefixes[1].skip);
}
