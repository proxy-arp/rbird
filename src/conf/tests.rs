use super::*;
use crate::attrs::{AsPath, Attrs};
use crate::filter::{Verdict, run_filter};
use crate::rib::{Route, Source};
use std::sync::Arc;

const CONF: &str = r#"
# Sample BIRD-style configuration
log stderr all;
router id 192.0.2.1;
define MY_AS = 65000;
define BOGONS = [ 0.0.0.0/8+, 10.0.0.0/8+, 192.168.0.0/16+, 172.16.0.0/12+ ];

function is_bogon() -> bool {
    return net ~ BOGONS;
}

function score(int a; int b) -> int {
    int c = a * 10;
    return c + b;
}

filter bgp_in {
    if is_bogon() then reject;
    if bgp_path.len > 5 then reject "path too long";
    if bgp_path ~ [= * 666 * =] then reject;
    if (65000, 666) ~ bgp_community then { dest = RTD_BLACKHOLE; }
    case bgp_path.last {
        64496..64511: bgp_local_pref = 50;
        65001, 65002: bgp_local_pref = 200;
        else: bgp_local_pref = 100;
    }
    bgp_community.add((MY_AS, 1));
    bgp_large_community.add((MY_AS, 2, 3));
    bgp_med = score(1, 2);
    accept;
}

filter bgp_out {
    if source = RTS_STATIC then {
        bgp_path.prepend(MY_AS);
        accept;
    }
    reject;
}

protocol device { scan time 10; }

protocol static static_v4 {
    ipv4;
    route 203.0.113.0/24 blackhole;
    route 198.51.100.0/24 via 192.0.2.254 { bgp_med = 5; };
}

template bgp ebgp_peer {
    local as MY_AS;
    hold time 90;
    graceful restart on;
    ipv4 {
        import filter bgp_in;
        export filter bgp_out;
        import limit 1000 action restart;
    };
}

protocol bgp peer1 from ebgp_peer {
    description "Upstream 1";
    neighbor 192.0.2.2 as 65001;
    ipv6 {
        import all;
        export where net ~ [ 2001:db8::/32{32,48} ];
        add paths rx;
        next hop self;
    };
}

protocol bgp rrc {
    local 192.0.2.1 as 65000;
    neighbor 192.0.2.3 internal;
    rr client;
    rr cluster id 1.1.1.1;
    ipv4 { import all; export all; next hop self ebgp; };
}
"#;

fn route(net: &str, path: &[u32]) -> Route {
    let mut r = Route::new(net.parse().unwrap(), 1, "peer1", Source::Bgp);
    r.attrs = Arc::new(Attrs { as_path: AsPath::from_seq(path), ..Default::default() });
    r
}

#[test]
fn parse_full_config() {
    let c = parse_config(CONF).unwrap();
    assert_eq!(c.router_id, Some(0xC0000201));
    assert_eq!(c.protocols.len(), 4);
    let p = c.protocols.iter().find(|p| p.name == "peer1").unwrap();
    let ProtoKind::Bgp(b) = &p.kind else { panic!() };
    assert_eq!(b.local_as, 65000);
    assert_eq!(b.hold_time, 90);
    assert_eq!(b.neighbor_as, Some(NeighborAs::Asn(65001)));
    assert_eq!(p.channels.len(), 2);
    assert_eq!(p.channels[0].import_limit.unwrap().max, 1000);
    assert!(p.channels[1].add_path.rx());
    let ProtoKind::Static { routes, .. } = &c.protocols[1].kind else { panic!() };
    assert_eq!(routes.len(), 2);
}

#[test]
fn run_filters() {
    let c = parse_config(CONF).unwrap();
    let f = &c.filters["bgp_in"];
    let mut r = route("10.1.0.0/16", &[65001]);
    assert_eq!(run_filter(f, &mut r, &c.funcs), Verdict::Reject);
    let mut r = route("8.8.8.0/24", &[65001, 666, 15169]);
    assert_eq!(run_filter(f, &mut r, &c.funcs), Verdict::Reject);
    let mut r = route("8.8.8.0/24", &[65003, 65002]);
    assert_eq!(run_filter(f, &mut r, &c.funcs), Verdict::Accept);
    assert_eq!(r.attrs.local_pref, Some(200));
    assert_eq!(r.attrs.med, Some(12));
    assert_eq!(r.attrs.communities, vec![(65000 << 16) | 1]);
    assert_eq!(r.attrs.large_communities.len(), 1);
    let mut r = route("8.8.8.0/24", &[64500]);
    run_filter(f, &mut r, &c.funcs);
    assert_eq!(r.attrs.local_pref, Some(50));

    let out = &c.filters["bgp_out"];
    let mut r = Route::new("203.0.113.0/24".parse().unwrap(), 2, "static_v4", Source::Static);
    assert_eq!(run_filter(out, &mut r, &c.funcs), Verdict::Accept);
    assert_eq!(r.attrs.as_path.to_string(), "65000");
}
