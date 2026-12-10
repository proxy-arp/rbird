use super::*;
use crate::attrs::*;
use crate::net::Afi;

fn ctx() -> Ctx {
    Ctx { as4: true, ..Default::default() }
}

#[test]
fn open_roundtrip() {
    let o = Open {
        version: 4,
        asn: 4200000001,
        hold_time: 90,
        router_id: 0x01020304,
        caps: vec![
            Cap::Mp { afi: 1, safi: 1 },
            Cap::Mp { afi: 2, safi: 1 },
            Cap::RouteRefresh,
            Cap::As4(4200000001),
            Cap::AddPath(vec![(1, 1, 3)]),
            Cap::GracefulRestart { restart: false, notification: true, time: 120, afs: vec![] },
            Cap::Hostname("rbird".into()),
        ],
    };
    let m = Message::Open(o.clone()).encode(&ctx());
    assert_eq!(check_header(&m, MAX_LEN).unwrap(), Some(m.len()));
    assert_eq!(Message::decode(&m, &ctx()).unwrap(), Message::Open(o));
}

#[test]
fn update_roundtrip_v4_v6() {
    let mut a = Attrs::default();
    a.as_path = AsPath::from_seq(&[65001, 4200000000]);
    a.next_hop = Some("192.0.2.1".parse().unwrap());
    a.med = Some(10);
    a.local_pref = Some(100);
    a.communities = vec![(65000 << 16) | 1];
    a.large_communities = vec![LargeCommunity(1, 2, 3)];
    let u = Update {
        withdrawn: vec![Nlri::new("10.9.0.0/16".parse().unwrap())],
        nlri: vec![Nlri::new("10.0.0.0/8".parse().unwrap()), Nlri::new("192.168.1.0/24".parse().unwrap())],
        attrs: Some(a.clone()),
        mp_reach: Some(MpReach {
            afi: Afi::Ipv6,
            safi: 1,
            next_hop: Some("2001:db8::1".parse().unwrap()),
            next_hop_ll: Some("fe80::1".parse().unwrap()),
            nlri: vec![Nlri::new("2001:db8:1::/48".parse().unwrap())],
        }),
        ..Default::default()
    };
    for c in [ctx(), Ctx::default()] {
        let m = Message::Update(u.clone()).encode(&c);
        let Message::Update(d) = Message::decode(&m, &c).unwrap() else { panic!() };
        assert_eq!(d.nlri, u.nlri);
        assert_eq!(d.withdrawn, u.withdrawn);
        assert_eq!(d.mp_reach, u.mp_reach);
        assert_eq!(d.attrs.as_ref().unwrap().as_path, a.as_path);
        assert!(!d.treat_as_withdraw);
    }
}

#[test]
fn end_of_rib() {
    for afi in [Afi::Ipv4, Afi::Ipv6] {
        let m = Message::Update(Update::end_of_rib(afi)).encode(&ctx());
        let Message::Update(d) = Message::decode(&m, &ctx()).unwrap() else { panic!() };
        assert_eq!(d.is_end_of_rib(), Some(afi));
    }
}

#[test]
fn addpath_nlri() {
    let mut c = ctx();
    c.addpath_tx = [true, false];
    c.addpath_rx = [true, false];
    let u = Update {
        nlri: vec![Nlri { prefix: "10.0.0.0/8".parse().unwrap(), path_id: 7 }],
        attrs: Some(Attrs { next_hop: Some("1.1.1.1".parse().unwrap()), ..Default::default() }),
        ..Default::default()
    };
    let m = Message::Update(u.clone()).encode(&c);
    let Message::Update(d) = Message::decode(&m, &c).unwrap() else { panic!() };
    assert_eq!(d.nlri, u.nlri);
}
