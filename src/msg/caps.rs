//! BGP capabilities (RFC 5492 and friends).

use super::ProtoError;

pub const SAFI_UNICAST: u8 = 1;
pub const SAFI_MULTICAST: u8 = 2;

#[derive(Clone, Debug, PartialEq)]
pub struct GrAf {
    pub afi: u16,
    pub safi: u8,
    pub forwarding: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LlgrAf {
    pub afi: u16,
    pub safi: u8,
    pub forwarding: bool,
    pub stale_time: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Cap {
    Mp { afi: u16, safi: u8 },
    RouteRefresh,
    /// RFC 8950: (nlri afi, nlri safi, nexthop afi)
    ExtNextHop(Vec<(u16, u16, u16)>),
    ExtMessage,
    /// RFC 9234 role: 0 provider, 1 rs, 2 rs-client, 3 customer, 4 peer
    Role(u8),
    GracefulRestart { restart: bool, notification: bool, time: u16, afs: Vec<GrAf> },
    As4(u32),
    /// (afi, safi, mode) mode: 1 rx, 2 tx, 3 both
    AddPath(Vec<(u16, u8, u8)>),
    EnhancedRouteRefresh,
    Llgr(Vec<LlgrAf>),
    Hostname(String),
    Unknown(u8, Vec<u8>),
}

impl Cap {
    pub fn code(&self) -> u8 {
        match self {
            Cap::Mp { .. } => 1,
            Cap::RouteRefresh => 2,
            Cap::ExtNextHop(_) => 5,
            Cap::ExtMessage => 6,
            Cap::Role(_) => 9,
            Cap::GracefulRestart { .. } => 64,
            Cap::As4(_) => 65,
            Cap::AddPath(_) => 69,
            Cap::EnhancedRouteRefresh => 70,
            Cap::Llgr(_) => 71,
            Cap::Hostname(_) => 73,
            Cap::Unknown(c, _) => *c,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut v = Vec::new();
        match self {
            Cap::Mp { afi, safi } => {
                v.extend_from_slice(&afi.to_be_bytes());
                v.push(0);
                v.push(*safi);
            }
            Cap::RouteRefresh | Cap::ExtMessage | Cap::EnhancedRouteRefresh => {}
            Cap::ExtNextHop(l) => {
                for (a, s, n) in l {
                    v.extend_from_slice(&a.to_be_bytes());
                    v.extend_from_slice(&s.to_be_bytes());
                    v.extend_from_slice(&n.to_be_bytes());
                }
            }
            Cap::Role(r) => v.push(*r),
            Cap::GracefulRestart { restart, notification, time, afs } => {
                let mut flags: u16 = time & 0x0FFF;
                if *restart {
                    flags |= 0x8000;
                }
                if *notification {
                    flags |= 0x4000;
                }
                v.extend_from_slice(&flags.to_be_bytes());
                for a in afs {
                    v.extend_from_slice(&a.afi.to_be_bytes());
                    v.push(a.safi);
                    v.push(if a.forwarding { 0x80 } else { 0 });
                }
            }
            Cap::As4(a) => v.extend_from_slice(&a.to_be_bytes()),
            Cap::AddPath(l) => {
                for (a, s, m) in l {
                    v.extend_from_slice(&a.to_be_bytes());
                    v.push(*s);
                    v.push(*m);
                }
            }
            Cap::Llgr(l) => {
                for a in l {
                    v.extend_from_slice(&a.afi.to_be_bytes());
                    v.push(a.safi);
                    v.push(if a.forwarding { 0x80 } else { 0 });
                    v.extend_from_slice(&a.stale_time.to_be_bytes()[1..]);
                }
            }
            Cap::Hostname(h) => {
                let h = &h.as_bytes()[..h.len().min(255)];
                v.push(h.len() as u8);
                v.extend_from_slice(h);
                v.push(0); // domain name length
            }
            Cap::Unknown(_, d) => v.extend_from_slice(d),
        }
        out.push(self.code());
        out.push(v.len() as u8);
        out.extend_from_slice(&v);
    }

    pub fn decode_all(mut p: &[u8], caps: &mut Vec<Cap>) -> Result<(), ProtoError> {
        let bad = || ProtoError::new(2, 0, "malformed capability");
        while !p.is_empty() {
            if p.len() < 2 {
                return Err(bad());
            }
            let code = p[0];
            let len = p[1] as usize;
            if p.len() < 2 + len {
                return Err(bad());
            }
            let d = &p[2..2 + len];
            let u16at = |i: usize| u16::from_be_bytes([d[i], d[i + 1]]);
            let cap = match code {
                1 if len == 4 => Cap::Mp { afi: u16at(0), safi: d[3] },
                2 | 128 => Cap::RouteRefresh,
                5 if len % 6 == 0 => {
                    Cap::ExtNextHop((0..len / 6).map(|i| (u16at(i * 6), u16at(i * 6 + 2), u16at(i * 6 + 4))).collect())
                }
                6 => Cap::ExtMessage,
                9 if len == 1 => Cap::Role(d[0]),
                64 if len >= 2 && (len - 2) % 4 == 0 => {
                    let f = u16at(0);
                    let afs = (0..(len - 2) / 4)
                        .map(|i| {
                            let o = 2 + i * 4;
                            GrAf { afi: u16at(o), safi: d[o + 2], forwarding: d[o + 3] & 0x80 != 0 }
                        })
                        .collect();
                    Cap::GracefulRestart {
                        restart: f & 0x8000 != 0,
                        notification: f & 0x4000 != 0,
                        time: f & 0x0FFF,
                        afs,
                    }
                }
                65 if len == 4 => Cap::As4(u32::from_be_bytes([d[0], d[1], d[2], d[3]])),
                69 if len % 4 == 0 => Cap::AddPath((0..len / 4).map(|i| (u16at(i * 4), d[i * 4 + 2], d[i * 4 + 3])).collect()),
                70 => Cap::EnhancedRouteRefresh,
                71 if len % 7 == 0 => Cap::Llgr(
                    (0..len / 7)
                        .map(|i| {
                            let o = i * 7;
                            LlgrAf {
                                afi: u16at(o),
                                safi: d[o + 2],
                                forwarding: d[o + 3] & 0x80 != 0,
                                stale_time: u32::from_be_bytes([0, d[o + 4], d[o + 5], d[o + 6]]),
                            }
                        })
                        .collect(),
                ),
                73 if len >= 1 => {
                    let hl = (d[0] as usize).min(len - 1);
                    Cap::Hostname(String::from_utf8_lossy(&d[1..1 + hl]).into_owned())
                }
                1 | 5 | 9 | 64 | 65 | 69 | 71 | 73 => return Err(bad()),
                c => Cap::Unknown(c, d.to_vec()),
            };
            caps.push(cap);
            p = &p[2 + len..];
        }
        Ok(())
    }
}

fn af_name(afi: u16, safi: u8) -> String {
    match (afi, safi) {
        (1, 1) => "ipv4".into(),
        (2, 1) => "ipv6".into(),
        (1, 2) => "ipv4-mc".into(),
        (2, 2) => "ipv6-mc".into(),
        (1, 4) => "ipv4-mpls".into(),
        (2, 4) => "ipv6-mpls".into(),
        (1, 128) => "vpn4-mpls".into(),
        (2, 128) => "vpn6-mpls".into(),
        (1, 133) => "flow4".into(),
        (2, 133) => "flow6".into(),
        (a, s) => format!("afi {a} safi {s}"),
    }
}

/// Human-readable capability list (BIRD `show protocols all` style).
pub fn describe(caps: &[Cap]) -> Vec<String> {
    let mut v = Vec::new();
    let mps: Vec<String> = caps.iter().filter_map(|c| if let Cap::Mp { afi, safi } = c { Some(af_name(*afi, *safi)) } else { None }).collect();
    if !mps.is_empty() {
        v.push("Multiprotocol".into());
        v.push(format!("  AF announced: {}", mps.join(" ")));
    }
    for c in caps {
        match c {
            Cap::Mp { .. } => {}
            Cap::RouteRefresh => v.push("Route refresh".into()),
            Cap::ExtNextHop(l) => {
                v.push("Extended next hop".into());
                let a: Vec<String> = l.iter().map(|(a, s, _)| af_name(*a, *s as u8)).collect();
                v.push(format!("  IPv6 nexthop: {}", a.join(" ")));
            }
            Cap::ExtMessage => v.push("Extended message".into()),
            Cap::Role(r) => v.push(format!(
                "Role: {}",
                ["provider", "rs-server", "rs-client", "customer", "peer"].get(*r as usize).copied().unwrap_or("unknown")
            )),
            Cap::GracefulRestart { restart, time, afs, .. } => {
                v.push("Graceful restart".into());
                if *restart {
                    v.push("  Restart recovery".into());
                }
                v.push(format!("  Restart time: {time}"));
                if !afs.is_empty() {
                    let a: Vec<String> = afs.iter().map(|g| af_name(g.afi, g.safi)).collect();
                    v.push(format!("  AF supported: {}", a.join(" ")));
                }
            }
            Cap::As4(_) => v.push("4-octet AS numbers".into()),
            Cap::AddPath(l) => {
                v.push("ADD-PATH".into());
                for (a, s, m) in l {
                    let mode = match m { 1 => "RX", 2 => "TX", _ => "RX TX" };
                    v.push(format!("  {}: {mode}", af_name(*a, *s)));
                }
            }
            Cap::EnhancedRouteRefresh => v.push("Enhanced refresh".into()),
            Cap::Llgr(l) => {
                v.push("Long-lived graceful restart".into());
                let a: Vec<String> = l.iter().map(|g| af_name(g.afi, g.safi)).collect();
                if !a.is_empty() {
                    v.push(format!("  AF supported: {}", a.join(" ")));
                }
            }
            Cap::Hostname(h) => v.push(format!("Hostname: {h}")),
            Cap::Unknown(code, _) => v.push(format!("Unknown capability {code}")),
        }
    }
    v
}
