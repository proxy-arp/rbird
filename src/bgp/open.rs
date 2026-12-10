//! OPEN construction and capability negotiation.

use crate::conf::{BgpConf, GrMode, NeighborAs};
use crate::msg::{Cap, GrAf, LlgrAf, Open, ProtoError, SAFI_UNICAST};
use crate::net::Afi;
use crate::proto::channel::Channel;
use std::sync::Arc;

#[derive(Debug, Clone, Default)]
pub struct Negotiated {
    pub peer_as: u32,
    pub peer_id: u32,
    pub hold: u16,
    pub keepalive: u16,
    pub as4: bool,
    pub ext_msg: bool,
    pub route_refresh: bool,
    pub enhanced_rr: bool,
    pub afs: Vec<Afi>,
    pub addpath_rx: [bool; 2],
    pub addpath_tx: [bool; 2],
    pub ext_nh_v4: bool,
    /// Peer is GR-capable: (restart time, AFIs with forwarding preserved)
    pub peer_gr: Option<(u16, Vec<Afi>)>,
    pub peer_llgr: Option<u32>,
    pub peer_hostname: Option<String>,
    pub peer_role: Option<u8>,
    pub local_caps: Vec<Cap>,
    pub peer_caps: Vec<Cap>,
    pub ibgp: bool,
}

impl Negotiated {
    pub fn ctx(&self) -> crate::msg::Ctx {
        crate::msg::Ctx {
            as4: self.as4,
            ext_msg: self.ext_msg,
            addpath_rx: self.addpath_rx,
            addpath_tx: self.addpath_tx,
            ext_nh_v4: self.ext_nh_v4,
        }
    }
}

fn ai(a: Afi) -> usize {
    if a == Afi::Ipv4 { 0 } else { 1 }
}

pub fn build_open(c: &BgpConf, chans: &[Arc<Channel>], router_id: u32, hostname: &str, restarting: bool) -> Open {
    let mut caps = Vec::new();
    if c.capabilities {
        for ch in chans {
            caps.push(Cap::Mp { afi: ch.conf.afi.code(), safi: SAFI_UNICAST });
        }
        if c.enable_route_refresh {
            caps.push(Cap::RouteRefresh);
        }
        if c.enable_enhanced_route_refresh {
            caps.push(Cap::EnhancedRouteRefresh);
        }
        let enh: Vec<(u16, u16, u16)> = chans
            .iter()
            .filter(|ch| ch.conf.afi == Afi::Ipv4 && ch.conf.extended_next_hop)
            .map(|_| (1, 1, 2))
            .collect();
        if !enh.is_empty() {
            caps.push(Cap::ExtNextHop(enh));
        }
        if c.enable_extended_messages {
            caps.push(Cap::ExtMessage);
        }
        if let Some(r) = c.local_role {
            caps.push(Cap::Role(r));
        }
        if c.graceful_restart != GrMode::Off {
            let afs = if c.graceful_restart == GrMode::On {
                chans
                    .iter()
                    .filter(|ch| ch.conf.graceful_restart != Some(false))
                    .map(|ch| GrAf { afi: ch.conf.afi.code(), safi: SAFI_UNICAST, forwarding: restarting })
                    .collect()
            } else {
                vec![]
            };
            caps.push(Cap::GracefulRestart {
                restart: restarting,
                notification: true,
                time: c.graceful_restart_time,
                afs,
            });
        }
        if c.enable_as4 {
            caps.push(Cap::As4(c.local_as));
        }
        let ap: Vec<(u16, u8, u8)> = chans
            .iter()
            .filter(|ch| ch.conf.add_path.rx() || ch.conf.add_path.tx())
            .map(|ch| {
                let m = (ch.conf.add_path.rx() as u8) | ((ch.conf.add_path.tx() as u8) << 1);
                (ch.conf.afi.code(), SAFI_UNICAST, m)
            })
            .collect();
        if !ap.is_empty() {
            caps.push(Cap::AddPath(ap));
        }
        if c.llgr == GrMode::On {
            caps.push(Cap::Llgr(
                chans
                    .iter()
                    .map(|ch| LlgrAf {
                        afi: ch.conf.afi.code(),
                        safi: SAFI_UNICAST,
                        forwarding: false,
                        stale_time: ch.conf.llgr_stale_time.unwrap_or(c.llgr_stale_time),
                    })
                    .collect(),
            ));
        }
        if c.advertise_hostname && !hostname.is_empty() {
            caps.push(Cap::Hostname(hostname.to_string()));
        }
    }
    Open { version: 4, asn: c.local_as, hold_time: c.hold_time, router_id, caps }
}

/// Validate peer's OPEN against our config and compute negotiated parameters.
pub fn negotiate(c: &BgpConf, ours: &Open, peer: &Open, chans: &[Arc<Channel>]) -> Result<Negotiated, ProtoError> {
    let bad_as = || ProtoError::new(2, 2, format!("bad peer AS {}", peer.asn));
    match c.neighbor_as {
        Some(NeighborAs::Asn(a)) if a != peer.asn => return Err(bad_as()),
        Some(NeighborAs::Internal) if peer.asn != c.local_as => return Err(bad_as()),
        Some(NeighborAs::External) if peer.asn == c.local_as => return Err(bad_as()),
        _ => {}
    }
    if peer.router_id == 0 || (peer.router_id == ours.router_id && peer.asn == c.local_as) {
        return Err(ProtoError::new(2, 3, "bad BGP identifier"));
    }
    let hold = ours.hold_time.min(peer.hold_time);
    if hold != 0 && hold < c.min_hold_time {
        return Err(ProtoError::new(2, 6, "hold time too small"));
    }
    let keepalive = c.keepalive_time.unwrap_or(hold / 3).min(if hold == 0 { u16::MAX } else { hold / 3 }).max(c.min_keepalive_time);
    let has = |caps: &[Cap], f: &dyn Fn(&Cap) -> bool| caps.iter().any(f);
    let (oc, pc) = (&ours.caps, &peer.caps);
    let mut n = Negotiated {
        peer_as: peer.asn,
        peer_id: peer.router_id,
        hold,
        keepalive: if hold == 0 { 0 } else { keepalive },
        as4: has(oc, &|x| matches!(x, Cap::As4(_))) && has(pc, &|x| matches!(x, Cap::As4(_))),
        ext_msg: has(oc, &|x| *x == Cap::ExtMessage) && has(pc, &|x| *x == Cap::ExtMessage),
        route_refresh: has(pc, &|x| *x == Cap::RouteRefresh),
        enhanced_rr: has(pc, &|x| *x == Cap::EnhancedRouteRefresh) && has(oc, &|x| *x == Cap::EnhancedRouteRefresh),
        local_caps: oc.clone(),
        peer_caps: pc.clone(),
        ibgp: super::is_ibgp(c, peer.asn),
        ..Default::default()
    };
    let peer_mp: Vec<u16> = pc.iter().filter_map(|x| if let Cap::Mp { afi, .. } = x { Some(*afi) } else { None }).collect();
    for ch in chans {
        let a = ch.conf.afi;
        // No MP caps at all => implicit IPv4 unicast only (RFC 4760)
        let ok = if peer_mp.is_empty() { a == Afi::Ipv4 } else { peer_mp.contains(&a.code()) };
        if ok {
            n.afs.push(a);
        } else if ch.conf.mandatory {
            return Err(ProtoError::new(2, 7, format!("required AFI {a:?} not supported by peer")));
        }
    }
    for x in pc {
        match x {
            Cap::AddPath(l) => {
                for (afi, _, m) in l {
                    let Some(a) = Afi::from_code(*afi) else { continue };
                    let Some(ch) = chans.iter().find(|c| c.conf.afi == a) else { continue };
                    n.addpath_rx[ai(a)] = ch.conf.add_path.rx() && (m & 2 != 0);
                    n.addpath_tx[ai(a)] = ch.conf.add_path.tx() && (m & 1 != 0);
                }
            }
            Cap::ExtNextHop(l) => {
                n.ext_nh_v4 = l.iter().any(|(a, _, nh)| *a == 1 && *nh == 2)
                    && chans.iter().any(|c| c.conf.afi == Afi::Ipv4 && c.conf.extended_next_hop);
            }
            Cap::GracefulRestart { time, afs, .. } => {
                let fw = afs.iter().filter(|f| f.forwarding).filter_map(|f| Afi::from_code(f.afi)).collect();
                n.peer_gr = Some((*time, fw));
            }
            Cap::Llgr(l) => n.peer_llgr = l.iter().map(|x| x.stale_time).max(),
            Cap::Hostname(h) => n.peer_hostname = Some(h.clone()),
            Cap::Role(r) => n.peer_role = Some(*r),
            _ => {}
        }
    }
    // RFC 9234 role check
    if let Some(lr) = c.local_role {
        let ok = match (lr, n.peer_role) {
            (_, None) => !c.require_roles,
            (0, Some(3)) | (3, Some(0)) | (1, Some(2)) | (2, Some(1)) | (4, Some(4)) => true,
            _ => false,
        };
        if !ok {
            return Err(ProtoError::new(2, 11, "role mismatch"));
        }
    }
    Ok(n)
}
