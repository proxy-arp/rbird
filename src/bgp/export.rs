//! Preparing routes for advertisement and packing them into UPDATEs.

use super::open::Negotiated;
use crate::attrs::{Attrs, C_NO_ADVERTISE, C_NO_EXPORT, C_NO_EXPORT_SUBCONFED, SegType};
use crate::conf::{BgpConf, ChannelConf, NextHopSelf};
use crate::msg::{Ctx, Message, MpReach, MpUnreach, Nlri, SAFI_UNICAST, Update};
use crate::net::Afi;
use crate::rib::{Route, Source};
use std::net::{IpAddr, Ipv6Addr};

pub struct ExportCtx<'a> {
    pub c: &'a BgpConf,
    pub n: &'a Negotiated,
    pub local_addr: IpAddr,
    pub router_id: u32,
    pub cluster_id: u32,
}

fn nh_mode(m: NextHopSelf, ibgp: bool) -> bool {
    match m {
        NextHopSelf::No => false,
        NextHopSelf::Yes => true,
        NextHopSelf::Ebgp => !ibgp,
        NextHopSelf::Ibgp => ibgp,
    }
}

impl ExportCtx<'_> {
    fn self_nh(&self, ch: &ChannelConf) -> Option<IpAddr> {
        if let Some(a) = ch.next_hop_address {
            return Some(a);
        }
        match (ch.afi, self.local_addr) {
            (Afi::Ipv4, IpAddr::V4(_)) | (Afi::Ipv6, IpAddr::V6(_)) => Some(self.local_addr),
            (Afi::Ipv6, IpAddr::V4(v4)) => Some(IpAddr::V6(v4.to_ipv6_mapped())),
            (Afi::Ipv4, IpAddr::V6(v6)) => {
                if self.n.ext_nh_v4 {
                    Some(IpAddr::V6(v6))
                } else {
                    v6.to_ipv4_mapped().map(IpAddr::V4)
                }
            }
        }
    }

    /// Transform route attributes for this peer; None = do not advertise.
    pub fn prepare(&self, r: &Route, ch: &ChannelConf) -> Option<Attrs> {
        let ibgp = self.n.ibgp;
        let c = self.c;
        let mut a = (*r.attrs).clone();
        let src = r.bgp.as_ref();
        if c.interpret_communities {
            if a.has_community(C_NO_ADVERTISE) {
                return None;
            }
            if !ibgp && (a.has_community(C_NO_EXPORT) || a.has_community(C_NO_EXPORT_SUBCONFED)) {
                return None;
            }
        }
        // iBGP -> iBGP only via route reflection
        if let Some(s) = src
            && s.ibgp
            && ibgp
        {
            if !(c.rr_client || s.from_rr_client) {
                return None;
            }
            if a.originator_id.is_none() {
                a.originator_id = Some(s.peer_id);
            }
            a.cluster_list.insert(0, self.cluster_id);
        }
        // Don't send routes back to the AS they came from (unless allowed); BIRD sends anyway,
        // the peer drops them by loop detection. Keep BIRD behavior.
        // RFC 9234 OTC
        if let Some(role) = c.local_role {
            let to_up = matches!(role, 3 | 4 | 2); // customer/peer/rs-client => peer is provider/peer/rs
            if to_up && a.otc.is_some() {
                return None;
            }
            if matches!(role, 0 | 4 | 1) && a.otc.is_none() {
                a.otc = Some(c.local_as);
            }
        }
        if !ibgp {
            a.local_pref = None;
            a.originator_id = None;
            a.cluster_list.clear();
            if src.is_some_and(|s| !s.ibgp) && !c.rs_client {
                a.med = None;
            }
            if !c.rs_client {
                if c.confederation_member && c.confederation.is_some() {
                    a.as_path.prepend_typed(c.local_as, SegType::ConfedSequence);
                } else {
                    a.as_path.strip_confed();
                    a.as_path.prepend(c.confederation.unwrap_or(c.local_as));
                }
            }
        } else if a.local_pref.is_none() {
            a.local_pref = Some(c.default_local_pref);
        }
        // Next hop
        let keep = nh_mode(ch.next_hop_keep, ibgp) || c.rs_client;
        let force_self = nh_mode(ch.next_hop_self, ibgp);
        let from_bgp = r.source == Source::Bgp;
        let use_self = if force_self {
            true
        } else if keep {
            false
        } else if !from_bgp {
            // locally originated: eBGP always gets self; iBGP gets the gateway if usable
            !ibgp || !matches!((r.gw, ch.afi), (Some(IpAddr::V4(_)), Afi::Ipv4) | (Some(IpAddr::V6(_)), Afi::Ipv6))
        } else {
            !ibgp
        };
        if use_self {
            a.next_hop = self.self_nh(ch);
            a.next_hop_ll = None;
        } else if !from_bgp {
            a.next_hop = r.gw;
        }
        if a.next_hop.is_none() {
            a.next_hop = self.self_nh(ch);
        }
        Some(a)
    }
}

/// Encode `u` into one or more UPDATE messages fitting the maximum size.
pub fn pack(u: Update, ctx: &Ctx, out: &mut Vec<Vec<u8>>) {
    let m = Message::Update(u.clone()).encode(ctx);
    if m.len() <= ctx.max_len() {
        out.push(m);
        return;
    }
    // Split the NLRI lists in half
    let half = |v: &Vec<Nlri>| (v[..v.len() / 2].to_vec(), v[v.len() / 2..].to_vec());
    let n = u.nlri.len() + u.withdrawn.len()
        + u.mp_reach.as_ref().map_or(0, |r| r.nlri.len())
        + u.mp_unreach.as_ref().map_or(0, |r| r.nlri.len());
    if n <= 1 {
        log::warn!("BGP: single route does not fit into message, dropped");
        return;
    }
    let (mut a, mut b) = (u.clone(), u);
    if a.nlri.len() > 1 || a.withdrawn.len() > 1 {
        (a.nlri, b.nlri) = half(&a.nlri);
        (a.withdrawn, b.withdrawn) = half(&a.withdrawn);
    } else if let (Some(ra), Some(rb)) = (a.mp_reach.as_mut(), b.mp_reach.as_mut())
        && ra.nlri.len() > 1
    {
        (ra.nlri, rb.nlri) = half(&ra.nlri);
    } else if let (Some(ra), Some(rb)) = (a.mp_unreach.as_mut(), b.mp_unreach.as_mut()) {
        (ra.nlri, rb.nlri) = half(&ra.nlri);
    }
    pack(a, ctx, out);
    pack(b, ctx, out);
}

/// Build an update announcing `nlri` with attributes `a` in family `afi`.
pub fn announce(afi: Afi, nlri: Vec<Nlri>, mut a: Attrs, n: &Negotiated) -> Update {
    let v4_legacy = afi == Afi::Ipv4 && matches!(a.next_hop, Some(IpAddr::V4(_)));
    if v4_legacy {
        return Update { nlri, attrs: Some(a), ..Default::default() };
    }
    let nh = a.next_hop.take();
    let ll = a.next_hop_ll.take().filter(|_| !n.ibgp);
    let nh = match (afi, nh) {
        (Afi::Ipv6, Some(IpAddr::V4(v4))) => Some(IpAddr::V6(v4.to_ipv6_mapped())),
        (_, x) => x.or(Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED))),
    };
    Update {
        attrs: Some(a),
        mp_reach: Some(MpReach { afi, safi: SAFI_UNICAST, next_hop: nh, next_hop_ll: ll, nlri }),
        ..Default::default()
    }
}

pub fn withdraw(afi: Afi, nlri: Vec<Nlri>) -> Update {
    match afi {
        Afi::Ipv4 => Update { withdrawn: nlri, ..Default::default() },
        Afi::Ipv6 => Update { mp_unreach: Some(MpUnreach { afi, safi: SAFI_UNICAST, nlri }), ..Default::default() },
    }
}
