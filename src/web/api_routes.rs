//! /api/routes — route listing with search and filters.

use super::{W, err};
use crate::filter::{Filter, Verdict, run_filter};
use crate::net::Prefix;
use crate::rib::{Dest, Route};
use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;

fn route_json(r: &Route, best: bool) -> Value {
    let a = &r.attrs;
    let bgp = r.bgp.as_ref().map(|s| {
        json!({
            "origin": a.origin.to_string(),
            "as_path": a.as_path.to_string(),
            "path_len": a.as_path.length(),
            "next_hop": a.next_hop.map(|x| x.to_string()),
            "med": a.med,
            "local_pref": a.local_pref,
            "communities": a.communities.iter().map(|c| crate::attrs::fmt_community(*c)).collect::<Vec<_>>(),
            "ext_communities": a.ext_communities.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
            "large_communities": a.large_communities.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
            "originator_id": a.originator_id.map(crate::net::fmt_quad),
            "cluster_list": a.cluster_list.iter().map(|c| crate::net::fmt_quad(*c)).collect::<Vec<_>>(),
            "atomic_aggr": a.atomic_aggr,
            "otc": a.otc,
            "ibgp": s.ibgp,
            "peer_as": s.peer_as,
        })
    });
    json!({
        "net": r.net.to_string(),
        "best": best,
        "proto": r.proto_name,
        "source": r.source.name().trim_start_matches("RTS_"),
        "dest": match r.dest { Dest::Unicast => "unicast", Dest::Blackhole => "blackhole", Dest::Unreachable => "unreachable", Dest::Prohibit => "prohibit" },
        "gw": r.gw.map(|x| x.to_string()),
        "iface": r.ifname,
        "from": r.from.map(|x| x.to_string()),
        "preference": r.preference,
        "igp_metric": r.igp_metric,
        "since": crate::util::fmt_time(r.since),
        "bgp": bgp,
    })
}

pub async fn routes(State(w): State<W>, Query(q): Query<HashMap<String, String>>) -> Response {
    let d = w.d.lock().await;
    let limit: usize = q.get("limit").and_then(|x| x.parse().ok()).unwrap_or(500).min(20000);
    let primary = q.get("primary").is_some_and(|x| x == "1");
    let filtered = q.get("filtered").is_some_and(|x| x == "1");
    let search = q.get("q").map(|s| s.trim()).filter(|s| !s.is_empty());
    let proto = q.get("proto").filter(|s| !s.is_empty());
    let filt = match q.get("where").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(src) => match crate::cli::show::parse_expr(&d, src) {
            Ok(e) => Some(Filter::Where(Arc::new(e))),
            Err(e) => return err(StatusCode::BAD_REQUEST, format!("filter: {e}")),
        },
        None => None,
    };
    let mut tables: Vec<String> = match q.get("table").filter(|s| !s.is_empty()) {
        Some(t) => vec![t.clone()],
        None => d.ctx.tables.keys().cloned().collect(),
    };
    tables.sort();
    let (mut out, mut total, mut nets) = (Vec::new(), 0usize, 0usize);
    for tn in &tables {
        let Some(t) = d.ctx.tables.get(tn) else { return err(StatusCode::NOT_FOUND, "unknown table") };
        let mut snap = if filtered {
            d.protos
                .iter()
                .flat_map(|h| h.channels.lock().unwrap().clone())
                .filter(|c| c.table.name == *tn)
                .flat_map(|c| c.filtered_routes())
                .map(|r| (r.net, vec![r]))
                .collect()
        } else {
            t.snapshot()
        };
        if let Some(s) = search {
            if let Ok(ip) = s.parse::<std::net::IpAddr>() {
                let hit = t.lookup(&ip).map(|r| r.net);
                snap.retain(|(n, _)| Some(*n) == hit);
            } else if let Ok(p) = s.parse::<Prefix>() {
                // prefix and everything inside it
                snap.retain(|(n, _)| p.contains(n));
            } else {
                let s = s.to_lowercase();
                snap.retain(|(n, v)| {
                    n.to_string().contains(&s)
                        || v.iter().any(|r| r.attrs.as_path.to_string().contains(&s) || r.proto_name.to_lowercase().contains(&s))
                });
            }
        }
        for (_, rs) in snap {
            let mut any = false;
            for (i, r) in rs.iter().enumerate() {
                if primary && i > 0 {
                    break;
                }
                if proto.is_some_and(|p| *p != r.proto_name) {
                    continue;
                }
                let mut r2 = r.clone();
                if let Some(f) = &filt
                    && run_filter(f, &mut r2, &d.cfg.funcs) == Verdict::Reject
                {
                    continue;
                }
                total += 1;
                any = true;
                if out.len() < limit {
                    let mut j = route_json(r, i == 0 && !filtered);
                    j["table"] = json!(tn);
                    out.push(j);
                }
            }
            if any {
                nets += 1;
            }
        }
    }
    let protos: Vec<String> = d.protos.iter().map(|h| h.conf.name.clone()).collect();
    Json(json!({ "total": total, "nets": nets, "truncated": total > out.len(), "routes": out, "tables": tables, "protocols": protos }))
        .into_response()
}
