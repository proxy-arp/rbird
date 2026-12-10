//! JSON API used by the web UI.

use super::{W, err};
use crate::proto::{Cmd, State as PState};
use crate::util::fmt_time;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::Ordering::Relaxed;

pub fn routes() -> Router<W> {
    Router::new()
        .route("/api/status", get(status))
        .route("/api/protocols", get(protocols))
        .route("/api/protocols/{name}/{action}", post(action))
        .route("/api/routes", get(super::api_routes::routes))
        .route("/api/config", get(config_get))
        .route("/api/config/check", post(config_check))
        .route("/api/config/apply", post(config_apply))
        .route("/api/cli", post(cli))
        .route("/api/logs", get(logs))
        .route("/api/history", get(history))
}

fn filter_name(f: &crate::filter::Filter) -> String {
    use crate::filter::Filter::*;
    match f {
        AcceptAll => "all".into(),
        RejectAll => "none".into(),
        Named(n, _) => n.clone(),
        Where(_) => "where …".into(),
        Inline(_) => "{ … }".into(),
    }
}

async fn status(State(w): State<W>) -> Response {
    let d = w.d.lock().await;
    let mut tables = Vec::new();
    for (n, t) in d.ctx.tables.iter() {
        let (nets, routes) = t.count();
        tables.push(json!({ "name": n, "nets": nets, "routes": routes }));
    }
    tables.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let count = |st: PState| d.protos.iter().filter(|h| h.status.lock().unwrap().state == st).count();
    let bgp: Vec<_> = d.protos.iter().filter(|h| h.conf.kind.type_name() == "BGP").collect();
    let up = bgp.iter().filter(|h| h.status.lock().unwrap().state == PState::Up).count();
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "router_id": crate::net::fmt_quad(d.ctx.router_id),
        "hostname": d.ctx.hostname,
        "started": fmt_time(d.started),
        "reconfigured": fmt_time(d.reconfigured),
        "now": crate::util::now_str(),
        "uptime": d.started.elapsed().map(|x| x.as_secs()).unwrap_or(0),
        "config_path": d.config_path,
        "tables": tables,
        "protocols": { "total": d.protos.len(), "up": count(PState::Up), "down": count(PState::Down), "start": count(PState::Start) },
        "bgp": { "total": bgp.len(), "up": up },
    }))
    .into_response()
}

async fn protocols(State(w): State<W>) -> Response {
    let d = w.d.lock().await;
    let mut out = Vec::new();
    for h in &d.protos {
        let st = h.status.lock().unwrap().clone();
        let chans: Vec<Value> = h
            .channels
            .lock()
            .unwrap()
            .iter()
            .map(|c| {
                let s = &c.stats;
                json!({
                    "afi": if c.conf.afi == crate::net::Afi::Ipv4 { "ipv4" } else { "ipv6" },
                    "table": c.table.name,
                    "preference": c.default_pref,
                    "import": filter_name(&c.conf.import),
                    "export": filter_name(&c.conf.export),
                    "imported": c.imported_count(),
                    "filtered": c.filtered_count(),
                    "exported": s.exported.load(Relaxed),
                    "import_updates": s.import_updates.load(Relaxed),
                    "import_withdraws": s.import_withdraws.load(Relaxed),
                    "import_rejected": s.import_rejected.load(Relaxed),
                    "export_updates": s.export_updates.load(Relaxed),
                    "export_withdraws": s.export_withdraws.load(Relaxed),
                    "export_rejected": s.export_rejected.load(Relaxed),
                })
            })
            .collect();
        let mut bgp = Value::Null;
        if let crate::conf::ProtoKind::Bgp(b) = &h.conf.kind {
            bgp = json!({
                "local_as": b.local_as,
                "neighbor": b.neighbor_ip.map(|x| x.to_string()).or(b.neighbor_range.map(|r| r.to_string())),
                "neighbor_as": match b.neighbor_as {
                    Some(crate::conf::NeighborAs::Asn(a)) => a.to_string(),
                    Some(crate::conf::NeighborAs::Internal) => "internal".into(),
                    Some(crate::conf::NeighborAs::External) => "external".into(),
                    None => "?".into(),
                },
                "passive": b.passive, "rr_client": b.rr_client, "multihop": b.multihop,
            });
        }
        out.push(json!({
            "name": h.conf.name,
            "proto": h.conf.kind.type_name(),
            "state": st.state.name(),
            "info": st.info,
            "since": fmt_time(st.since),
            "last_error": st.last_error,
            "description": h.conf.description,
            "disabled": h.conf.disabled,
            "details": st.details,
            "channels": chans,
            "bgp": bgp,
        }));
    }
    Json(out).into_response()
}

async fn action(State(w): State<W>, Path((name, act)): Path<(String, String)>) -> Response {
    let cmd = match act.as_str() {
        "enable" => Cmd::Enable,
        "disable" => Cmd::Disable,
        "restart" => Cmd::Restart,
        "reload" => Cmd::Reload(true, true),
        "reload_in" => Cmd::Reload(true, false),
        "reload_out" => Cmd::Reload(false, true),
        _ => return err(StatusCode::BAD_REQUEST, "unknown action"),
    };
    let d = w.d.lock().await;
    let names = d.send(&name, cmd);
    if names.is_empty() {
        return err(StatusCode::NOT_FOUND, "no such protocol");
    }
    log::info!("Web UI: {act} {}", names.join(", "));
    Json(json!({ "ok": true, "protocols": names })).into_response()
}

async fn config_get(State(w): State<W>) -> Response {
    let path = w.d.lock().await.config_path.clone();
    match std::fs::read_to_string(&path) {
        Ok(t) => Json(json!({ "path": path, "text": t })).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn config_check(Json(b): Json<Value>) -> Response {
    match crate::conf::parse_config(b["text"].as_str().unwrap_or("")) {
        Ok(c) => Json(json!({ "ok": true, "protocols": c.protocols.len() })).into_response(),
        Err(e) => Json(json!({ "ok": false, "error": e })).into_response(),
    }
}

async fn config_apply(State(w): State<W>, Json(b): Json<Value>) -> Response {
    let text = b["text"].as_str().unwrap_or("").to_string();
    let soft = b["soft"].as_bool().unwrap_or(false);
    let cfg = match crate::conf::parse_config(&text) {
        Ok(c) => c,
        Err(e) => return Json(json!({ "ok": false, "error": e })).into_response(),
    };
    let mut d = w.d.lock().await;
    let path = d.config_path.clone();
    let _ = std::fs::copy(&path, format!("{path}.bak"));
    if let Err(e) = std::fs::write(&path, &text) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, format!("cannot write {path}: {e}"));
    }
    log::info!("Web UI: configuration saved, reconfiguring");
    match d.reconfigure(cfg, soft).await {
        Ok(m) => Json(json!({ "ok": true, "messages": m.lines().collect::<Vec<_>>() })).into_response(),
        Err(e) => Json(json!({ "ok": false, "error": e })).into_response(),
    }
}

async fn cli(State(w): State<W>, Json(b): Json<Value>) -> Response {
    let cmd = b["cmd"].as_str().unwrap_or("").trim().to_string();
    if cmd.starts_with("down") {
        return err(StatusCode::FORBIDDEN, "'down' is disabled from the web UI");
    }
    let r = crate::cli::handle(&w.d, &cmd).await;
    Json(json!({ "code": r.code, "lines": r.text() })).into_response()
}

async fn logs(Query(q): Query<HashMap<String, String>>) -> Response {
    let after = q.get("after").and_then(|x| x.parse().ok()).unwrap_or(0);
    let v: Vec<Value> = crate::logger::recent(after, 500).into_iter().map(|(n, l)| json!([n, l])).collect();
    Json(v).into_response()
}

async fn history(State(w): State<W>) -> Response {
    let h = w.history.lock().unwrap();
    let v: Vec<Value> = h.iter().map(|x| json!([x.0, x.1, x.2, x.3, x.4])).collect();
    Json(v).into_response()
}
