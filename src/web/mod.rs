//! Web UI: HTTP server, login and session guard.

mod api;
mod api_routes;
mod assets;

use crate::auth::{Creds, Sessions};
use crate::cli::Shared;
use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

pub struct Web {
    pub d: Shared,
    pub creds: Mutex<Creds>,
    pub creds_path: String,
    pub sessions: Sessions,
    /// (unix ts, routes v4, routes v6, sessions up, sessions total)
    pub history: Mutex<VecDeque<(u64, usize, usize, usize, usize)>>,
}

pub type W = Arc<Web>;

pub fn err(code: StatusCode, m: impl Into<String>) -> Response {
    (code, axum::Json(json!({ "error": m.into() }))).into_response()
}

fn cookie(h: &HeaderMap) -> Option<String> {
    let c = h.get(header::COOKIE)?.to_str().ok()?;
    c.split(';').find_map(|kv| kv.trim().strip_prefix("rbird_sid=").map(String::from))
}

/// Require a valid session for /api/* (except login); POSTs need the CSRF header.
async fn guard(State(w): State<W>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    if !path.starts_with("/api/") || path == "/api/login" {
        return next.run(req).await;
    }
    if req.method() != Method::GET && req.headers().get("x-rbird").is_none() {
        return err(StatusCode::FORBIDDEN, "missing CSRF header");
    }
    match cookie(req.headers()).and_then(|t| w.sessions.check(&t)) {
        Some(_) => next.run(req).await,
        None => err(StatusCode::UNAUTHORIZED, "not logged in"),
    }
}

async fn login(State(w): State<W>, ConnectInfo(addr): ConnectInfo<SocketAddr>, axum::Json(b): axum::Json<Value>) -> Response {
    let ip = addr.ip();
    if let Some(s) = w.sessions.locked(ip) {
        return err(StatusCode::TOO_MANY_REQUESTS, format!("Too many failed attempts, try again in {s} s"));
    }
    let user = b["user"].as_str().unwrap_or("");
    let pass = b["password"].as_str().unwrap_or("");
    let c = w.creds.lock().unwrap().clone();
    // verify even on wrong user to keep timing similar
    let ok_pw = crate::auth::verify_password(pass, &c.hash);
    if user != c.user || !ok_pw {
        w.sessions.fail(ip);
        log::warn!("Web UI: failed login for '{user}' from {ip}");
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        return err(StatusCode::UNAUTHORIZED, "Invalid username or password");
    }
    w.sessions.ok(ip);
    let tok = w.sessions.create(user);
    log::info!("Web UI: '{user}' logged in from {ip}");
    let ck = format!("rbird_sid={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}", crate::auth::SESSION_TTL.as_secs());
    ([(header::SET_COOKIE, ck)], axum::Json(json!({ "ok": true, "user": user }))).into_response()
}

async fn logout(State(w): State<W>, h: HeaderMap) -> Response {
    if let Some(t) = cookie(&h) {
        w.sessions.remove(&t);
    }
    ([(header::SET_COOKIE, "rbird_sid=; Path=/; Max-Age=0".to_string())], axum::Json(json!({ "ok": true }))).into_response()
}

async fn me(State(w): State<W>) -> Response {
    axum::Json(json!({ "user": w.creds.lock().unwrap().user })).into_response()
}

async fn passwd(State(w): State<W>, h: HeaderMap, axum::Json(b): axum::Json<Value>) -> Response {
    let old = b["old"].as_str().unwrap_or("");
    let new = b["new"].as_str().unwrap_or("");
    let mut c = w.creds.lock().unwrap().clone();
    if !crate::auth::verify_password(old, &c.hash) {
        return err(StatusCode::BAD_REQUEST, "Current password is wrong");
    }
    if new.len() < 8 {
        return err(StatusCode::BAD_REQUEST, "New password must have at least 8 characters");
    }
    if let Some(u) = b["user"].as_str().filter(|u| !u.is_empty()) {
        c.user = u.to_string();
    }
    c.hash = match crate::auth::hash_password(new) {
        Ok(h) => h,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if let Err(e) = crate::auth::save(&w.creds_path, &c) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    *w.creds.lock().unwrap() = c;
    // Invalidate all other sessions, keep this one
    let keep = cookie(&h);
    w.sessions.clear();
    let ck = keep.map(|_| {
        let t = w.sessions.create(&w.creds.lock().unwrap().user);
        format!("rbird_sid={t}; Path=/; HttpOnly; SameSite=Strict")
    });
    log::info!("Web UI: credentials changed");
    let mut r = axum::Json(json!({ "ok": true })).into_response();
    if let Some(ck) = ck {
        r.headers_mut().insert(header::SET_COOKIE, ck.parse().unwrap());
    }
    r
}

async fn sampler(w: W) {
    let mut iv = tokio::time::interval(std::time::Duration::from_secs(5));
    loop {
        iv.tick().await;
        let p = {
            let d = w.d.lock().await;
            let c = |n: &str| d.ctx.tables.get(n).map(|t| t.count().1).unwrap_or(0);
            let bgp: Vec<_> = d.protos.iter().filter(|h| h.conf.kind.type_name() == "BGP").collect();
            let up = bgp.iter().filter(|h| h.status.lock().unwrap().state == crate::proto::State::Up).count();
            let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            (ts, c("master4"), c("master6"), up, bgp.len())
        };
        let mut h = w.history.lock().unwrap();
        if h.len() >= 720 {
            h.pop_front();
        }
        h.push_back(p);
    }
}

pub async fn serve(d: Shared, creds: Creds, creds_path: String) {
    let listen = creds.listen.clone();
    let w: W = Arc::new(Web {
        d,
        creds: Mutex::new(creds),
        creds_path,
        sessions: Sessions::default(),
        history: Mutex::new(VecDeque::new()),
    });
    tokio::spawn(sampler(w.clone()));
    let app = Router::new()
        .route("/", get(assets::index))
        .route("/app.css", get(assets::css))
        .route("/app.js", get(assets::js))
        .route("/views.js", get(assets::views))
        .route("/views2.js", get(assets::views2))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/passwd", post(passwd))
        .merge(api::routes())
        .layer(middleware::from_fn_with_state(w.clone(), guard))
        .with_state(w);
    let l = match tokio::net::TcpListener::bind(&listen).await {
        Ok(l) => l,
        Err(e) => {
            log::error!("Web UI: cannot bind {listen}: {e}");
            return;
        }
    };
    log::info!("Web UI listening on http://{listen}/");
    if let Err(e) = axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>()).await {
        log::error!("Web UI stopped: {e}");
    }
}
