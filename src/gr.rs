//! Graceful restart of rbird itself (RFC 4724 restarting speaker), as in BIRD:
//! `birdc graceful restart` stops without NOTIFICATIONs and keeps kernel routes;
//! `rbird -R` starts in recovery: BGP sends Restart State / Forwarding bits and defers
//! its initial export, and the kernel keeps old routes, until every GR channel saw
//! End-of-RIB or `graceful restart wait` expires.

use crate::net::Afi;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::watch;

static STOPPING: AtomicBool = AtomicBool::new(false);

struct Recovery {
    waiting: HashSet<(String, Afi)>,
    deadline: Instant,
    tx: watch::Sender<bool>,
}

fn rec() -> &'static Mutex<Option<Recovery>> {
    static R: OnceLock<Mutex<Option<Recovery>>> = OnceLock::new();
    R.get_or_init(|| Mutex::new(None))
}

fn done_rx() -> &'static watch::Receiver<bool> {
    static D: OnceLock<watch::Receiver<bool>> = OnceLock::new();
    D.get_or_init(|| {
        let (tx, rx) = watch::channel(true);
        *rec().lock().unwrap() = Some(Recovery { waiting: HashSet::new(), deadline: Instant::now(), tx });
        rx
    })
}

/// Begin recovery (`-R`). Must be called before protocols start.
pub fn start_recovery(wait: u32) {
    let rx = done_rx();
    let _ = rx;
    let mut g = rec().lock().unwrap();
    let r = g.as_mut().unwrap();
    r.deadline = Instant::now() + Duration::from_secs(wait as u64);
    let _ = r.tx.send(false);
    log::info!("Graceful restart recovery started, waiting up to {wait} s");
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(wait as u64)).await;
        finish("graceful restart wait expired");
    });
}

fn finish(why: &str) {
    let mut g = rec().lock().unwrap();
    if let Some(r) = g.as_mut()
        && !*r.tx.borrow()
    {
        r.waiting.clear();
        let _ = r.tx.send(true);
        log::info!("Graceful restart recovery done ({why})");
    }
}

pub fn recovering() -> bool {
    !*done_rx().borrow()
}

/// Resolves when recovery is over (immediately if not recovering).
pub async fn done() {
    let mut rx = done_rx().clone();
    let _ = rx.wait_for(|d| *d).await;
}

/// A GR channel that must signal readiness before recovery can end.
pub fn wait_for(proto: &str, afi: Afi) {
    if recovering()
        && let Some(r) = rec().lock().unwrap().as_mut()
    {
        r.waiting.insert((proto.to_string(), afi));
    }
}

/// Channel is ready (End-of-RIB received, peer not GR capable, or protocol gone).
pub fn ready(proto: &str, afi: Option<Afi>) {
    let empty = {
        let mut g = rec().lock().unwrap();
        let Some(r) = g.as_mut() else { return };
        r.waiting.retain(|(p, a)| !(p == proto && afi.is_none_or(|x| x == *a)));
        r.waiting.is_empty()
    };
    if empty && recovering() {
        finish("all channels ready");
    }
}

/// Lines for `show status`.
pub fn status() -> Option<Vec<String>> {
    if !recovering() {
        return None;
    }
    let g = rec().lock().unwrap();
    let r = g.as_ref()?;
    let mut w: Vec<String> = r.waiting.iter().map(|(p, a)| format!("  {p} {}", if *a == Afi::Ipv4 { "ipv4" } else { "ipv6" })).collect();
    w.sort();
    let left = r.deadline.saturating_duration_since(Instant::now()).as_secs();
    let mut v = vec![format!("Graceful restart recovery in progress, {left} s left; waiting for {} channels", w.len())];
    v.extend(w);
    Some(v)
}

/// `graceful restart` command: following shutdown keeps state for peers / kernel.
pub fn set_stopping() {
    STOPPING.store(true, Ordering::SeqCst);
}

pub fn stopping() -> bool {
    STOPPING.load(Ordering::SeqCst)
}
