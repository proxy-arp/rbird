//! Control socket server (birdc-style line protocol over a UNIX socket or TCP).
//!
//! Reply lines: "CODE-text" for continuation, "CODE text" for the final line.

pub mod client;
pub mod show;

use crate::daemon::Daemon;
use crate::proto::Cmd;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

pub type Shared = Arc<Mutex<Daemon>>;

/// A control-socket reply in BIRD framing: every line carries a 4-digit code; a run of
/// lines with the same code is sent as "CODE-first" then " next"; the reply ends with
/// "CODE text" (final) or "0000 ".
pub struct Reply {
    pub lines: Vec<String>,
    pub codes: Vec<u16>,
    /// Final line (code, text); None = "0000"
    pub fin: Option<(u16, String)>,
    /// Error code (8xxx/9xxx) or 0
    pub code: u16,
    pub quit: bool,
}

impl Reply {
    /// Lines with BIRD's generic code 1000 (use `with` for specific codes).
    pub fn ok(lines: Vec<String>) -> Reply {
        Reply::with(1000, lines)
    }
    pub fn with(code: u16, lines: Vec<String>) -> Reply {
        Reply { codes: vec![code; lines.len()], lines, fin: None, code: 0, quit: false }
    }
    /// Reply that is just a final line, e.g. `Reply::done(3, "Reconfigured")`.
    pub fn done(code: u16, text: impl Into<String>) -> Reply {
        Reply::with(0, vec![]).end(code, text)
    }
    pub fn err(code: u16, m: impl Into<String>) -> Reply {
        let mut r = Reply::done(code, m);
        r.code = code;
        r
    }
    pub fn push(&mut self, code: u16, line: impl Into<String>) {
        self.codes.push(code);
        self.lines.push(line.into());
    }
    pub fn end(mut self, code: u16, text: impl Into<String>) -> Reply {
        self.fin = Some((code, text.into()));
        self
    }
    pub fn quit(mut self) -> Reply {
        self.quit = true;
        self
    }
    /// All text lines including the final one (for the web UI).
    pub fn text(&self) -> Vec<String> {
        let mut v = self.lines.clone();
        if let Some((_, t)) = &self.fin {
            v.push(t.clone());
        }
        v
    }
    pub fn encode(&self) -> String {
        let mut s = String::new();
        let mut prev = None;
        for (l, c) in self.lines.iter().zip(&self.codes) {
            if prev == Some(*c) {
                s.push_str(&format!(" {l}
"));
            } else {
                s.push_str(&format!("{c:04}-{l}
"));
            }
            prev = Some(*c);
        }
        match &self.fin {
            Some((c, t)) => s.push_str(&format!("{c:04} {t}
")),
            None => s.push_str("0000 
"),
        }
        s
    }
}

/// Serve one control connection (any byte stream).
async fn conn<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static>(s: S, d: Shared) {
    let (r, mut w) = tokio::io::split(s);
    let mut lines = BufReader::new(r).lines();
    let _ = w.write_all(format!("0001 rbird {} ready.
", env!("CARGO_PKG_VERSION")).as_bytes()).await;
    while let Ok(Some(line)) = lines.next_line().await {
        let rep = handle(&d, line.trim()).await;
        if w.write_all(rep.encode().as_bytes()).await.is_err() || rep.quit {
            break;
        }
    }
}

/// Control socket: a path (UNIX socket, Unix only) or host:port (TCP).
pub async fn serve(addr: String, d: Shared) {
    #[cfg(unix)]
    if addr.starts_with('/') {
        let _ = std::fs::remove_file(&addr);
        let l = match tokio::net::UnixListener::bind(&addr) {
            Ok(l) => l,
            Err(e) => {
                log::error!("Cannot create control socket {addr}: {e}");
                return;
            }
        };
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&addr, std::fs::Permissions::from_mode(0o660));
        }
        log::info!("Control socket listening on {addr}");
        loop {
            if let Ok((s, _)) = l.accept().await {
                tokio::spawn(conn(s, d.clone()));
            }
        }
    }
    let l = match TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            log::error!("Cannot bind control socket {addr}: {e}");
            return;
        }
    };
    log::info!("Control socket listening on {addr}");
    loop {
        let Ok((s, _)) = l.accept().await else { continue };
        tokio::spawn(conn(s, d.clone()));
    }
}

fn words(s: &str) -> Vec<String> {
    let mut v = Vec::new();
    let mut cur = String::new();
    let mut q = false;
    for c in s.chars() {
        match c {
            '"' => q = !q,
            c if c.is_whitespace() && !q => {
                if !cur.is_empty() {
                    v.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        v.push(cur);
    }
    v
}

/// Accept unambiguous abbreviations like BIRD (`sh ro` = `show route`).
fn is(w: Option<&String>, full: &str) -> bool {
    w.is_some_and(|w| !w.is_empty() && full.starts_with(w.as_str()))
}

pub async fn handle(d: &Shared, line: &str) -> Reply {
    let w = words(line);
    if w.is_empty() {
        return Reply::with(0, vec![]);
    }
    let a = |i: usize| w.get(i);
    if is(a(0), "show") {
        let dm = d.lock().await;
        return if is(a(1), "status") {
            show::status(&dm)
        } else if is(a(1), "protocols") {
            let all = a(2).is_some_and(|x| x == "all");
            let pat = w.get(if all { 3 } else { 2 }).cloned().unwrap_or("all".into());
            show::protocols(&dm, &pat, all)
        } else if is(a(1), "route") {
            show::route(&dm, line, &w[2..])
        } else if is(a(1), "symbols") {
            show::symbols(&dm)
        } else if is(a(1), "interfaces") {
            show::interfaces(&dm)
        } else if is(a(1), "ospf") {
            show::ospf(&w[2..])
        } else if is(a(1), "bfd") {
            show::bfd()
        } else if is(a(1), "memory") {
            show::memory(&dm)
        } else {
            Reply::err(9001, "syntax error, unexpected show argument")
        };
    }
    if is(a(0), "mrt") {
        if !is(a(1), "dump") {
            return Reply::err(9001, "syntax error, unexpected mrt argument");
        }
        let dm = d.lock().await;
        return show::mrt_dump(&dm, line, &w[2..]);
    }
    let target = || w.get(1).cloned().unwrap_or_default();
    let simple = |cmd: Cmd, code: u16, verb: &'static str| async move {
        let dm = d.lock().await;
        let t = target();
        if t.is_empty() {
            return Reply::err(9001, "syntax error, protocol name expected");
        }
        let names = dm.send(&t, cmd);
        if names.is_empty() {
            return Reply::err(8003, "No protocols match");
        }
        Reply::with(code, names.into_iter().map(|n| format!("{n}: {verb}")).collect())
    };
    if is(a(0), "enable") {
        return simple(Cmd::Enable, 12, "enabled").await;
    }
    if is(a(0), "disable") {
        return simple(Cmd::Disable, 10, "disabled").await;
    }
    if is(a(0), "restart") {
        return simple(Cmd::Restart, 6, "restarted").await;
    }
    if is(a(0), "reload") {
        let (imp, exp, idx) = match a(1).map(|s| s.as_str()) {
            Some("in") => (true, false, 2),
            Some("out") => (false, true, 2),
            _ => (true, true, 1),
        };
        let dm = d.lock().await;
        let t = w.get(idx).cloned().unwrap_or_default();
        let names = dm.send(&t, Cmd::Reload(imp, exp));
        if names.is_empty() {
            return Reply::err(8003, "No protocols match");
        }
        return Reply::with(15, names.into_iter().map(|n| format!("{n}: reloading")).collect());
    }
    if is(a(0), "configure") {
        let soft = is(a(1), "soft");
        let check = is(a(1), "check");
        let mut dm = d.lock().await;
        let path = w.iter().skip(1).find(|x| !matches!(x.as_str(), "soft" | "check")).cloned()
            .unwrap_or_else(|| dm.config_path.clone());
        let cfg = match crate::daemon::load(&path) {
            Ok(c) => c,
            Err(e) => return Reply::err(8002, e),
        };
        let reading = Reply::with(2, vec![format!("Reading configuration from {path}")]);
        if check {
            return reading.end(20, "Configuration OK");
        }
        log::info!("Reconfiguring from {path}");
        return match dm.reconfigure(cfg, soft).await {
            Ok(m) => {
                let mut r = reading;
                for l in m.lines() {
                    r.push(2, l);
                }
                r.end(3, "Reconfigured")
            }
            Err(e) => Reply::err(8002, e),
        };
    }
    if is(a(0), "eval") {
        let dm = d.lock().await;
        return show::eval(&dm, line.split_once(' ').map(|x| x.1).unwrap_or(""));
    }
    if is(a(0), "graceful") {
        if !is(a(1), "restart") {
            return Reply::err(9001, "syntax error, unexpected graceful argument");
        }
        crate::gr::set_stopping();
        let mut dm = d.lock().await;
        dm.shutdown().await;
        tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            std::process::exit(0);
        });
        return Reply::done(25, "Graceful restart requested").quit();
    }
    if is(a(0), "down") {
        let mut dm = d.lock().await;
        dm.shutdown().await;
        tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            std::process::exit(0);
        });
        return Reply::done(8, "Shutdown requested").quit();
    }
    if is(a(0), "quit") || is(a(0), "exit") {
        return Reply::with(0, vec![]).quit();
    }
    if is(a(0), "help") || line == "?" {
        return Reply::ok(
            [
                "show status | protocols [all] [name] | route [all] [for X] [table T] [protocol P] [where E] [count] | symbols | memory",
                "enable|disable|restart <name|all|pattern>",
                "reload [in|out] <name|all>",
                "configure [soft|check] [\"file\"]",
                "eval <expr>",
                "down | quit",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        );
    }
    Reply::err(9001, format!("syntax error, unknown command '{}'", w[0]))
}
