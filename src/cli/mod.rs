//! Control socket server (birdc-compatible-ish line protocol over TCP).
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

pub struct Reply {
    pub lines: Vec<String>,
    pub code: u16,
    pub quit: bool,
}

impl Reply {
    pub fn ok(lines: Vec<String>) -> Reply {
        Reply {
            lines,
            code: 0,
            quit: false,
        }
    }
    pub fn err(code: u16, m: impl Into<String>) -> Reply {
        Reply {
            lines: vec![m.into()],
            code,
            quit: false,
        }
    }
    pub fn encode(&self) -> String {
        let mut s = String::new();
        let code = if self.code == 0 { 1000 } else { self.code };
        let n = self.lines.len();
        for (i, l) in self.lines.iter().enumerate() {
            if self.code != 0 && i + 1 == n {
                s.push_str(&format!("{code:04} {l}\n"));
            } else {
                s.push_str(&format!("{code:04}-{l}\n"));
            }
        }
        if self.code == 0 || n == 0 {
            s.push_str("0000 \n");
        }
        s
    }
}

pub(super) fn is_unix_address(addr: &str) -> bool {
    cfg!(unix) && (addr.contains('/') || !addr.contains(':'))
}

pub async fn serve(addr: String, d: Shared) {
    let result = serve_listener(&addr, d).await;
    if let Err(e) = result {
        log::error!("Control socket {addr}: {e}");
    }
}

async fn serve_listener(addr: &str, d: Shared) -> std::io::Result<()> {
    #[cfg(unix)]
    if is_unix_address(addr) {
        let listener = tokio::net::UnixListener::bind(addr)?;
        struct Cleanup<'a>(&'a str);
        impl Drop for Cleanup<'_> {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(self.0);
            }
        }
        let _cleanup = Cleanup(addr);
        log::info!("Control socket listening on {addr}");
        loop {
            let (s, _) = listener.accept().await?;
            tokio::spawn(serve_client(s, d.clone(), true));
        }
    }
    let listener = TcpListener::bind(addr).await?;
    log::info!("Control socket listening on {addr}");
    loop {
        let (s, _) = listener.accept().await?;
        tokio::spawn(serve_client(s, d.clone(), false));
    }
}

async fn serve_client(
    s: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    d: Shared,
    bird_framing: bool,
) {
    let (r, mut w) = tokio::io::split(s);
    let mut lines = BufReader::new(r).lines();
    let greet = format!("0001 rbird {} ready.\n", env!("CARGO_PKG_VERSION"));
    if w.write_all(greet.as_bytes()).await.is_err() {
        return;
    }
    while let Ok(Some(line)) = lines.next_line().await {
        let line = line.trim();
        let rep = handle(&d, line).await;
        let args = words(line);
        let status = bird_framing && is(args.first(), "show") && is(args.get(1), "status");
        let output = if status && rep.code == 0 && rep.lines.len() == 7 {
            format!(
                "1000-{}\n1011-{}\n {}\n {}\n {}\n {}\n0013 {}\n",
                rep.lines[0],
                rep.lines[1],
                rep.lines[2],
                rep.lines[3],
                rep.lines[4],
                rep.lines[5],
                rep.lines[6]
            )
        } else {
            rep.encode()
        };
        if w.write_all(output.as_bytes()).await.is_err() || rep.quit {
            break;
        }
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
        return Reply::ok(vec![]);
    }
    let a = |i: usize| w.get(i);
    if is(a(0), "show") {
        let dm = d.lock().await;
        return if is(a(1), "status") {
            show::status(&dm)
        } else if is(a(1), "protocols") {
            let all = a(2).is_some_and(|x| x == "all");
            let pat = w
                .get(if all { 3 } else { 2 })
                .cloned()
                .unwrap_or("all".into());
            show::protocols(&dm, &pat, all)
        } else if is(a(1), "route") {
            show::route(&dm, line, &w[2..])
        } else if is(a(1), "symbols") {
            show::symbols(&dm)
        } else if is(a(1), "interfaces") {
            Reply::ok(vec![
                "Interface listing not available on this platform".into(),
            ])
        } else if is(a(1), "memory") {
            show::memory(&dm)
        } else {
            Reply::err(9001, "syntax error, unexpected show argument")
        };
    }
    let target = || w.get(1).cloned().unwrap_or_default();
    let simple = |cmd: Cmd, verb: &'static str| async move {
        let dm = d.lock().await;
        let t = target();
        if t.is_empty() {
            return Reply::err(9001, "syntax error, protocol name expected");
        }
        let names = dm.send(&t, cmd);
        if names.is_empty() {
            return Reply::err(8003, "No protocols match");
        }
        Reply::ok(names.into_iter().map(|n| format!("{n}: {verb}")).collect())
    };
    if is(a(0), "enable") {
        return simple(Cmd::Enable, "enabled").await;
    }
    if is(a(0), "disable") {
        return simple(Cmd::Disable, "disabled").await;
    }
    if is(a(0), "restart") {
        return simple(Cmd::Restart, "restarted").await;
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
        return Reply::ok(
            names
                .into_iter()
                .map(|n| format!("{n}: reloading"))
                .collect(),
        );
    }
    if is(a(0), "configure") {
        let soft = is(a(1), "soft");
        let check = is(a(1), "check");
        let mut dm = d.lock().await;
        let path = w
            .iter()
            .skip(1)
            .find(|x| !matches!(x.as_str(), "soft" | "check"))
            .cloned()
            .unwrap_or_else(|| dm.config_path.clone());
        let cfg = match crate::daemon::load(&path) {
            Ok(c) => c,
            Err(e) => return Reply::err(8002, e),
        };
        if check {
            return Reply::ok(vec!["Configuration OK".into()]);
        }
        log::info!("Reconfiguring from {path}");
        return match dm.reconfigure(cfg, soft).await {
            Ok(m) => {
                let mut l: Vec<String> = m.lines().map(String::from).collect();
                l.push("Reconfigured".into());
                Reply::ok(l)
            }
            Err(e) => Reply::err(8002, e),
        };
    }
    if is(a(0), "eval") {
        let dm = d.lock().await;
        return show::eval(&dm, line.split_once(' ').map(|x| x.1).unwrap_or(""));
    }
    if is(a(0), "down") {
        let mut dm = d.lock().await;
        dm.shutdown().await;
        tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            std::process::exit(0);
        });
        return Reply {
            lines: vec!["Shutdown requested".into()],
            code: 0,
            quit: true,
        };
    }
    if is(a(0), "quit") || is(a(0), "exit") {
        return Reply {
            lines: vec![],
            code: 0,
            quit: true,
        };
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
