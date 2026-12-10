#![allow(dead_code)]

mod attrs;
mod auth;
mod babel;
mod bfd;
mod mrt;
mod ospf;
mod gr;
mod radv;
mod rip;
mod bgp;
mod cli;
mod conf;
mod daemon;
mod filter;
mod logger;
mod msg;
mod net;
mod os;
mod proto;
mod rib;
mod rpki;
mod util;
mod web;

use std::sync::Arc;

use os::DEFAULT_CTL;

fn usage() -> ! {
    eprintln!(
        "Usage: rbird [-c <config-file>] [-s <control-socket>] [-d] [-D <debug-file>] [-p] [-R] [-f]\n\
         \x20      rbird birdc [-s <control-socket>] [command...]\n\n\
         \x20 -c file   configuration file (default: bird.conf)\n\
         \x20 -s addr   control socket address (default: {DEFAULT_CTL})\n\
         \x20 -d        debug logging to stderr\n\
         \x20 -D file   debug logging to file\n\
         \x20 -p        parse config and exit\n\
         \x20 -R        graceful restart recovery after start\n\
         \x20 -f        run in foreground (always on this platform)\n\
         \x20 -W file   web UI credentials (default: rbird-web.json next to the config);\n\
         \x20           the web UI starts only if the file exists\n\n\
         \x20 rbird web-setup [-c conf] [-W file]   create web UI login (user/password/listen)"
    );
    std::process::exit(2)
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let exe = std::env::args().next().unwrap_or_default();
    let client = exe.contains("birdc") || args.first().is_some_and(|a| a == "birdc");
    if args.first().is_some_and(|a| a == "birdc") {
        args.remove(0);
    }
    let mut conf = "bird.conf".to_string();
    let mut sock: Option<String> = None;
    let mut debug = false;
    let mut dfile: Option<String> = None;
    let mut parse_only = false;
    let mut gr_recovery = false;
    let mut web_file: Option<String> = None;
    let web_setup = args.first().is_some_and(|a| a == "web-setup");
    if web_setup {
        args.remove(0);
    }
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let mut val = || {
            i += 1;
            args.get(i).cloned().unwrap_or_else(|| usage())
        };
        match a {
            "-c" if !client => conf = val(),
            "-s" => sock = Some(val()),
            "-d" if !client => debug = true,
            "-D" if !client => dfile = Some(val()),
            "-p" if !client => parse_only = true,
            "-R" if !client => gr_recovery = true,
            "-W" if !client => web_file = Some(val()),
            "-f" | "-l" if !client => {}
            "-h" | "--help" => usage(),
            _ if client => rest.push(args[i].clone()),
            _ => usage(),
        }
        i += 1;
    }
    if client {
        let cmd = if rest.is_empty() { None } else { Some(rest.join(" ")) };
        std::process::exit(cli::client::run(sock.as_deref().unwrap_or(DEFAULT_CTL), cmd));
    }
    let web_file = web_file.unwrap_or_else(|| {
        let dir = std::path::Path::new(&conf).parent().filter(|p| !p.as_os_str().is_empty());
        dir.map(|d| d.join("rbird-web.json").to_string_lossy().into_owned()).unwrap_or("rbird-web.json".into())
    });
    if web_setup {
        std::process::exit(auth::setup(&web_file));
    }
    let cfg = match daemon::load(&conf) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("rbird: {e}");
            std::process::exit(1);
        }
    };
    if parse_only {
        println!("Configuration OK ({} protocols)", cfg.protocols.len());
        return;
    }
    let mut targets = cfg.logs.clone();
    if let Some(f) = dfile {
        targets.push(conf::LogTarget { dest: f, classes: vec!["all".into()] });
        debug = true;
    }
    if debug && !targets.iter().any(|t| t.dest == "stderr") {
        targets.push(conf::LogTarget { dest: "stderr".into(), classes: vec!["all".into()] });
    }
    logger::init(debug, &targets);
    let ctl = sock.or(cfg.cli_listen.clone()).unwrap_or(DEFAULT_CTL.into());
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    rt.block_on(async move {
        if gr_recovery {
            gr::start_recovery(cfg.graceful_restart_wait.unwrap_or(240));
        }
        let mut dynrx = bgp::dynamic::init();
        let d = Arc::new(tokio::sync::Mutex::new(daemon::Daemon::new(cfg, &conf)));
        tokio::spawn(cli::serve(ctl, d.clone()));
        match auth::load(&web_file) {
            Some(c) => {
                tokio::spawn(web::serve(d.clone(), c, web_file.clone()));
            }
            None => log::info!("Web UI disabled (run `rbird web-setup` to enable)"),
        }
        let dd = d.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
            loop {
                tokio::select! {
                    Some(req) = dynrx.recv() => dd.lock().await.spawn_dynamic(req),
                    _ = tick.tick() => {
                        let mut g = dd.lock().await;
                        g.reap();
                        g.rpki_reload();
                    }
                }
            }
        });
        wait_for_shutdown(d.clone(), conf.clone()).await;
        log::info!("Shutting down");
        d.lock().await.shutdown().await;
    });
}

/// Block until SIGINT/SIGTERM (Ctrl-C on Windows). On Unix, SIGHUP reloads the config
/// like `birdc configure`.
async fn wait_for_shutdown(d: cli::Shared, conf: String) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let (Ok(mut term), Ok(mut hup)) = (signal(SignalKind::terminate()), signal(SignalKind::hangup())) else {
            let _ = tokio::signal::ctrl_c().await;
            return;
        };
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => return,
                _ = term.recv() => return,
                _ = hup.recv() => {
                    log::info!("SIGHUP: reconfiguring from {conf}");
                    match daemon::load(&conf) {
                        Ok(c) => {
                            let _ = d.lock().await.reconfigure(c, false).await;
                        }
                        Err(e) => log::error!("SIGHUP: {e}"),
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (d, conf);
        let _ = tokio::signal::ctrl_c().await;
    }
}
