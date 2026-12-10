#![allow(dead_code)]

mod attrs;
mod auth;
mod bgp;
mod cli;
mod conf;
mod daemon;
mod filter;
mod logger;
mod msg;
mod net;
mod proto;
mod rib;
mod util;

use std::sync::Arc;

const DEFAULT_CTL: &str = "127.0.0.1:3179";

fn usage() -> ! {
    eprintln!(
        "Usage: rbird [-c <config-file>] [-s <control-socket>] [-d] [-D <debug-file>] [-p] [-f]\n\
         \x20      rbird birdc [-s <control-socket>] [command...]\n\n\
         \x20 -c file   configuration file (default: bird.conf)\n\
         \x20 -s addr   control socket address (default: {DEFAULT_CTL})\n\
         \x20 -d        debug logging to stderr\n\
         \x20 -D file   debug logging to file\n\
         \x20 -p        parse config and exit\n\
         \x20 -f        run in foreground (always on this platform)"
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
        let mut dynrx = bgp::dynamic::init();
        let d = Arc::new(tokio::sync::Mutex::new(daemon::Daemon::new(cfg, &conf)));
        tokio::spawn(cli::serve(ctl, d.clone()));
        let dd = d.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
            loop {
                tokio::select! {
                    Some(req) = dynrx.recv() => dd.lock().await.spawn_dynamic(req),
                    _ = tick.tick() => dd.lock().await.reap(),
                }
            }
        });
        let _ = tokio::signal::ctrl_c().await;
        log::info!("Shutting down");
        d.lock().await.shutdown().await;
    });
}
