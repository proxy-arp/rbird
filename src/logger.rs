//! Minimal logger compatible with BIRD's `log` targets (stderr / file).

use std::fs::OpenOptions;
use std::io::Write;
use std::collections::VecDeque;
use std::sync::Mutex;

const RING_MAX: usize = 2000;
static RING: Mutex<VecDeque<(u64, String)>> = Mutex::new(VecDeque::new());
static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Log lines with sequence number greater than `after` (for live tailing).
pub fn recent(after: u64, max: usize) -> Vec<(u64, String)> {
    let r = RING.lock().unwrap();
    let v: Vec<(u64, String)> = r.iter().filter(|x| x.0 > after).cloned().collect();
    let skip = v.len().saturating_sub(max);
    v.into_iter().skip(skip).collect()
}

fn ring_push(line: &str) {
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    let mut r = RING.lock().unwrap();
    if r.len() >= RING_MAX {
        r.pop_front();
    }
    r.push_back((n, line.trim_end().to_string()));
}

struct Logger {
    level: log::LevelFilter,
    files: Mutex<Vec<std::fs::File>>,
    stderr: bool,
}

impl log::Log for Logger {
    fn enabled(&self, m: &log::Metadata) -> bool {
        m.level() <= self.level && !m.target().starts_with("mio") && !m.target().starts_with("tokio")
    }
    fn log(&self, r: &log::Record) {
        if !self.enabled(r.metadata()) {
            return;
        }
        let lvl = match r.level() {
            log::Level::Error => "<ERR>",
            log::Level::Warn => "<WARN>",
            log::Level::Info => "<INFO>",
            log::Level::Debug | log::Level::Trace => "<DBG>",
        };
        let line = format!("{} {lvl} {}\n", crate::util::now_str(), r.args());
        ring_push(&line);
        if self.stderr {
            let _ = std::io::stderr().write_all(line.as_bytes());
        }
        for f in self.files.lock().unwrap().iter_mut() {
            let _ = f.write_all(line.as_bytes());
        }
    }
    fn flush(&self) {}
}

pub fn init(debug: bool, targets: &[crate::conf::LogTarget]) {
    let mut files = Vec::new();
    let mut stderr = targets.is_empty();
    for t in targets {
        match t.dest.as_str() {
            "stderr" => stderr = true,
            "syslog" => stderr = true,
            path => match OpenOptions::new().create(true).append(true).open(path) {
                Ok(f) => files.push(f),
                Err(e) => eprintln!("Cannot open log file {path}: {e}"),
            },
        }
    }
    let level = if debug { log::LevelFilter::Debug } else { log::LevelFilter::Info };
    let _ = log::set_boxed_logger(Box::new(Logger { level, files: Mutex::new(files), stderr }));
    log::set_max_level(level);
}
