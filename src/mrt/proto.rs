//! `protocol mrt`: periodic table dumps to files.

use super::dump_table;
use crate::conf::{MrtConf, ProtoKind};
use crate::filter::{Filter, Funcs, ops_glob};
use crate::proto::{Cmd, Ctx, ProtoEnv, State, next_cmd};
use std::io::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Broken-down local time: (year, month, day, hour, min, sec, weekday 0=Sun, yday 0-based).
fn broken_down(t: SystemTime) -> (i64, u32, u32, u32, u32, u32, u32, u32) {
    let s = t.duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    #[cfg(target_os = "linux")]
    unsafe {
        let tt = s as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        if !libc::localtime_r(&tt, &mut tm).is_null() {
            return (
                tm.tm_year as i64 + 1900,
                tm.tm_mon as u32 + 1,
                tm.tm_mday as u32,
                tm.tm_hour as u32,
                tm.tm_min as u32,
                tm.tm_sec as u32,
                tm.tm_wday as u32,
                tm.tm_yday as u32,
            );
        }
    }
    let days = s.div_euclid(86400);
    let (y, m, d) = crate::util::civil(days);
    let r = s.rem_euclid(86400) as u32;
    let jan1 = days - crate::util::days_from_civil(y, 1, 1);
    (y, m, d, r / 3600, (r / 60) % 60, r % 60, (days + 4).rem_euclid(7) as u32, jan1 as u32)
}

/// Expand a BIRD MRT filename: strftime-style specifiers plus `%N` (table name).
pub fn expand_filename(fmt: &str, table: &str, t: SystemTime) -> String {
    let (y, mo, d, h, mi, s, _wd, yd) = broken_down(t);
    let mut out = String::new();
    let mut it = fmt.chars();
    while let Some(c) = it.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('N') => out.push_str(table),
            Some('Y') => out.push_str(&format!("{y:04}")),
            Some('y') => out.push_str(&format!("{:02}", y.rem_euclid(100))),
            Some('m') => out.push_str(&format!("{mo:02}")),
            Some('d') => out.push_str(&format!("{d:02}")),
            Some('H') => out.push_str(&format!("{h:02}")),
            Some('M') => out.push_str(&format!("{mi:02}")),
            Some('S') => out.push_str(&format!("{s:02}")),
            Some('j') => out.push_str(&format!("{:03}", yd + 1)),
            Some('F') => out.push_str(&format!("{y:04}-{mo:02}-{d:02}")),
            Some('T') => out.push_str(&format!("{h:02}:{mi:02}:{s:02}")),
            Some('s') => out.push_str(&t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0).to_string()),
            Some('%') => out.push('%'),
            Some(o) => {
                out.push('%');
                out.push(o);
            }
            None => out.push('%'),
        }
    }
    out
}

/// Dump every table matching `pattern` to files named by `filename`.
/// Returns one summary line per table.
pub fn dump_tables(ctx: &Ctx, pattern: &str, filename: &str, filter: &Filter, funcs: &Funcs, always_add_path: bool) -> Result<Vec<String>, String> {
    let mut names: Vec<&String> = ctx.tables.keys().filter(|n| *n == pattern || ops_glob(pattern, n)).collect();
    names.sort();
    if names.is_empty() {
        return Err(format!("No tables match '{pattern}'"));
    }
    let now = SystemTime::now();
    let mut lines = Vec::new();
    for n in names {
        let d = dump_table(&ctx.tables[n], n, ctx.router_id, filter, funcs, always_add_path);
        let path = expand_filename(filename, n, now);
        let res = std::fs::OpenOptions::new().create(true).append(true).open(&path).and_then(|mut f| f.write_all(&d.data));
        match res {
            Ok(()) => lines.push(format!("Table {n}: {} nets, {} routes dumped to {path}", d.nets, d.routes)),
            Err(e) => return Err(format!("Cannot write {path}: {e}")),
        }
    }
    Ok(lines)
}

fn conf_of(env: &ProtoEnv) -> MrtConf {
    match &env.conf.kind {
        ProtoKind::Mrt(c) => (**c).clone(),
        _ => unreachable!(),
    }
}

pub async fn run(mut env: ProtoEnv) {
    let c = conf_of(&env);
    let mut enabled = !env.conf.disabled;
    loop {
        if !enabled {
            env.set_state(State::Down, "");
            match next_cmd(&mut env.cmd).await {
                Cmd::Enable | Cmd::Restart => enabled = true,
                Cmd::Shutdown => return,
                _ => {}
            }
            continue;
        }
        env.set_state(State::Up, "");
        let period = Duration::from_secs(c.period.max(1) as u64);
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        let stop = loop {
            tokio::select! {
                _ = tick.tick(), if c.period > 0 && !c.filename.is_empty() => {
                    match dump_tables(&env.ctx, &c.table, &c.filename, &c.filter, &env.ctx.funcs, c.always_add_path) {
                        Ok(l) => {
                            for s in &l {
                                log::debug!("{}: {s}", env.conf.name);
                            }
                            env.status.lock().unwrap().details = l;
                        }
                        Err(e) => {
                            log::error!("{}: {e}", env.conf.name);
                            env.status.lock().unwrap().last_error = Some(e);
                        }
                    }
                }
                cmd = next_cmd(&mut env.cmd) => match cmd {
                    Cmd::Reload(..) => {}
                    other => break other,
                },
            }
        };
        match stop {
            Cmd::Disable => enabled = false,
            Cmd::Shutdown => return,
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::expand_filename;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn filename_specifiers() {
        let t = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert_eq!(expand_filename("/tmp/%N-%s.mrt", "master4", t), "/tmp/master4-1700000000.mrt");
        assert_eq!(expand_filename("100%% %q", "t", t), "100% %q");
        assert_eq!(expand_filename("%Y", "t", t).len(), 4);
    }
}
