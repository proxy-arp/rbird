//! Small helpers (time formatting without extra crates).

use std::time::{SystemTime, UNIX_EPOCH};

/// Convert days since epoch to (y, m, d) — Howard Hinnant's algorithm.
pub fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Days since epoch for (y, m, d) — inverse of `civil`.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Format as "YYYY-MM-DD HH:MM:SS" (UTC).
pub fn fmt_time(t: SystemTime) -> String {
    let s = t.duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let (y, m, d) = civil(s.div_euclid(86400));
    let r = s.rem_euclid(86400);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", r / 3600, (r / 60) % 60, r % 60)
}

/// Short form like BIRD's protocol "since": "HH:MM:SS" today, otherwise date.
pub fn fmt_since(t: SystemTime) -> String {
    let full = fmt_time(t);
    let today = fmt_time(SystemTime::now());
    if full[..10] == today[..10] { full[11..].to_string() } else { full[..10].to_string() }
}

pub fn now_str() -> String {
    fmt_time(SystemTime::now())
}

#[cfg(test)]
mod tests {
    #[test]
    fn epoch() {
        assert_eq!(super::fmt_time(std::time::UNIX_EPOCH), "1970-01-01 00:00:00");
        let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        assert_eq!(super::fmt_time(t), "2023-11-14 22:13:20");
    }
}
