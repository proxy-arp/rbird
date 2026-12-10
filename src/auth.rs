//! Web UI credentials (argon2 hashed) and login sessions.

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const DEFAULT_WEB: &str = "127.0.0.1:8179";
pub const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Creds {
    pub user: String,
    pub hash: String,
    #[serde(default = "default_listen")]
    pub listen: String,
}

fn default_listen() -> String {
    DEFAULT_WEB.into()
}

pub fn hash_password(pw: &str) -> Result<String, String> {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let h: PasswordHash = Argon2::default().hash_password_with_salt(pw.as_bytes(), &salt).map_err(|e| e.to_string())?;
    Ok(h.to_string())
}

pub fn verify_password(pw: &str, hash: &str) -> bool {
    Argon2::default().verify_password(pw.as_bytes(), hash).is_ok()
}

pub fn load(path: &str) -> Option<Creds> {
    let s = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&s).ok()
}

pub fn save(path: &str, c: &Creds) -> Result<(), String> {
    let s = serde_json::to_string_pretty(c).map_err(|e| e.to_string())?;
    std::fs::write(path, s).map_err(|e| format!("{path}: {e}"))
}

fn prompt(q: &str) -> String {
    use std::io::Write;
    print!("{q}");
    let _ = std::io::stdout().flush();
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
    s.trim().to_string()
}

/// Interactive setup: asks for user, password and listen address.
pub fn setup(path: &str) -> i32 {
    // Non-interactive: RBIRD_WEB_PASSWORD [+ RBIRD_WEB_USER, RBIRD_WEB_LISTEN]
    if let Ok(pw) = std::env::var("RBIRD_WEB_PASSWORD") {
        if pw.len() < 8 {
            eprintln!("RBIRD_WEB_PASSWORD must have at least 8 characters");
            return 1;
        }
        let user = std::env::var("RBIRD_WEB_USER").unwrap_or_else(|_| "admin".into());
        let listen = std::env::var("RBIRD_WEB_LISTEN").unwrap_or_else(|_| DEFAULT_WEB.into());
        let r = hash_password(&pw).and_then(|hash| save(path, &Creds { user, hash, listen: listen.clone() }));
        return match r {
            Ok(()) => {
                println!("Saved credentials to {path}; web UI at http://{listen}/");
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        };
    }
    println!("=== rbird web UI setup ===");
    let user = loop {
        let u = prompt("Username [admin]: ");
        let u = if u.is_empty() { "admin".to_string() } else { u };
        if u.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c)) {
            break u;
        }
        println!("Only letters, digits, _ - . allowed.");
    };
    let pw = loop {
        let a = rpassword::prompt_password("Password (min 8 chars): ").unwrap_or_default();
        if a.len() < 8 {
            println!("Password too short.");
            continue;
        }
        let b = rpassword::prompt_password("Repeat password: ").unwrap_or_default();
        if a != b {
            println!("Passwords do not match.");
            continue;
        }
        break a;
    };
    let l = prompt(&format!("Web UI listen address [{DEFAULT_WEB}]: "));
    let listen = if l.is_empty() { DEFAULT_WEB.to_string() } else { l };
    let hash = match hash_password(&pw) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("hash error: {e}");
            return 1;
        }
    };
    match save(path, &Creds { user, hash, listen: listen.clone() }) {
        Ok(()) => {
            println!("Saved credentials to {path}");
            println!("Web UI will be available at http://{listen}/");
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

pub struct Sessions {
    map: Mutex<HashMap<String, (String, Instant)>>,
    /// failed login attempts per client ip: (count, last)
    fails: Mutex<HashMap<std::net::IpAddr, (u32, Instant)>>,
}

impl Default for Sessions {
    fn default() -> Self {
        Sessions { map: Mutex::new(HashMap::new()), fails: Mutex::new(HashMap::new()) }
    }
}

impl Sessions {
    pub fn create(&self, user: &str) -> String {
        let mut b = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut b);
        let tok: String = b.iter().map(|x| format!("{x:02x}")).collect();
        let mut m = self.map.lock().unwrap();
        m.retain(|_, v| v.1.elapsed() < SESSION_TTL);
        m.insert(tok.clone(), (user.to_string(), Instant::now()));
        tok
    }
    pub fn check(&self, tok: &str) -> Option<String> {
        let m = self.map.lock().unwrap();
        m.get(tok).filter(|v| v.1.elapsed() < SESSION_TTL).map(|v| v.0.clone())
    }
    pub fn remove(&self, tok: &str) {
        self.map.lock().unwrap().remove(tok);
    }
    pub fn clear(&self) {
        self.map.lock().unwrap().clear();
    }
    /// Brute-force protection: returns seconds to wait if locked out.
    pub fn locked(&self, ip: std::net::IpAddr) -> Option<u64> {
        let f = self.fails.lock().unwrap();
        let (n, t) = f.get(&ip)?;
        if *n < 5 {
            return None;
        }
        let wait = (30u64 << (n - 5).min(6)).min(1800);
        let el = t.elapsed().as_secs();
        if el < wait { Some(wait - el) } else { None }
    }
    pub fn fail(&self, ip: std::net::IpAddr) {
        let mut f = self.fails.lock().unwrap();
        let e = f.entry(ip).or_insert((0, Instant::now()));
        e.0 += 1;
        e.1 = Instant::now();
    }
    pub fn ok(&self, ip: std::net::IpAddr) {
        self.fails.lock().unwrap().remove(&ip);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn hash_roundtrip() {
        let h = super::hash_password("secret123").unwrap();
        assert!(super::verify_password("secret123", &h));
        assert!(!super::verify_password("wrong", &h));
    }
}
