//! `rbirdc`-style client: interactive or one-shot.

use std::io::{BufRead, BufReader, Read, Write};

trait Stream: Read + Write {
    fn dup(&self) -> std::io::Result<Box<dyn Stream>>;
}
impl Stream for std::net::TcpStream {
    fn dup(&self) -> std::io::Result<Box<dyn Stream>> {
        Ok(Box::new(self.try_clone()?))
    }
}
#[cfg(unix)]
impl Stream for std::os::unix::net::UnixStream {
    fn dup(&self) -> std::io::Result<Box<dyn Stream>> {
        Ok(Box::new(self.try_clone()?))
    }
}

fn open(addr: &str) -> std::io::Result<Box<dyn Stream>> {
    #[cfg(unix)]
    if addr.starts_with('/') {
        return Ok(Box::new(std::os::unix::net::UnixStream::connect(addr)?));
    }
    Ok(Box::new(std::net::TcpStream::connect(addr)?))
}

/// Read one reply. Ok(Some(code)) = final code, Ok(None) = connection closed.
fn read_reply(r: &mut BufReader<Box<dyn Stream>>) -> std::io::Result<Option<u16>> {
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        let l = line.trim_end_matches(['\r', '\n']);
        if let Some(rest) = l.strip_prefix(' ') {
            println!("{rest}");
            continue;
        }
        let code = l.get(..4).and_then(|c| c.parse::<u16>().ok());
        let (Some(code), Some(sep)) = (code, l.get(4..5)) else {
            println!("{l}");
            continue;
        };
        let text = &l[5..];
        if code != 0 || !text.is_empty() {
            println!("{text}");
        }
        if sep == " " {
            return Ok(Some(code));
        }
    }
}

fn is_error(code: u16) -> bool {
    code >= 8000
}

pub fn run(addr: &str, cmd: Option<String>) -> i32 {
    let s = match open(addr) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Unable to connect to server control socket ({addr}): {e}");
            return 1;
        }
    };
    let mut w = match s.dup() {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let mut r = BufReader::new(s);
    let mut greet = String::new();
    let _ = r.read_line(&mut greet);
    if let Some(c) = cmd {
        let _ = writeln!(w, "{c}");
        return match read_reply(&mut r) {
            Ok(Some(c)) if !is_error(c) => 0,
            _ => 1,
        };
    }
    println!("{}", greet.get(5..).unwrap_or("").trim());
    let stdin = std::io::stdin();
    loop {
        print!("rbird> ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        if stdin.lock().read_line(&mut line).unwrap_or(0) == 0 {
            return 0;
        }
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if writeln!(w, "{line}").is_err() {
            return 1;
        }
        match read_reply(&mut r) {
            Ok(Some(_)) => {}
            _ => return 0,
        }
        if line == "quit" || line == "exit" || line == "down" {
            return 0;
        }
    }
}
