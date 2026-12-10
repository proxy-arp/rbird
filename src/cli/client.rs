//! `rbirdc`-style client: interactive or one-shot.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;

fn read_reply(r: &mut impl BufRead) -> std::io::Result<bool> {
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line)? == 0 {
            return Ok(false);
        }
        let l = line.trim_end_matches(['\r', '\n']);
        if let Some(text) = l.strip_prefix(' ') {
            println!("{text}");
            continue;
        }
        let b = l.as_bytes();
        if b.len() < 5 || !b[..4].iter().all(u8::is_ascii_digit) || !matches!(b[4], b' ' | b'-') {
            println!("{l}");
            continue;
        }
        if &b[..4] != b"0000" {
            println!("{}", &l[5..]);
        }
        if b[4] == b' ' {
            return Ok(b[0] < b'8');
        }
    }
}

pub fn run(addr: &str, cmd: Option<String>) -> i32 {
    #[cfg(unix)]
    if super::is_unix_address(addr) {
        return connect(
            addr,
            std::os::unix::net::UnixStream::connect(addr).and_then(|s| Ok((s.try_clone()?, s))),
            cmd,
        );
    }
    connect(
        addr,
        TcpStream::connect(addr).and_then(|s| Ok((s.try_clone()?, s))),
        cmd,
    )
}

fn connect<R: std::io::Read, W: Write>(
    addr: &str,
    connection: std::io::Result<(R, W)>,
    cmd: Option<String>,
) -> i32 {
    let (s, mut w) = match connection {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Unable to connect to server control socket ({addr}): {e}");
            return 1;
        }
    };
    let mut r = BufReader::new(s);
    let mut greet = String::new();
    if !matches!(r.read_line(&mut greet), Ok(n) if n > 0) {
        return 1;
    }
    if let Some(c) = cmd {
        if writeln!(w, "{c}").is_err() {
            return 1;
        }
        return if matches!(read_reply(&mut r), Ok(true)) {
            0
        } else {
            1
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
            Ok(true) => {}
            _ => return 0,
        }
        if line == "quit" || line == "exit" || line == "down" {
            return 0;
        }
    }
}
