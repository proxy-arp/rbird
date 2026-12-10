//! `rbirdc`-style client: interactive or one-shot.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;

fn read_reply(r: &mut BufReader<TcpStream>) -> std::io::Result<bool> {
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line)? == 0 {
            return Ok(false);
        }
        let l = line.trim_end_matches(['\r', '\n']);
        if l.len() < 5 {
            println!("{l}");
            continue;
        }
        let (code, sep, text) = (&l[..4], &l[4..5], &l[5..]);
        if code != "0000" {
            println!("{text}");
        }
        if sep == " " {
            return Ok(true);
        }
    }
}

pub fn run(addr: &str, cmd: Option<String>) -> i32 {
    let s = match TcpStream::connect(addr) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Unable to connect to server control socket ({addr}): {e}");
            return 1;
        }
    };
    let mut w = s.try_clone().expect("clone socket");
    let mut r = BufReader::new(s);
    let mut greet = String::new();
    let _ = r.read_line(&mut greet);
    if let Some(c) = cmd {
        let _ = writeln!(w, "{c}");
        return match read_reply(&mut r) {
            Ok(_) => 0,
            Err(_) => 1,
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
