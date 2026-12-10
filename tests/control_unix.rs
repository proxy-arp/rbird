#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Fixture(std::path::PathBuf, Option<Child>);
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(child) = &mut self.1 {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn unix_control_uses_bird_340_status_framing() {
    let root = std::env::temp_dir().join(format!("rb-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let mut fixture = Fixture(root, None);
    let config = fixture.0.join("bird.conf");
    let socket = fixture.0.join("bird.ctl");
    std::fs::write(&config, "router id 192.0.2.42;\nprotocol device {}\n").unwrap();
    let bin = env!("CARGO_BIN_EXE_rbird");
    fixture.1 = Some(
        Command::new(bin)
            .arg("-f")
            .arg("-c")
            .arg(&config)
            .arg("-s")
            .arg(&socket)
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut stream = loop {
        match UnixStream::connect(&socket) {
            Ok(stream) => break stream,
            Err(e) if Instant::now() >= deadline => {
                panic!("Unix control socket did not start: {e}")
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.starts_with("0001 rbird "), "{line:?}");
    stream.write_all(b"show status\n").unwrap();
    for expected in [
        "1000-rbird ",
        "1011-Router ID is 192.0.2.42",
        " Hostname is ",
        " Current server time is ",
        " Last reboot on ",
        " Last reconfiguration on ",
        "0013 Daemon is up and running",
    ] {
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert!(
            line.starts_with(expected),
            "expected {expected:?}, got {line:?}"
        );
    }
    let out = Command::new(bin)
        .args(["birdc", "-s"])
        .arg(&socket)
        .args(["show", "status"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out);
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("Router ID is 192.0.2.42")
    );
}
