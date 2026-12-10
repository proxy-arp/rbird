//! Operating-system integration. Linux gets the full implementation (netlink, TCP-MD5,
//! TTL security, UNIX control socket); other systems get explicit "unsupported" errors.

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "linux")]
pub mod netlink;

pub mod kroute;
pub mod sock;

use std::io;
use std::net::IpAddr;

/// Default control socket (BIRD uses /run/bird/bird.ctl).
#[cfg(unix)]
pub const DEFAULT_CTL: &str = "/run/rbird.ctl";
#[cfg(not(unix))]
pub const DEFAULT_CTL: &str = "127.0.0.1:3179";

/// Raw socket handle type for socket option helpers.
#[cfg(unix)]
pub type RawSock = std::os::fd::RawFd;
#[cfg(windows)]
pub type RawSock = std::os::windows::io::RawSocket;

#[cfg(unix)]
pub fn raw<T: std::os::fd::AsRawFd>(s: &T) -> RawSock {
    s.as_raw_fd()
}
#[cfg(windows)]
pub fn raw<T: std::os::windows::io::AsRawSocket>(s: &T) -> RawSock {
    s.as_raw_socket()
}

fn unsupported(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, format!("{what} is not supported on this operating system"))
}

/// Install (or remove, with `key == None`) a TCP-MD5 (RFC 2385) key for `peer` on a socket.
pub fn set_md5(sock: RawSock, peer: IpAddr, key: Option<&str>) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return linux::set_md5(sock, peer, key);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (sock, peer);
        if key.is_some() { Err(unsupported("TCP-MD5")) } else { Ok(()) }
    }
}

/// Outgoing TTL / hop limit.
pub fn set_ttl(sock: RawSock, v6: bool, ttl: u8) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return linux::set_ttl(sock, v6, ttl);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (sock, v6, ttl);
        Err(unsupported("setting TTL"))
    }
}

/// Minimum accepted TTL (GTSM, RFC 5082).
pub fn set_min_ttl(sock: RawSock, v6: bool, ttl: u8) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    return linux::set_min_ttl(sock, v6, ttl);
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (sock, v6, ttl);
        Err(unsupported("TTL security"))
    }
}

/// Is TCP-MD5 available here (used for config warnings)?
pub const HAS_MD5: bool = cfg!(target_os = "linux");
