//! Linux socket options: TCP_MD5SIG, IP_TTL / IPV6_UNICAST_HOPS, IP_MINTTL / IPV6_MINHOPCOUNT.

use super::RawSock;
use std::io;
use std::net::IpAddr;

fn setopt<T>(fd: RawSock, level: i32, name: i32, v: &T) -> io::Result<()> {
    let r = unsafe {
        libc::setsockopt(fd, level, name, v as *const T as *const libc::c_void, std::mem::size_of::<T>() as libc::socklen_t)
    };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// struct tcp_md5sig from <linux/tcp.h>
#[repr(C)]
struct TcpMd5Sig {
    addr: libc::sockaddr_storage,
    flags: u8,
    prefixlen: u8,
    keylen: u16,
    ifindex: i32,
    key: [u8; 80],
}

const TCP_MD5SIG: i32 = 14;

fn storage(peer: IpAddr) -> libc::sockaddr_storage {
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match peer {
        IpAddr::V4(a) => {
            let sin = &mut ss as *mut _ as *mut libc::sockaddr_in;
            unsafe {
                (*sin).sin_family = libc::AF_INET as u16;
                (*sin).sin_addr.s_addr = u32::from(a).to_be();
            }
        }
        IpAddr::V6(a) => {
            let sin6 = &mut ss as *mut _ as *mut libc::sockaddr_in6;
            unsafe {
                (*sin6).sin6_family = libc::AF_INET6 as u16;
                (*sin6).sin6_addr.s6_addr = a.octets();
            }
        }
    }
    ss
}

/// Peer address as the socket sees it: IPv4 peers on an IPv6 socket are v4-mapped.
fn sock_family(fd: RawSock) -> i32 {
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    unsafe { libc::getsockname(fd, &mut ss as *mut _ as *mut libc::sockaddr, &mut len) };
    ss.ss_family as i32
}

pub fn set_md5(fd: RawSock, peer: IpAddr, key: Option<&str>) -> io::Result<()> {
    let peer = match (peer, sock_family(fd)) {
        (IpAddr::V4(a), libc::AF_INET6) => IpAddr::V6(a.to_ipv6_mapped()),
        (p, _) => p,
    };
    let k = key.unwrap_or("").as_bytes();
    if k.len() > 80 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "TCP-MD5 key longer than 80 bytes"));
    }
    let mut s = TcpMd5Sig { addr: storage(peer), flags: 0, prefixlen: 0, keylen: k.len() as u16, ifindex: 0, key: [0; 80] };
    s.key[..k.len()].copy_from_slice(k);
    setopt(fd, libc::IPPROTO_TCP, TCP_MD5SIG, &s)
}

pub fn set_ttl(fd: RawSock, v6: bool, ttl: u8) -> io::Result<()> {
    let v = ttl as i32;
    if v6 {
        // also cover IPv4-mapped peers on dual-stack sockets
        let _ = setopt(fd, libc::IPPROTO_IP, libc::IP_TTL, &v);
        setopt(fd, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, &v)
    } else {
        setopt(fd, libc::IPPROTO_IP, libc::IP_TTL, &v)
    }
}

pub fn set_min_ttl(fd: RawSock, v6: bool, ttl: u8) -> io::Result<()> {
    let v = ttl as i32;
    if v6 {
        let _ = setopt(fd, libc::IPPROTO_IP, 21, &v);
        // IPV6_MINHOPCOUNT
        setopt(fd, libc::IPPROTO_IPV6, 73, &v)
    } else {
        // IP_MINTTL
        setopt(fd, libc::IPPROTO_IP, 21, &v)
    }
}
