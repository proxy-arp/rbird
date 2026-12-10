//! Per-interface sockets for IGPs (RIP, Babel, OSPF, RAdv): multicast UDP and raw IP.
//! Linux only; elsewhere every constructor returns an "unsupported" error.

use std::io;
use std::net::IpAddr;

/// Options for an interface socket.
#[derive(Clone, Debug)]
pub struct SockOpts {
    pub ifname: String,
    pub ifindex: u32,
    pub v6: bool,
    /// Multicast groups to join on this interface
    pub groups: Vec<IpAddr>,
    /// TTL / hop limit for unicast and multicast
    pub ttl: u32,
    /// IP TOS / IPv6 traffic class
    pub tos: u32,
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use socket2::{Domain, InterfaceIndexOrAddress, Protocol, SockAddr, Socket, Type};
    use std::mem::MaybeUninit;
    use std::net::SocketAddr;
    use tokio::io::unix::AsyncFd;

    /// IP_MULTICAST_IF by interface index (struct ip_mreqn).
    fn mcast_if_v4(s: &Socket, ifindex: u32) -> io::Result<()> {
        let m = libc::ip_mreqn {
            imr_multiaddr: libc::in_addr { s_addr: 0 },
            imr_address: libc::in_addr { s_addr: 0 },
            imr_ifindex: ifindex as libc::c_int,
        };
        let r = unsafe {
            libc::setsockopt(
                std::os::fd::AsRawFd::as_raw_fd(s),
                libc::IPPROTO_IP,
                libc::IP_MULTICAST_IF,
                &m as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::ip_mreqn>() as libc::socklen_t,
            )
        };
        if r != 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    fn setup(s: &Socket, o: &SockOpts, raw: bool) -> io::Result<()> {
        s.bind_device(Some(o.ifname.as_bytes()))?;
        s.set_nonblocking(true)?;
        if o.v6 {
            // IPV6_V6ONLY is EINVAL on raw sockets (inet_num is already the protocol)
            if !raw {
                s.set_only_v6(true)?;
            }
            s.set_multicast_if_v6(o.ifindex)?;
            s.set_multicast_loop_v6(false)?;
            s.set_multicast_hops_v6(o.ttl)?;
            s.set_unicast_hops_v6(o.ttl)?;
            if o.tos != 0 {
                s.set_tclass_v6(o.tos)?;
            }
            for g in &o.groups {
                if let IpAddr::V6(g) = g {
                    s.join_multicast_v6(g, o.ifindex)?;
                }
            }
        } else {
            mcast_if_v4(s, o.ifindex)?;
            s.set_multicast_loop_v4(false)?;
            s.set_broadcast(true)?;
            s.set_multicast_ttl_v4(o.ttl)?;
            s.set_ttl(o.ttl)?;
            if o.tos != 0 {
                s.set_tos(o.tos)?;
            }
            for g in &o.groups {
                if let IpAddr::V4(g) = g {
                    s.join_multicast_v4_n(g, &InterfaceIndexOrAddress::Index(o.ifindex))?;
                }
            }
        }
        Ok(())
    }

    /// UDP socket bound to `port` on one interface, joined to the given groups.
    pub fn udp(o: &SockOpts, port: u16) -> io::Result<tokio::net::UdpSocket> {
        let dom = if o.v6 { Domain::IPV6 } else { Domain::IPV4 };
        let s = Socket::new(dom, Type::DGRAM, Some(Protocol::UDP))?;
        s.set_reuse_address(true)?;
        s.set_reuse_port(true)?;
        setup(&s, o, false)?;
        let any: SocketAddr = if o.v6 { format!("[::]:{port}").parse().unwrap() } else { format!("0.0.0.0:{port}").parse().unwrap() };
        s.bind(&any.into())?;
        tokio::net::UdpSocket::from_std(s.into())
    }

    /// Raw IP socket for one protocol number on one interface.
    pub struct Raw {
        fd: AsyncFd<Socket>,
        v6: bool,
    }

    impl Raw {
        pub fn new(o: &SockOpts, proto: i32, v6_checksum_offset: Option<i32>) -> io::Result<Raw> {
            let dom = if o.v6 { Domain::IPV6 } else { Domain::IPV4 };
            let s = Socket::new(dom, Type::RAW, Some(Protocol::from(proto)))?;
            setup(&s, o, true)?;
            if let (true, Some(off)) = (o.v6, v6_checksum_offset) {
                // kernel computes/verifies the pseudo-header checksum (OSPFv3)
                let v: libc::c_int = off;
                let r = unsafe {
                    libc::setsockopt(
                        std::os::fd::AsRawFd::as_raw_fd(&s),
                        libc::IPPROTO_IPV6,
                        libc::IPV6_CHECKSUM,
                        &v as *const _ as *const libc::c_void,
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
                if r != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            // SAFETY: the Socket owns its fd for the AsyncFd's whole lifetime
            let fd = unsafe { AsyncFd::register(s) }.map_err(|e| e.into_parts().1)?;
            Ok(Raw { fd, v6: o.v6 })
        }

        /// Receive one packet; for IPv4 the IP header is stripped.
        /// Returns (payload, source, ttl/hop limit if known).
        pub async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, IpAddr)> {
            loop {
                let mut g = self.fd.readable().await?;
                let r = g.try_io(|s| {
                    let ub = unsafe { &mut *(buf as *mut [u8] as *mut [MaybeUninit<u8>]) };
                    s.get_ref().recv_from(ub)
                });
                match r {
                    Ok(Ok((n, from))) => {
                        let src = from.as_socket().map(|a| a.ip()).unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
                        if self.v6 {
                            return Ok((n, src));
                        }
                        let hl = ((buf.first().copied().unwrap_or(0) & 0x0f) as usize) * 4;
                        if hl < 20 || n < hl {
                            continue;
                        }
                        buf.copy_within(hl..n, 0);
                        return Ok((n - hl, src));
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_would_block) => continue,
                }
            }
        }

        pub async fn send(&self, data: &[u8], dst: IpAddr) -> io::Result<usize> {
            let to: SockAddr = SocketAddr::new(dst, 0).into();
            loop {
                let mut g = self.fd.writable().await?;
                match g.try_io(|s| s.get_ref().send_to(data, &to)) {
                    Ok(r) => return r,
                    Err(_would_block) => continue,
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    pub fn udp(_: &SockOpts, _: u16) -> io::Result<tokio::net::UdpSocket> {
        Err(super::super::unsupported("per-interface multicast sockets"))
    }

    pub struct Raw;

    impl Raw {
        pub fn new(_: &SockOpts, _: i32, _: Option<i32>) -> io::Result<Raw> {
            Err(super::super::unsupported("raw IP sockets"))
        }
        pub async fn recv(&self, _: &mut [u8]) -> io::Result<(usize, IpAddr)> {
            std::future::pending().await
        }
        pub async fn send(&self, _: &[u8], _: IpAddr) -> io::Result<usize> {
            Err(super::super::unsupported("raw IP sockets"))
        }
    }
}

pub use imp::*;

/// True on platforms where IGP sockets work.
pub const SUPPORTED: bool = cfg!(target_os = "linux");
