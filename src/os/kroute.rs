//! Kernel routing table / interface access, platform-neutral types.

use crate::net::Prefix;
use std::io;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KDest {
    Unicast,
    Blackhole,
    Unreachable,
    Prohibit,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KRoute {
    pub net: Prefix,
    pub dest: KDest,
    pub gw: Option<IpAddr>,
    pub ifindex: Option<u32>,
    pub metric: Option<u32>,
    pub table: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Iface {
    pub name: String,
    pub index: u32,
    pub up: bool,
    pub loopback: bool,
    pub mtu: u32,
    /// (address, prefix length)
    pub addrs: Vec<(IpAddr, u8)>,
}

/// Main kernel table id (Linux RT_TABLE_MAIN).
pub const MAIN_TABLE: u32 = 254;

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    pub fn replace(r: &KRoute) -> io::Result<()> {
        crate::os::netlink::replace(r)
    }
    pub fn delete(r: &KRoute) -> io::Result<()> {
        crate::os::netlink::delete(r)
    }
    pub fn dump(v6: bool, table: u32) -> io::Result<Vec<(KRoute, bool)>> {
        Ok(crate::os::netlink::dump_routes(v6, table)?
            .into_iter()
            .map(|(r, p)| (r, p == crate::os::netlink::RTPROT_BIRD))
            .collect())
    }
    pub fn interfaces() -> io::Result<Vec<Iface>> {
        crate::os::netlink::interfaces()
    }
    pub const SUPPORTED: bool = true;
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;
    fn no() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, "kernel route sync needs Linux")
    }
    pub fn replace(_: &KRoute) -> io::Result<()> {
        Err(no())
    }
    pub fn delete(_: &KRoute) -> io::Result<()> {
        Err(no())
    }
    pub fn dump(_: bool, _: u32) -> io::Result<Vec<(KRoute, bool)>> {
        Err(no())
    }
    pub fn interfaces() -> io::Result<Vec<Iface>> {
        Err(no())
    }
    pub const SUPPORTED: bool = false;
}

pub use imp::{SUPPORTED, delete, dump, interfaces, replace};

/// Interface index by name.
pub fn ifindex(name: &str) -> Option<u32> {
    interfaces().ok()?.into_iter().find(|i| i.name == name).map(|i| i.index)
}

/// Interface name by index.
pub fn ifname(idx: u32) -> Option<String> {
    interfaces().ok()?.into_iter().find(|i| i.index == idx).map(|i| i.name)
}
