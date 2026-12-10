//! Configuration data model (mirrors BIRD 2.x options).

use crate::filter::{Filter, Funcs, Value};
use crate::net::{Afi, Prefix};
use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq)]
pub struct LogTarget {
    /// "stderr", "syslog" or a file path
    pub dest: String,
    pub classes: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum LimitAction {
    Warn,
    Block,
    Restart,
    Disable,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Limit {
    pub max: u32,
    pub action: LimitAction,
}

#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub enum NextHopSelf {
    #[default]
    No,
    Yes,
    Ebgp,
    Ibgp,
}

#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub enum AddPath {
    #[default]
    Off,
    Rx,
    Tx,
    Both,
}

impl AddPath {
    pub fn rx(&self) -> bool {
        matches!(self, AddPath::Rx | AddPath::Both)
    }
    pub fn tx(&self) -> bool {
        matches!(self, AddPath::Tx | AddPath::Both)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ChannelConf {
    pub afi: Afi,
    pub table: String,
    pub import: Filter,
    pub export: Filter,
    pub import_limit: Option<Limit>,
    pub receive_limit: Option<Limit>,
    pub export_limit: Option<Limit>,
    pub preference: Option<u32>,
    pub import_keep_filtered: bool,
    pub rpki_reload: bool,
    // BGP-specific
    pub next_hop_self: NextHopSelf,
    pub next_hop_keep: NextHopSelf,
    pub next_hop_address: Option<IpAddr>,
    pub next_hop_prefer_global: bool,
    pub gateway_recursive: Option<bool>,
    pub add_path: AddPath,
    pub graceful_restart: Option<bool>,
    pub llgr: Option<bool>,
    pub llgr_stale_time: Option<u32>,
    pub extended_next_hop: bool,
    pub mandatory: bool,
    pub import_table: bool,
    pub export_table: bool,
    pub secondary: bool,
    pub igp_table: Option<String>,
}

impl ChannelConf {
    pub fn new(afi: Afi) -> ChannelConf {
        ChannelConf {
            afi,
            table: match afi {
                Afi::Ipv4 => "master4".into(),
                Afi::Ipv6 => "master6".into(),
            },
            import: Filter::AcceptAll,
            export: Filter::RejectAll,
            import_limit: None,
            receive_limit: None,
            export_limit: None,
            preference: None,
            import_keep_filtered: false,
            rpki_reload: true,
            next_hop_self: NextHopSelf::No,
            next_hop_keep: NextHopSelf::No,
            next_hop_address: None,
            next_hop_prefer_global: false,
            gateway_recursive: None,
            add_path: AddPath::Off,
            graceful_restart: None,
            llgr: None,
            llgr_stale_time: None,
            extended_next_hop: false,
            mandatory: false,
            import_table: false,
            export_table: false,
            secondary: false,
            igp_table: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum NeighborAs {
    Asn(u32),
    Internal,
    External,
}

#[derive(Clone, Copy, Debug, PartialEq, Default)]
pub enum GrMode {
    #[default]
    Aware,
    On,
    Off,
}

#[derive(Clone, Debug, PartialEq)]
pub struct BgpConf {
    /// Per-protocol `mrtdump` setting (overrides `mrtdump protocols`)
    pub mrtdump: Option<crate::mrt::bgp4mp::Flags>,
    pub local_ip: Option<IpAddr>,
    pub local_as: u32,
    pub local_port: u16,
    pub neighbor_ip: Option<IpAddr>,
    /// `neighbor range 10.0.0.0/24` dynamic BGP
    pub neighbor_range: Option<Prefix>,
    /// Set on spawned dynamic instances: name of the range protocol
    pub dyn_parent: Option<String>,
    pub neighbor_as: Option<NeighborAs>,
    pub neighbor_port: u16,
    pub interface: Option<String>,
    pub multihop: Option<u8>,
    pub direct: bool,
    pub passive: bool,
    pub rr_client: bool,
    pub rr_cluster_id: Option<u32>,
    pub rs_client: bool,
    pub confederation: Option<u32>,
    pub confederation_member: bool,
    pub hold_time: u16,
    pub startup_hold_time: u16,
    pub keepalive_time: Option<u16>,
    pub min_hold_time: u16,
    pub min_keepalive_time: u16,
    pub connect_retry_time: u32,
    pub connect_delay_time: u32,
    pub error_wait_time: (u32, u32),
    pub error_forget_time: u32,
    pub disable_after_error: bool,
    pub disable_after_cease: bool,
    pub path_metric: bool,
    pub med_metric: bool,
    pub igp_metric: bool,
    pub prefer_older: bool,
    pub deterministic_med: bool,
    pub default_med: u32,
    pub default_local_pref: u32,
    pub capabilities: bool,
    pub advertise_hostname: bool,
    pub advertise_ipv4: bool,
    pub enable_route_refresh: bool,
    pub enable_enhanced_route_refresh: bool,
    pub graceful_restart: GrMode,
    pub graceful_restart_time: u16,
    pub llgr: GrMode,
    pub llgr_stale_time: u32,
    pub interpret_communities: bool,
    pub enable_as4: bool,
    pub enable_extended_messages: bool,
    pub allow_local_as: Option<u32>,
    pub allow_as_sets: bool,
    pub enforce_first_as: bool,
    pub allow_local_pref: bool,
    pub allow_med: bool,
    pub password: Option<String>,
    pub ttl_security: bool,
    pub check_link: bool,
    pub bfd: bool,
    /// `bfd graceful`: BFD down triggers graceful restart instead of a hard reset
    pub bfd_graceful: bool,
    pub local_role: Option<u8>,
    pub require_roles: bool,
    pub strict_bind: bool,
    pub free_bind: bool,
    pub dynamic_name: Option<String>,
    pub dynamic_name_digits: u8,
}

impl Default for BgpConf {
    fn default() -> Self {
        BgpConf {
            mrtdump: None,
            local_ip: None,
            local_as: 0,
            local_port: 179,
            neighbor_ip: None,
            neighbor_range: None,
            dyn_parent: None,
            neighbor_as: None,
            neighbor_port: 179,
            interface: None,
            multihop: None,
            direct: false,
            passive: false,
            rr_client: false,
            rr_cluster_id: None,
            rs_client: false,
            confederation: None,
            confederation_member: false,
            hold_time: 240,
            startup_hold_time: 240,
            keepalive_time: None,
            min_hold_time: 3,
            min_keepalive_time: 1,
            connect_retry_time: 120,
            connect_delay_time: 5,
            error_wait_time: (60, 300),
            error_forget_time: 300,
            disable_after_error: false,
            disable_after_cease: false,
            path_metric: true,
            med_metric: false,
            igp_metric: true,
            prefer_older: false,
            deterministic_med: false,
            default_med: 0,
            default_local_pref: 100,
            capabilities: true,
            advertise_hostname: false,
            advertise_ipv4: true,
            enable_route_refresh: true,
            enable_enhanced_route_refresh: true,
            graceful_restart: GrMode::Aware,
            graceful_restart_time: 120,
            llgr: GrMode::Aware,
            llgr_stale_time: 0,
            interpret_communities: true,
            enable_as4: true,
            enable_extended_messages: true,
            allow_local_as: None,
            allow_as_sets: true,
            enforce_first_as: false,
            allow_local_pref: false,
            allow_med: false,
            password: None,
            ttl_security: false,
            check_link: false,
            bfd: false,
            bfd_graceful: false,
            local_role: None,
            require_roles: false,
            strict_bind: false,
            free_bind: false,
            dynamic_name: None,
            dynamic_name_digits: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum StaticDest {
    Via(Vec<(IpAddr, Option<String>, u32)>), // gateway, iface, weight (ECMP)
    Recursive(IpAddr),
    Blackhole,
    Unreachable,
    Prohibit,
    Iface(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct StaticRoute {
    pub net: Prefix,
    pub dest: StaticDest,
    /// Optional per-route filter-style block `{ bgp_med = 10; }`
    pub attrs: Option<std::sync::Arc<Vec<crate::filter::Stmt>>>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PipeConf {
    pub peer_table: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ProtoKind {
    Device { scan_time: u32 },
    Direct { interfaces: Vec<String> },
    Kernel { persist: bool, learn: bool, scan_time: u32, kernel_table: Option<u32>, metric: u32 },
    Static { routes: Vec<StaticRoute>, check_link: bool, igp_table: Option<String> },
    Bgp(Box<BgpConf>),
    Pipe(PipeConf),
    Rpki(Box<RpkiConf>),
    Bfd(Box<BfdConf>),
    Mrt(Box<MrtConf>),
    Rip(Box<RipConf>),
    Radv(Box<RadvConf>),
    Babel(Box<BabelConf>),
    Ospf(Box<OspfConf>),
}

/// `protocol rip [ng]`
#[derive(Clone, Debug, PartialEq)]
pub struct RipConf {
    pub ng: bool,
    pub infinity: u8,
    pub ifaces: Vec<RipIfConf>,
}

impl Default for RipConf {
    fn default() -> Self {
        RipConf { ng: false, infinity: 16, ifaces: vec![] }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RipIfConf {
    /// BIRD interface patterns ("eth*", "-lo")
    pub patterns: Vec<String>,
    pub metric: u8,
    pub broadcast: bool,
    pub passive: bool,
    pub version: u8,
    pub version_only: bool,
    pub split_horizon: bool,
    pub poison_reverse: bool,
    pub check_zero: bool,
    pub update_time: u32,
    pub timeout_time: u32,
    pub garbage_time: u32,
    pub port: Option<u16>,
    pub auth: crate::rip::packet::Auth,
}

impl Default for RipIfConf {
    fn default() -> Self {
        RipIfConf {
            patterns: vec![],
            metric: 1,
            broadcast: false,
            passive: false,
            version: 2,
            version_only: false,
            split_horizon: true,
            poison_reverse: true,
            check_zero: true,
            update_time: 30,
            timeout_time: 180,
            garbage_time: 120,
            port: None,
            auth: Default::default(),
        }
    }
}

/// `protocol ospf [v2|v3]`
#[derive(Clone, Debug, PartialEq)]
pub struct OspfConf {
    pub v3: bool,
    pub rfc1583: bool,
    pub ecmp: usize,
    pub stub_router: bool,
    pub merge_external: bool,
    pub areas: Vec<OspfAreaConf>,
}

impl Default for OspfConf {
    fn default() -> Self {
        OspfConf { v3: false, rfc1583: false, ecmp: 16, stub_router: false, merge_external: false, areas: vec![] }
    }
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct OspfAreaConf {
    pub id: u32,
    pub stub: bool,
    pub nssa: bool,
    /// propagate summary LSAs into a stub/NSSA area
    pub summary: bool,
    pub default_cost: Option<u32>,
    /// area ranges for summarization: (prefix, hidden)
    pub networks: Vec<(crate::net::Prefix, bool)>,
    /// extra stub networks: (prefix, hidden, cost)
    pub stubnets: Vec<(crate::net::Prefix, bool, Option<u32>)>,
    pub ifaces: Vec<OspfIfConf>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct OspfIfConf {
    pub patterns: Vec<String>,
    pub cost: u16,
    pub stub: bool,
    pub hello: u16,
    pub dead: Option<u32>,
    pub dead_count: u32,
    pub wait: Option<u32>,
    pub retransmit: u32,
    pub transmit_delay: u16,
    pub priority: u8,
    pub typ: Option<crate::ospf::iface::IfType>,
    pub check_link: bool,
    pub bfd: bool,
    pub auth: crate::ospf::packet::Auth,
    /// passwords as written; resolved into `auth` at the end of the interface block
    pub passwords: Vec<(u8, Vec<u8>, crate::ospf::packet::CryptoAlg)>,
    pub ttl_security: bool,
}

impl Default for OspfIfConf {
    fn default() -> Self {
        OspfIfConf {
            patterns: vec![],
            cost: 10,
            stub: false,
            hello: 10,
            dead: None,
            dead_count: 4,
            wait: None,
            retransmit: 5,
            transmit_delay: 1,
            priority: 1,
            typ: None,
            check_link: true,
            bfd: false,
            auth: Default::default(),
            passwords: vec![],
            ttl_security: false,
        }
    }
}

impl OspfIfConf {
    pub fn dead_interval(&self) -> u32 {
        self.dead.unwrap_or(self.dead_count * self.hello as u32)
    }
    pub fn wait_time(&self) -> u32 {
        self.wait.unwrap_or(self.dead_interval())
    }
}

/// `protocol babel`
#[derive(Clone, Debug, PartialEq, Default)]
pub struct BabelConf {
    pub ifaces: Vec<BabelIfConf>,
    pub randomize_router_id: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct BabelIfConf {
    pub patterns: Vec<String>,
    pub wireless: bool,
    pub rxcost: Option<u16>,
    pub limit: u8,
    /// milliseconds
    pub hello_interval: u32,
    pub update_interval: Option<u32>,
    pub port: u16,
    pub check_link: bool,
    pub next_hop_v4: Option<std::net::Ipv4Addr>,
    pub extended_next_hop: bool,
}

impl Default for BabelIfConf {
    fn default() -> Self {
        BabelIfConf {
            patterns: vec![],
            wireless: false,
            rxcost: None,
            limit: 16,
            hello_interval: 4000,
            update_interval: None,
            port: 6696,
            check_link: true,
            next_hop_v4: None,
            extended_next_hop: true,
        }
    }
}

impl BabelIfConf {
    pub fn rxcost(&self) -> u16 {
        self.rxcost.unwrap_or(if self.wireless { 256 } else { 96 })
    }
    pub fn update_ms(&self) -> u32 {
        self.update_interval.unwrap_or(4 * self.hello_interval)
    }
}

/// `protocol radv`
#[derive(Clone, Debug, PartialEq, Default)]
pub struct RadvConf {
    pub ifaces: Vec<RadvIfConf>,
    /// `trigger <prefix>`: advertise as default router only while this route exists
    pub trigger: Option<crate::net::Prefix>,
    /// `propagate routes`: send exported routes as RFC 4191 Route Information options
    pub propagate_routes: bool,
    pub rdnss: Vec<RadvRdnss>,
    pub dnssl: Vec<RadvDnssl>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RadvIfConf {
    pub patterns: Vec<String>,
    pub min_ra_int: Option<u32>,
    pub max_ra_int: u32,
    pub min_delay: u32,
    pub solicited_unicast: bool,
    pub managed: bool,
    pub other_config: bool,
    pub link_mtu: u32,
    pub reachable_time: u32,
    pub retrans_timer: u32,
    pub hop_limit: u8,
    pub default_lifetime: Option<u32>,
    pub default_sensitive: bool,
    /// -1 low, 0 medium, 1 high
    pub default_preference: i8,
    pub route_lifetime: Option<u32>,
    pub route_sensitive: bool,
    pub prefixes: Vec<RadvPrefixConf>,
    pub rdnss: Vec<RadvRdnss>,
    pub dnssl: Vec<RadvDnssl>,
    pub rdnss_local: bool,
    pub dnssl_local: bool,
}

impl Default for RadvIfConf {
    fn default() -> Self {
        RadvIfConf {
            patterns: vec![],
            min_ra_int: None,
            max_ra_int: 600,
            min_delay: 3,
            solicited_unicast: false,
            managed: false,
            other_config: false,
            link_mtu: 0,
            reachable_time: 0,
            retrans_timer: 0,
            hop_limit: 64,
            default_lifetime: None,
            default_sensitive: true,
            default_preference: 0,
            route_lifetime: None,
            route_sensitive: false,
            prefixes: vec![],
            rdnss: vec![],
            dnssl: vec![],
            rdnss_local: false,
            dnssl_local: false,
        }
    }
}

impl RadvIfConf {
    /// RFC 4861 6.2.1: MinRtrAdvInterval defaults to 1/3 MaxRtrAdvInterval (3/4 below 9 s).
    pub fn min_int(&self) -> u32 {
        self.min_ra_int.unwrap_or(if self.max_ra_int >= 9 { self.max_ra_int / 3 } else { self.max_ra_int * 3 / 4 }).max(3).min(self.max_ra_int)
    }
    pub fn default_life(&self) -> u32 {
        self.default_lifetime.unwrap_or(3 * self.max_ra_int).min(9000)
    }
    pub fn route_life(&self) -> u32 {
        self.route_lifetime.unwrap_or(3 * self.max_ra_int)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RadvPrefixConf {
    pub prefix: crate::net::Prefix,
    pub skip: bool,
    pub onlink: bool,
    pub autonomous: bool,
    pub valid: u32,
    pub preferred: u32,
}

impl RadvPrefixConf {
    pub fn new(prefix: crate::net::Prefix) -> Self {
        RadvPrefixConf { prefix, skip: false, onlink: true, autonomous: true, valid: 86400, preferred: 14400 }
    }
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct RadvRdnss {
    pub lifetime: Option<u32>,
    pub servers: Vec<std::net::Ipv6Addr>,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct RadvDnssl {
    pub lifetime: Option<u32>,
    pub domains: Vec<String>,
}

/// `protocol mrt`: periodic TABLE_DUMP_V2 dumps.
#[derive(Clone, Debug, PartialEq)]
pub struct MrtConf {
    /// Table name or glob pattern
    pub table: String,
    pub filter: crate::filter::Filter,
    pub filename: String,
    /// Seconds between dumps; 0 = only on `mrt dump`
    pub period: u32,
    pub always_add_path: bool,
}

impl Default for MrtConf {
    fn default() -> Self {
        MrtConf { table: "master4".into(), filter: crate::filter::Filter::AcceptAll, filename: String::new(), period: 0, always_add_path: false }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct BfdNeighbor {
    pub peer: IpAddr,
    pub local: Option<IpAddr>,
    pub iface: Option<String>,
    pub multihop: bool,
}

/// `protocol bfd`
#[derive(Clone, Debug, PartialEq, Default)]
pub struct BfdConf {
    pub single: crate::bfd::Opts,
    pub multi: crate::bfd::Opts,
    pub neighbors: Vec<BfdNeighbor>,
    pub single_auth: crate::bfd::auth::Auth,
    pub multi_auth: crate::bfd::auth::Auth,
    /// rbird extension: bind BFD sockets to one address (`listen address X;`)
    pub listen: Option<IpAddr>,
}

/// `protocol rpki`: RTR cache connection feeding ROA tables.
#[derive(Clone, Debug, PartialEq)]
pub struct RpkiConf {
    pub host: String,
    pub port: u16,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub ignore_max_length: bool,
    pub roa4: Option<String>,
    pub roa6: Option<String>,
}

impl Default for RpkiConf {
    fn default() -> Self {
        RpkiConf { host: String::new(), port: 323, refresh: 3600, retry: 600, expire: 7200, ignore_max_length: false, roa4: None, roa6: None }
    }
}

impl ProtoKind {
    pub fn type_name(&self) -> &'static str {
        match self {
            ProtoKind::Device { .. } => "Device",
            ProtoKind::Direct { .. } => "Direct",
            ProtoKind::Kernel { .. } => "Kernel",
            ProtoKind::Static { .. } => "Static",
            ProtoKind::Bgp(_) => "BGP",
            ProtoKind::Pipe(_) => "Pipe",
            ProtoKind::Rpki(_) => "RPKI",
            ProtoKind::Bfd(_) => "BFD",
            ProtoKind::Mrt(_) => "MRT",
            ProtoKind::Rip(_) => "RIP",
            ProtoKind::Radv(_) => "RAdv",
            ProtoKind::Babel(_) => "Babel",
            ProtoKind::Ospf(_) => "OSPF",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProtoConf {
    pub name: String,
    pub kind: ProtoKind,
    pub disabled: bool,
    pub description: Option<String>,
    pub debug: bool,
    pub router_id: Option<u32>,
    pub vrf: Option<String>,
    pub channels: Vec<ChannelConf>,
}

#[derive(Clone, Debug, Default)]
pub struct Config {
    pub router_id: Option<u32>,
    pub hostname: Option<String>,
    pub logs: Vec<LogTarget>,
    pub tables: Vec<(String, Afi)>,
    /// `roa4 table X;` / `roa6 table X;`
    pub roa_tables: Vec<(String, Afi)>,
    pub defines: HashMap<String, Value>,
    pub funcs: Funcs,
    pub filters: HashMap<String, Filter>,
    pub protocols: Vec<ProtoConf>,
    pub templates: HashMap<String, ProtoConf>,
    pub debug_protocols: bool,
    pub graceful_restart_wait: Option<u32>,
    pub listen_bgp: Option<(Option<IpAddr>, u16)>,
    pub cli_listen: Option<String>,
    /// `mrtdump "FILE";`
    pub mrtdump_file: Option<String>,
    /// `mrtdump protocols ...;`
    pub mrtdump: crate::mrt::bgp4mp::Flags,
}

impl Config {
    pub fn table_afi(&self, name: &str) -> Option<Afi> {
        match name {
            "master4" => Some(Afi::Ipv4),
            "master6" => Some(Afi::Ipv6),
            _ => self.tables.iter().find(|t| t.0 == name).map(|t| t.1),
        }
    }
}
