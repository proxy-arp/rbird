//! Protocol / channel parsing.

use super::config::*;
use super::lexer::Tok;
use super::parser::{PResult, Parser};
use crate::net::Afi;
use std::sync::Arc;

impl Parser {
    pub fn protocol(&mut self, template: bool) -> PResult<()> {
        let typ = self.ident()?;
        let name = match self.peek().clone() {
            Tok::Ident(n) if n != "from" => {
                self.next();
                Some(n)
            }
            _ => None,
        };
        // `protocol rip ng [name]`, `protocol ospf v2|v3 [name]`
        let rip_ng = typ == "rip" && name.as_deref() == Some("ng");
        let ospf_ver = typ == "ospf" && matches!(name.as_deref(), Some("v2" | "v3"));
        let ospf_v3 = ospf_ver && name.as_deref() == Some("v3");
        let name = if rip_ng || ospf_ver {
            match self.peek().clone() {
                Tok::Ident(n) if n != "from" => {
                    self.next();
                    Some(n)
                }
                _ => None,
            }
        } else {
            name
        };
        let base = if self.eat_kw("from") {
            let t = self.ident()?;
            Some(self.cfg.templates.get(&t).cloned().ok_or_else(|| format!("unknown template '{t}'"))?)
        } else {
            None
        };
        let kind = match typ.as_str() {
            "device" => ProtoKind::Device { scan_time: 60 },
            "direct" => ProtoKind::Direct { interfaces: vec![] },
            "kernel" => ProtoKind::Kernel { persist: false, learn: false, scan_time: 60, kernel_table: None, metric: 32 },
            "static" => ProtoKind::Static { routes: vec![], check_link: false, igp_table: None },
            "bgp" => ProtoKind::Bgp(Box::default()),
            "pipe" => ProtoKind::Pipe(PipeConf { peer_table: String::new() }),
            "rpki" => ProtoKind::Rpki(Box::default()),
            "bfd" => ProtoKind::Bfd(Box::default()),
            "mrt" => ProtoKind::Mrt(Box::default()),
            "rip" => ProtoKind::Rip(Box::new(RipConf { ng: rip_ng, ..Default::default() })),
            "radv" => ProtoKind::Radv(Box::default()),
            "babel" => ProtoKind::Babel(Box::default()),
            "ospf" => ProtoKind::Ospf(Box::new(OspfConf { v3: ospf_v3, ..Default::default() })),
            "perf" | "l3vpn" | "aggregator" => {
                log::warn!("protocol {typ} is not supported, ignored");
                return self.skip_block();
            }
            _ => return self.err(format!("unknown protocol type '{typ}'")),
        };
        let n = self.cfg.protocols.iter().filter(|p| p.kind.type_name() == kind.type_name()).count() + 1;
        let name = name.unwrap_or_else(|| format!("{typ}{n}"));
        let mut pc = match base {
            Some(mut b) => {
                if b.kind.type_name() != kind.type_name() {
                    return self.err("template type mismatch");
                }
                b.name = name.clone();
                b
            }
            None => ProtoConf {
                name: name.clone(),
                kind,
                disabled: false,
                description: None,
                debug: false,
                router_id: None,
                vrf: None,
                channels: vec![],
            },
        };
        self.expect_p("{")?;
        while !self.eat_p("}") {
            self.proto_option(&mut pc)?;
        }
        // Single-channel protocols get an implicit channel
        if pc.channels.is_empty() {
            match &pc.kind {
                ProtoKind::Static { routes, .. } => {
                    let afi = routes.first().map(|r| r.net.afi()).unwrap_or(Afi::Ipv4);
                    pc.channels.push(ChannelConf::new(afi));
                }
                ProtoKind::Pipe(_) => pc.channels.push(ChannelConf::new(Afi::Ipv4)),
                _ => {}
            }
        }
        if template {
            self.cfg.templates.insert(name, pc);
        } else {
            if self.cfg.protocols.iter().any(|p| p.name == pc.name) {
                return self.err(format!("duplicate protocol name '{}'", pc.name));
            }
            self.cfg.protocols.push(pc);
        }
        Ok(())
    }

    fn proto_option(&mut self, pc: &mut ProtoConf) -> PResult<()> {
        let kw = match self.peek().clone() {
            Tok::Ident(k) => k,
            t => return self.err(format!("option expected, found {t:?}")),
        };
        match kw.as_str() {
            "disabled" => {
                self.next();
                pc.disabled = self.bool_opt()?;
                return self.end();
            }
            "description" => {
                self.next();
                pc.description = Some(self.string()?);
                return self.end();
            }
            "debug" => {
                self.next();
                pc.debug = !self.eat_kw("off");
                return self.skip_stmt();
            }
            "router" => {
                self.next();
                self.expect_kw("id")?;
                pc.router_id = Some(self.quad()?);
                return self.end();
            }
            "mrtdump" => {
                self.next();
                let f = self.mrt_flags()?;
                if let ProtoKind::Bgp(b) = &mut pc.kind {
                    b.mrtdump = Some(f);
                }
                return self.end();
            }
            "vrf" => {
                self.next();
                pc.vrf = Some(if self.eat_kw("default") { "default".into() } else { self.string()? });
                return self.end();
            }
            "ipv4" | "ipv6" => {
                self.next();
                let afi = if kw == "ipv4" { Afi::Ipv4 } else { Afi::Ipv6 };
                // ipv4 multicast / ipv4 mpls etc. not supported
                if matches!(self.peek(), Tok::Ident(s) if s == "multicast" || s == "mpls" || s == "vpn") {
                    log::warn!("{kw} sub-family ignored");
                    return self.skip_stmt();
                }
                let pos = pc.channels.iter().position(|c| c.afi == afi);
                let mut ch = match pos {
                    Some(i) => pc.channels.remove(i),
                    None => ChannelConf::new(afi),
                };
                if self.eat_p("{") {
                    while !self.eat_p("}") {
                        self.channel_option(&mut ch)?;
                    }
                }
                self.eat_p(";");
                pc.channels.push(ch);
                return Ok(());
            }
            _ => {}
        }
        match &mut pc.kind {
            ProtoKind::Ospf(o) => {
                let mut o2 = (**o).clone();
                let res = self.ospf_option(&mut o2);
                **o = o2;
                res
            }
            ProtoKind::Babel(b) => {
                let mut b2 = (**b).clone();
                let res = self.babel_option(&mut b2);
                **b = b2;
                res
            }
            ProtoKind::Radv(r) => {
                let mut r2 = (**r).clone();
                let res = self.radv_option(&mut r2);
                **r = r2;
                res
            }
            ProtoKind::Rip(r) => {
                let mut r2 = (**r).clone();
                let res = self.rip_option(&mut r2);
                **r = r2;
                res
            }
            ProtoKind::Mrt(m) => {
                let mut m2 = (**m).clone();
                let res = self.mrt_option(&mut m2);
                **m = m2;
                res
            }
            ProtoKind::Bfd(b) => {
                let mut b2 = (**b).clone();
                let res = self.bfd_option(&mut b2);
                **b = b2;
                res
            }
            ProtoKind::Rpki(r) => {
                let mut r2 = (**r).clone();
                let res = self.rpki_option(&mut r2);
                **r = r2;
                res
            }
            ProtoKind::Bgp(b) => {
                let mut b2 = (**b).clone();
                let r = self.bgp_option(&mut b2);
                **b = b2;
                r
            }
            ProtoKind::Static { routes, check_link, igp_table } => {
                self.next();
                match kw.as_str() {
                    "route" => routes.push(self.static_route()?),
                    "check" => {
                        self.expect_kw("link")?;
                        *check_link = self.bool_opt()?;
                        self.end()?;
                    }
                    "igp" => {
                        self.expect_kw("table")?;
                        *igp_table = Some(self.ident()?);
                        self.end()?;
                    }
                    _ => return self.err(format!("unknown static option '{kw}'")),
                }
                Ok(())
            }
            ProtoKind::Kernel { persist, learn, scan_time, kernel_table, metric } => {
                self.next();
                match kw.as_str() {
                    "persist" => *persist = self.bool_opt()?,
                    "learn" => *learn = self.bool_opt()?,
                    "metric" => *metric = self.u32()?,
                    "scan" => {
                        self.expect_kw("time")?;
                        *scan_time = self.time()?
                    }
                    "kernel" => {
                        self.expect_kw("table")?;
                        *kernel_table = Some(self.u32()?)
                    }
                    _ => return self.skip_stmt(),
                }
                self.end()
            }
            ProtoKind::Device { scan_time } => {
                self.next();
                if kw == "scan" {
                    self.expect_kw("time")?;
                    *scan_time = self.time()?;
                    return self.end();
                }
                self.skip_stmt()
            }
            ProtoKind::Direct { interfaces } => {
                self.next();
                if kw == "interface" {
                    loop {
                        interfaces.push(self.string()?);
                        if !self.eat_p(",") {
                            break;
                        }
                    }
                    return self.end();
                }
                self.skip_stmt()
            }
            ProtoKind::Pipe(pp) => {
                if kw == "peer" {
                    self.next();
                    self.expect_kw("table")?;
                    pp.peer_table = self.ident()?;
                    return self.end();
                }
                if pc.channels.is_empty() {
                    pc.channels.push(ChannelConf::new(Afi::Ipv4));
                }
                let ch = pc.channels.last_mut().unwrap();
                self.channel_option(ch)?;
                if let Some(a) = self.cfg.table_afi(&ch.table) {
                    ch.afi = a;
                }
                Ok(())
            }
        }
    }

    pub fn limit(&mut self) -> PResult<Option<Limit>> {
        if self.eat_kw("off") {
            return Ok(None);
        }
        let max = self.u32()?;
        let mut action = LimitAction::Disable;
        if self.eat_kw("action") {
            action = match self.ident()?.as_str() {
                "warn" => LimitAction::Warn,
                "block" => LimitAction::Block,
                "restart" => LimitAction::Restart,
                "disable" => LimitAction::Disable,
                a => return self.err(format!("bad limit action {a}")),
            };
        }
        Ok(Some(Limit { max, action }))
    }

    fn static_route(&mut self) -> PResult<StaticRoute> {
        let net = self.prefix()?;
        let dest = if self.eat_kw("via") {
            if let Tok::Str(_) = self.peek() {
                StaticDest::Iface(self.string()?)
            } else {
                let mut hops = Vec::new();
                loop {
                    let gw = self.ip()?;
                    let mut iface = None;
                    let mut weight = 1;
                    if self.eat_p("%") {
                        iface = Some(match self.next() {
                            Tok::Ident(s) | Tok::Str(s) => s,
                            t => return self.err(format!("interface expected, found {t:?}")),
                        });
                    }
                    loop {
                        if self.eat_kw("weight") {
                            weight = self.u32()?;
                        } else if self.eat_kw("bfd") || self.eat_kw("onlink") {
                            self.bool_opt()?;
                        } else {
                            break;
                        }
                    }
                    hops.push((gw, iface, weight));
                    if !self.eat_kw("via") {
                        break;
                    }
                }
                StaticDest::Via(hops)
            }
        } else if self.eat_kw("recursive") {
            StaticDest::Recursive(self.ip()?)
        } else if self.eat_kw("blackhole") || self.eat_kw("drop") {
            StaticDest::Blackhole
        } else if self.eat_kw("unreachable") {
            StaticDest::Unreachable
        } else if self.eat_kw("prohibit") {
            StaticDest::Prohibit
        } else {
            return self.err("route destination expected");
        };
        let attrs = if self.is_p("{") {
            self.locals.push(Vec::new());
            let b = self.block();
            self.locals.pop();
            Some(Arc::new(b?))
        } else {
            None
        };
        self.end()?;
        Ok(StaticRoute { net, dest, attrs })
    }

    /// Options of `protocol rpki`.
    fn rpki_option(&mut self, r: &mut RpkiConf) -> PResult<()> {
        let kw = self.ident()?;
        match kw.as_str() {
            "roa4" | "roa6" => {
                self.expect_p("{")?;
                let mut t = None;
                while !self.eat_p("}") {
                    let k = self.ident()?;
                    if k == "table" {
                        t = Some(self.ident()?);
                        self.end()?;
                    } else {
                        self.skip_stmt()?;
                    }
                }
                self.eat_p(";");
                let t = t.ok_or_else(|| format!("{kw} channel needs a table"))?;
                let want = if kw == "roa4" { Afi::Ipv4 } else { Afi::Ipv6 };
                match self.cfg.roa_tables.iter().find(|(n, _)| *n == t) {
                    Some((_, a)) if *a == want => {}
                    Some(_) => return self.err(format!("table '{t}' has wrong type for {kw}")),
                    None => return self.err(format!("unknown ROA table '{t}' (declare it with `{kw} table {t};`)")),
                }
                if kw == "roa4" { r.roa4 = Some(t) } else { r.roa6 = Some(t) }
                return Ok(());
            }
            "remote" => {
                r.host = match self.next() {
                    Tok::Str(s) | Tok::Ident(s) => s,
                    Tok::Ip(a) => a.to_string(),
                    t => return self.err(format!("cache address expected, found {t:?}")),
                };
                if self.eat_kw("port") {
                    r.port = self.u16()?;
                }
            }
            "port" => r.port = self.u16()?,
            "refresh" => {
                self.eat_kw("keep");
                r.refresh = self.u32()?;
            }
            "retry" => {
                self.eat_kw("keep");
                r.retry = self.u32()?;
            }
            "expire" => {
                self.eat_kw("keep");
                r.expire = self.u32()?;
            }
            "ignore" => {
                self.expect_kw("max")?;
                self.expect_kw("length")?;
                r.ignore_max_length = self.bool_opt()?;
            }
            "transport" => {
                if !self.eat_kw("tcp") {
                    return self.err("only `transport tcp` is supported (no SSH)");
                }
            }
            "min" | "max" => {
                self.expect_kw("version")?;
                self.u32()?;
            }
            _ => return self.err(format!("unknown rpki option '{kw}'")),
        }
        self.end()
    }

    /// `{ min rx interval 20 ms; min tx interval 50 ms; idle tx interval 1 s; multiplier 3; passive on; }`
    fn bfd_opts(&mut self, o: &mut crate::bfd::Opts, au: &mut crate::bfd::auth::Auth) -> PResult<()> {
        self.expect_p("{")?;
        while !self.eat_p("}") {
            let k = self.ident()?;
            match k.as_str() {
                "min" | "idle" => {
                    let dir = self.ident()?;
                    self.expect_kw("interval")?;
                    let t = self.time_us()?.max(1000);
                    match (k.as_str(), dir.as_str()) {
                        ("min", "rx") => o.min_rx = t,
                        ("min", "tx") => o.min_tx = t,
                        ("idle", "tx") => o.idle_tx = t,
                        _ => return self.err(format!("unknown bfd option '{k} {dir}'")),
                    }
                }
                "interval" => {
                    let t = self.time_us()?.max(1000);
                    o.min_rx = t;
                    o.min_tx = t;
                }
                "multiplier" => o.mult = self.u32()?.clamp(1, 255) as u8,
                "passive" => o.passive = self.bool_opt()?,
                "authentication" => {
                    use crate::bfd::auth::AuthType as A;
                    let met = self.eat_kw("meticulous");
                    au.typ = if self.eat_kw("none") {
                        A::None
                    } else if self.eat_kw("simple") {
                        A::Simple
                    } else {
                        self.expect_kw("keyed")?;
                        match (self.ident()?.as_str(), met) {
                            ("md5", false) => A::KeyedMd5,
                            ("md5", true) => A::MeticulousMd5,
                            ("sha1", false) => A::KeyedSha1,
                            ("sha1", true) => A::MeticulousSha1,
                            (h, _) => return self.err(format!("unsupported BFD authentication '{h}'")),
                        }
                    };
                }
                "password" => {
                    let pw = self.string()?.into_bytes();
                    let mut id = au.keys.len() as u8 + 1;
                    if self.eat_p("{") {
                        while !self.eat_p("}") {
                            if self.eat_kw("id") {
                                id = self.u32()?.min(255) as u8;
                                self.end()?;
                            } else {
                                // generate/accept from/to lifetimes: not enforced
                                self.skip_stmt()?;
                            }
                        }
                    }
                    if pw.is_empty() || pw.len() > 20 {
                        return self.err("BFD password must be 1-20 characters");
                    }
                    au.keys.push((id, pw));
                }
                _ => return self.err(format!("unknown bfd option '{k}'")),
            }
            self.end()?;
        }
        self.eat_p(";");
        Ok(())
    }

    /// `all` | `off` | `{ states, messages }` (BIRD also accepts bare `states`/`messages`)
    pub fn mrt_flags(&mut self) -> PResult<crate::mrt::bgp4mp::Flags> {
        let mut f = crate::mrt::bgp4mp::Flags::default();
        if self.eat_kw("all") || self.eat_kw("on") {
            return Ok(crate::mrt::bgp4mp::Flags { states: true, messages: true });
        }
        if self.eat_kw("off") {
            return Ok(f);
        }
        let braced = self.eat_p("{");
        loop {
            match self.ident()?.as_str() {
                "states" => f.states = true,
                "messages" => f.messages = true,
                k => return self.err(format!("unknown mrtdump class '{k}'")),
            }
            if !self.eat_p(",") {
                break;
            }
        }
        if braced {
            self.expect_p("}")?;
        }
        Ok(f)
    }

    fn mrt_option(&mut self, m: &mut MrtConf) -> PResult<()> {
        if self.is_kw("filter") || self.is_kw("where") {
            m.filter = self.filter_spec()?;
            return self.end();
        }
        let kw = self.ident()?;
        match kw.as_str() {
            "table" => {
                m.table = match self.peek() {
                    Tok::Str(_) => self.string()?,
                    _ => self.ident()?,
                }
            }
            "filename" => m.filename = self.string()?,
            "period" => m.period = self.u32()?,
            "always" => {
                self.expect_kw("add")?;
                self.expect_kw("path")?;
                m.always_add_path = self.bool_opt()?;
            }
            _ => return self.err(format!("unknown mrt option '{kw}'")),
        }
        self.end()
    }

    fn bfd_option(&mut self, b: &mut BfdConf) -> PResult<()> {
        let kw = self.ident()?;
        match kw.as_str() {
            "interface" => {
                // interface patterns share one option set for single-hop sessions
                loop {
                    self.string()?;
                    if !self.eat_p(",") {
                        break;
                    }
                }
                let (mut o, mut a) = (b.single, b.single_auth.clone());
                self.bfd_opts(&mut o, &mut a)?;
                b.single = o;
                b.single_auth = a;
                Ok(())
            }
            "multihop" => {
                let (mut o, mut a) = (b.multi, b.multi_auth.clone());
                self.bfd_opts(&mut o, &mut a)?;
                b.multi = o;
                b.multi_auth = a;
                Ok(())
            }
            "neighbor" => {
                let mut n = BfdNeighbor { peer: self.ip()?, local: None, iface: None, multihop: false };
                loop {
                    if self.eat_kw("dev") {
                        n.iface = Some(self.string()?);
                    } else if self.eat_kw("local") {
                        n.local = Some(self.ip()?);
                    } else if self.eat_kw("multihop") {
                        n.multihop = self.bool_opt()?;
                    } else {
                        break;
                    }
                }
                b.neighbors.push(n);
                self.end()
            }
            "listen" => {
                self.expect_kw("address")?;
                b.listen = Some(self.ip()?);
                self.end()
            }
            "accept" | "strict" | "zero" => self.skip_stmt(),
            _ => self.err(format!("unknown bfd option '{kw}'")),
        }
    }
}
