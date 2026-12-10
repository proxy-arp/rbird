//! `protocol radv` options (BIRD syntax).

use super::config::*;
use super::parser::{PResult, Parser};
use std::net::{IpAddr, Ipv6Addr};

impl Parser {
    pub fn radv_option(&mut self, r: &mut RadvConf) -> PResult<()> {
        let kw = self.ident()?;
        match kw.as_str() {
            "propagate" => {
                self.expect_kw("routes")?;
                r.propagate_routes = self.bool_opt()?;
            }
            "trigger" => {
                let p = self.prefix()?;
                if !p.addr.is_ipv6() {
                    return self.err("radv trigger must be an IPv6 prefix");
                }
                r.trigger = Some(p);
            }
            "rdnss" => return self.radv_rdnss(&mut r.rdnss),
            "dnssl" => return self.radv_dnssl(&mut r.dnssl),
            "interface" => {
                let mut ic = RadvIfConf { patterns: self.iface_patterns()?, ..Default::default() };
                let braced = self.eat_p("{");
                if braced {
                    while !self.eat_p("}") {
                        self.radv_if_option(&mut ic)?;
                    }
                }
                if ic.min_ra_int.is_some_and(|m| m * 4 > ic.max_ra_int * 3) {
                    return self.err("min ra interval must be at most 3/4 of max ra interval");
                }
                r.ifaces.push(ic);
                if braced {
                    self.eat_p(";");
                    return Ok(());
                }
            }
            _ => return self.err(format!("unknown radv option '{kw}'")),
        }
        self.end()
    }

    fn ip6(&mut self) -> PResult<Ipv6Addr> {
        match self.ip()? {
            IpAddr::V6(a) => Ok(a),
            _ => self.err("IPv6 address expected"),
        }
    }

    fn radv_pref(&mut self) -> PResult<i8> {
        Ok(match self.ident()?.as_str() {
            "low" => -1,
            "medium" => 0,
            "high" => 1,
            p => return self.err(format!("unknown preference '{p}'")),
        })
    }

    /// `lifetime [mult] N`; `mult 3` is the default (3 * max ra interval).
    fn radv_lifetime(&mut self) -> PResult<Option<u32>> {
        if self.eat_kw("mult") {
            let m = self.u32()?;
            if m != 3 {
                log::warn!("radv: 'lifetime mult {m}' is approximated as {m} * 600 s");
                return Ok(Some(m * 600));
            }
            return Ok(None);
        }
        Ok(Some(self.time()?))
    }

    fn radv_rdnss(&mut self, v: &mut Vec<RadvRdnss>) -> PResult<()> {
        let mut d = RadvRdnss::default();
        if self.eat_p("{") {
            while !self.eat_p("}") {
                match self.ident()?.as_str() {
                    "lifetime" => d.lifetime = self.radv_lifetime()?,
                    "ns" => d.servers.push(self.ip6()?),
                    o => return self.err(format!("unknown rdnss option '{o}'")),
                }
                self.end()?;
            }
        } else {
            d.servers.push(self.ip6()?);
        }
        v.push(d);
        self.end()
    }

    fn radv_dnssl(&mut self, v: &mut Vec<RadvDnssl>) -> PResult<()> {
        let mut d = RadvDnssl::default();
        if self.eat_p("{") {
            while !self.eat_p("}") {
                match self.ident()?.as_str() {
                    "lifetime" => d.lifetime = self.radv_lifetime()?,
                    "domain" => d.domains.push(self.string()?),
                    o => return self.err(format!("unknown dnssl option '{o}'")),
                }
                self.end()?;
            }
        } else {
            d.domains.push(self.string()?);
        }
        v.push(d);
        self.end()
    }

    fn radv_if_option(&mut self, ic: &mut RadvIfConf) -> PResult<()> {
        let kw = self.ident()?;
        match kw.as_str() {
            "max" | "min" if self.is_kw("ra") => {
                self.expect_kw("ra")?;
                self.expect_kw("interval")?;
                let t = self.time()?;
                if kw == "max" {
                    if !(4..=1800).contains(&t) {
                        return self.err("max ra interval must be 4..1800");
                    }
                    ic.max_ra_int = t;
                } else {
                    ic.min_ra_int = Some(t.max(3));
                }
            }
            "min" => {
                self.expect_kw("delay")?;
                ic.min_delay = self.time()?.max(1);
            }
            "solicited" => {
                self.expect_kw("ra")?;
                self.expect_kw("unicast")?;
                ic.solicited_unicast = self.bool_opt()?;
            }
            "managed" => ic.managed = self.bool_opt()?,
            "other" => {
                self.expect_kw("config")?;
                ic.other_config = self.bool_opt()?;
            }
            "link" => {
                self.expect_kw("mtu")?;
                ic.link_mtu = self.u32()?;
            }
            "reachable" => {
                self.expect_kw("time")?;
                ic.reachable_time = self.u32()?.min(3_600_000);
            }
            "retrans" => {
                self.expect_kw("timer")?;
                ic.retrans_timer = self.u32()?;
            }
            "current" => {
                self.expect_kw("hop")?;
                self.expect_kw("limit")?;
                ic.hop_limit = self.u32()?.min(255) as u8;
            }
            "prefix" | "route" if self.is_kw("linger") => {
                self.expect_kw("linger")?;
                self.expect_kw("time")?;
                self.time()?;
            }
            "default" | "route" => {
                let is_def = kw == "default";
                if self.eat_kw("preference") {
                    let p = self.radv_pref()?;
                    if is_def {
                        ic.default_preference = p;
                    }
                } else {
                    self.expect_kw("lifetime")?;
                    let l = self.time()?;
                    let sens = if self.eat_kw("sensitive") { Some(self.bool_opt()?) } else { None };
                    if is_def {
                        ic.default_lifetime = Some(l.min(9000));
                        ic.default_sensitive = sens.unwrap_or(ic.default_sensitive);
                    } else {
                        ic.route_lifetime = Some(l);
                        ic.route_sensitive = sens.unwrap_or(ic.route_sensitive);
                    }
                }
            }
            "prefix" => {
                let mut pc = RadvPrefixConf::new(self.prefix()?);
                if self.eat_p("{") {
                    while !self.eat_p("}") {
                        match self.ident()?.as_str() {
                            "skip" => pc.skip = self.bool_opt()?,
                            "onlink" => pc.onlink = self.bool_opt()?,
                            "autonomous" => pc.autonomous = self.bool_opt()?,
                            w @ ("valid" | "preferred") => {
                                self.expect_kw("lifetime")?;
                                let t = self.time()?;
                                if self.eat_kw("sensitive") {
                                    self.bool_opt()?;
                                }
                                if w == "valid" { pc.valid = t } else { pc.preferred = t }
                            }
                            o => return self.err(format!("unknown radv prefix option '{o}'")),
                        }
                        self.end()?;
                    }
                }
                if pc.preferred > pc.valid {
                    return self.err("preferred lifetime must not exceed valid lifetime");
                }
                ic.prefixes.push(pc);
            }
            "rdnss" if self.is_kw("local") => {
                self.expect_kw("local")?;
                ic.rdnss_local = self.bool_opt()?;
            }
            "dnssl" if self.is_kw("local") => {
                self.expect_kw("local")?;
                ic.dnssl_local = self.bool_opt()?;
            }
            "rdnss" => return self.radv_rdnss(&mut ic.rdnss),
            "dnssl" => return self.radv_dnssl(&mut ic.dnssl),
            _ => return self.err(format!("unknown radv interface option '{kw}'")),
        }
        self.end()
    }
}
