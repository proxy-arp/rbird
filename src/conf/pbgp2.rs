//! More BGP options.

use super::config::*;
use super::parser::{PResult, Parser};

impl Parser {
    pub fn role(&mut self) -> PResult<u8> {
        Ok(match self.ident()?.as_str() {
            "provider" => 0,
            "rs_server" => 1,
            "rs_client" => 2,
            "customer" => 3,
            "peer" => 4,
            r => return self.err(format!("unknown role {r}")),
        })
    }

    pub fn bgp_option2(&mut self, kw: String, b: &mut BgpConf) -> PResult<()> {
        let two = |p: &mut Parser, k: &str| p.expect_kw(k);
        match kw.as_str() {
            "capabilities" => b.capabilities = self.bool_opt()?,
            "advertise" => {
                if self.eat_kw("hostname") {
                    b.advertise_hostname = self.bool_opt()?;
                } else {
                    two(self, "ipv4")?;
                    b.advertise_ipv4 = self.bool_opt()?;
                }
            }
            "enable" => {
                if self.eat_kw("route") {
                    two(self, "refresh")?;
                    b.enable_route_refresh = self.bool_opt()?;
                } else if self.eat_kw("enhanced") {
                    two(self, "route")?;
                    two(self, "refresh")?;
                    b.enable_enhanced_route_refresh = self.bool_opt()?;
                } else if self.eat_kw("as4") {
                    b.enable_as4 = self.bool_opt()?;
                } else {
                    two(self, "extended")?;
                    two(self, "messages")?;
                    b.enable_extended_messages = self.bool_opt()?;
                }
            }
            "graceful" => {
                two(self, "restart")?;
                if self.eat_kw("time") {
                    b.graceful_restart_time = self.time()? as u16;
                } else {
                    b.graceful_restart = self.gr_mode2()?;
                }
            }
            "long" => {
                two(self, "lived")?;
                if self.eat_kw("stale") {
                    two(self, "time")?;
                    b.llgr_stale_time = self.time()?;
                } else {
                    two(self, "graceful")?;
                    two(self, "restart")?;
                    b.llgr = self.gr_mode2()?;
                }
            }
            "interpret" => {
                two(self, "communities")?;
                b.interpret_communities = self.bool_opt()?;
            }
            "allow" => {
                if self.eat_kw("local") {
                    if self.eat_kw("as") {
                        b.allow_local_as = Some(if let super::lexer::Tok::Num(_) = self.peek() {
                            self.u32()?
                        } else {
                            1
                        });
                    } else {
                        two(self, "pref")?;
                        b.allow_local_pref = self.bool_opt()?;
                    }
                } else if self.eat_kw("as") {
                    two(self, "sets")?;
                    b.allow_as_sets = self.bool_opt()?;
                } else if self.eat_kw("bgp_local_pref") {
                    b.allow_local_pref = self.bool_opt()?;
                } else {
                    two(self, "bgp_med")?;
                    b.allow_med = self.bool_opt()?;
                }
            }
            "enforce" => {
                two(self, "first")?;
                two(self, "as")?;
                b.enforce_first_as = self.bool_opt()?;
            }
            "password" => {
                b.password = Some(self.string()?);
                if !crate::os::HAS_MD5 {
                    log::warn!("TCP-MD5 needs Linux; password will not be applied on this system");
                }
            }
            "ttl" => {
                two(self, "security")?;
                b.ttl_security = self.bool_opt()?;
            }
            "check" => {
                two(self, "link")?;
                b.check_link = self.bool_opt()?;
            }
            "bfd" => {
                b.bfd_graceful = self.eat_kw("graceful");
                b.bfd = b.bfd_graceful || !self.eat_kw("off");
                self.eat_kw("on");
                if !self.is_p(";") {
                    return self.skip_stmt();
                }
            }
            "require" => {
                if self.eat_kw("roles") {
                    b.require_roles = self.bool_opt()?;
                } else {
                    log::warn!("require option ignored");
                    return self.skip_stmt();
                }
            }
            "strict" => {
                two(self, "bind")?;
                b.strict_bind = self.bool_opt()?;
            }
            "free" => {
                two(self, "bind")?;
                b.free_bind = self.bool_opt()?;
            }
            "dynamic" => {
                two(self, "name")?;
                if self.eat_kw("digits") {
                    b.dynamic_name_digits = self.num()? as u8;
                } else {
                    b.dynamic_name = Some(self.string()?);
                }
            }
            _ => {
                log::warn!("line {}: BGP option '{kw}' ignored", self.line());
                return self.skip_stmt();
            }
        }
        self.end()
    }

    fn gr_mode2(&mut self) -> PResult<GrMode> {
        if self.eat_kw("aware") {
            return Ok(GrMode::Aware);
        }
        Ok(if self.bool_opt()? { GrMode::On } else { GrMode::Off })
    }
}
