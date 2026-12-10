//! `protocol babel` options (BIRD syntax).

use super::config::*;
use super::parser::{PResult, Parser};
use std::net::IpAddr;

impl Parser {
    pub fn babel_option(&mut self, b: &mut BabelConf) -> PResult<()> {
        let kw = self.ident()?;
        match kw.as_str() {
            "randomize" => {
                self.expect_kw("router")?;
                self.expect_kw("id")?;
                b.randomize_router_id = self.bool_opt()?;
            }
            "interface" => {
                let mut ic = BabelIfConf { patterns: self.iface_patterns()?, ..Default::default() };
                let braced = self.eat_p("{");
                if braced {
                    while !self.eat_p("}") {
                        self.babel_if_option(&mut ic)?;
                    }
                }
                b.ifaces.push(ic);
                if braced {
                    self.eat_p(";");
                    return Ok(());
                }
            }
            _ => return self.err(format!("unknown babel option '{kw}'")),
        }
        self.end()
    }

    fn babel_ms(&mut self) -> PResult<u32> {
        let ms = self.time_us()? / 1000;
        if !(10..=655_350).contains(&ms) {
            return self.err("babel interval must be 10 ms .. 655 s");
        }
        Ok(ms)
    }

    fn babel_if_option(&mut self, ic: &mut BabelIfConf) -> PResult<()> {
        let kw = self.ident()?;
        match kw.as_str() {
            "type" => {
                ic.wireless = match self.ident()?.as_str() {
                    "wired" => false,
                    "wireless" => true,
                    t => return self.err(format!("unknown babel interface type '{t}'")),
                }
            }
            "rxcost" => ic.rxcost = Some(self.u32()?.clamp(1, 65534) as u16),
            "limit" => ic.limit = self.u32()?.clamp(1, 16) as u8,
            "hello" | "update" => {
                self.expect_kw("interval")?;
                let ms = self.babel_ms()?;
                if kw == "hello" {
                    ic.hello_interval = ms;
                } else {
                    ic.update_interval = Some(ms);
                }
            }
            "port" => ic.port = self.u32()?.min(65535) as u16,
            "check" => {
                self.expect_kw("link")?;
                ic.check_link = self.bool_opt()?;
            }
            "next" => {
                self.expect_kw("hop")?;
                match self.ident()?.as_str() {
                    "ipv4" => match self.ip()? {
                        IpAddr::V4(a) => ic.next_hop_v4 = Some(a),
                        _ => return self.err("IPv4 address expected"),
                    },
                    "ipv6" => {
                        self.ip()?;
                    }
                    o => return self.err(format!("unknown next hop type '{o}'")),
                }
            }
            "extended" => {
                self.expect_kw("next")?;
                self.expect_kw("hop")?;
                ic.extended_next_hop = self.bool_opt()?;
            }
            "rx" | "tx" => {
                // buffer / class / priority socket tuning
                return self.skip_stmt();
            }
            "authentication" | "password" => {
                log::warn!("babel: MAC authentication (RFC 8967) is not supported yet; option ignored");
                return self.skip_stmt();
            }
            _ => return self.err(format!("unknown babel interface option '{kw}'")),
        }
        self.end()
    }
}
