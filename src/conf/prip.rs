//! `protocol rip` options.

use super::config::*;
use super::parser::{PResult, Parser};
use crate::rip::packet::Auth;

impl Parser {
    /// Comma-separated interface patterns: `"eth*", "-eth1"` (or none = all).
    pub fn iface_patterns(&mut self) -> PResult<Vec<String>> {
        let mut v = Vec::new();
        while matches!(self.peek(), super::lexer::Tok::Str(_)) {
            v.push(self.string()?);
            if !self.eat_p(",") {
                break;
            }
        }
        Ok(v)
    }

    pub fn rip_option(&mut self, r: &mut RipConf) -> PResult<()> {
        let kw = self.ident()?;
        match kw.as_str() {
            "infinity" => r.infinity = self.u32()?.clamp(2, 255) as u8,
            "ecmp" => {
                log::warn!("rip: ecmp is not supported yet; using single best path");
                return self.skip_stmt();
            }
            "interface" => {
                let mut ic = RipIfConf { patterns: self.iface_patterns()?, ..Default::default() };
                if r.ng {
                    ic.version = 1;
                }
                let braced = self.eat_p("{");
                if braced {
                    while !self.eat_p("}") {
                        self.rip_if_option(&mut ic, r.ng)?;
                    }
                }
                r.ifaces.push(ic);
                if braced {
                    self.eat_p(";");
                    return Ok(());
                }
            }
            _ => return self.err(format!("unknown rip option '{kw}'")),
        }
        self.end()
    }

    fn rip_if_option(&mut self, ic: &mut RipIfConf, ng: bool) -> PResult<()> {
        let kw = self.ident()?;
        match kw.as_str() {
            "metric" => ic.metric = self.u32()?.clamp(1, 255) as u8,
            "mode" => {
                ic.broadcast = match self.ident()?.as_str() {
                    "broadcast" if !ng => true,
                    "multicast" => false,
                    m => return self.err(format!("unsupported rip mode '{m}'")),
                }
            }
            "passive" => ic.passive = self.bool_opt()?,
            "version" => {
                if self.eat_kw("only") {
                    ic.version_only = self.bool_opt()?;
                } else {
                    let v = self.u32()?;
                    if ng || !(1..=2).contains(&v) {
                        return self.err("rip version must be 1 or 2");
                    }
                    ic.version = v as u8;
                    ic.version_only |= self.eat_kw("only");
                }
            }
            "split" => {
                self.expect_kw("horizon")?;
                ic.split_horizon = self.bool_opt()?;
            }
            "poison" => {
                self.expect_kw("reverse")?;
                ic.poison_reverse = self.bool_opt()?;
            }
            "check" => {
                if self.eat_kw("zero") {
                    ic.check_zero = self.bool_opt()?;
                } else {
                    self.expect_kw("link")?;
                    self.bool_opt()?;
                }
            }
            "update" | "timeout" | "garbage" => {
                self.expect_kw("time")?;
                let t = self.time()?.max(1);
                match kw.as_str() {
                    "update" => ic.update_time = t,
                    "timeout" => ic.timeout_time = t,
                    _ => ic.garbage_time = t,
                }
            }
            "port" => ic.port = Some(self.u32()?.min(65535) as u16),
            "authentication" => {
                ic.auth = match self.ident()?.as_str() {
                    "none" => Auth::None,
                    "plaintext" => Auth::Plain(vec![]),
                    "cryptographic" => Auth::Md5(vec![]),
                    a => return self.err(format!("unknown rip authentication '{a}'")),
                }
            }
            "password" => {
                let pw = self.string()?.into_bytes();
                let mut id = 1u8;
                if self.eat_p("{") {
                    while !self.eat_p("}") {
                        let k = self.ident()?;
                        match k.as_str() {
                            "id" => id = self.u32()?.min(255) as u8,
                            "algorithm" => {
                                let a = self.ident()?;
                                if a != "keyed" || !self.eat_kw("md5") {
                                    return self.err("rip: only keyed md5 is supported");
                                }
                            }
                            _ => {
                                self.skip_stmt()?;
                                continue;
                            }
                        }
                        self.end()?;
                    }
                }
                if pw.len() > 16 {
                    return self.err("rip password longer than 16 characters");
                }
                match &mut ic.auth {
                    Auth::Plain(p) => *p = pw,
                    Auth::Md5(keys) => keys.push((id, pw)),
                    Auth::None => return self.err("rip: password needs `authentication plaintext|cryptographic` first"),
                }
                if self.eat_p(";") || self.is_p("}") {
                    return Ok(());
                }
            }
            "tx" | "rx" | "ttl" | "demand" | "bfd" => {
                log::warn!("rip: interface option '{kw}' ignored");
                return self.skip_stmt();
            }
            _ => return self.err(format!("unknown rip interface option '{kw}'")),
        }
        self.end()
    }
}
