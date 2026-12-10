//! `protocol ospf` options (BIRD syntax).

use super::config::*;
use super::parser::{PResult, Parser};
use crate::ospf::iface::IfType;
use crate::ospf::packet::{Auth, CryptoAlg};

impl Parser {
    pub fn ospf_option(&mut self, o: &mut OspfConf) -> PResult<()> {
        let kw = self.ident()?;
        match kw.as_str() {
            "rfc1583compat" => o.rfc1583 = self.bool_opt()?,
            "rfc5838" | "instance" | "tick" => {
                return self.skip_stmt();
            }
            "ecmp" => {
                let on = self.bool_opt()?;
                o.ecmp = if on { 16 } else { 1 };
                if self.eat_kw("limit") {
                    o.ecmp = self.u32()?.clamp(1, 64) as usize;
                }
            }
            "merge" => {
                self.expect_kw("external")?;
                o.merge_external = self.bool_opt()?;
            }
            "stub" => {
                self.expect_kw("router")?;
                o.stub_router = self.bool_opt()?;
            }
            "area" => {
                let mut a = OspfAreaConf { id: self.quad()?, summary: false, ..Default::default() };
                self.expect_p("{")?;
                while !self.eat_p("}") {
                    self.ospf_area_option(&mut a, o.v3)?;
                }
                if a.id == 0 && (a.stub || a.nssa) {
                    return self.err("the backbone area cannot be stub or NSSA");
                }
                o.areas.push(a);
                self.eat_p(";");
                return Ok(());
            }
            _ => return self.err(format!("unknown ospf option '{kw}'")),
        }
        self.end()
    }

    fn ospf_area_option(&mut self, a: &mut OspfAreaConf, v3: bool) -> PResult<()> {
        let kw = self.ident()?;
        match kw.as_str() {
            "stub" => {
                a.stub = self.bool_opt()?;
                if self.eat_kw("summary") {
                    a.summary = self.bool_opt()?;
                }
            }
            "nssa" => a.nssa = self.bool_opt()?,
            "summary" => a.summary = self.bool_opt()?,
            "default" => {
                if self.eat_kw("nssa") {
                    self.bool_opt()?;
                } else {
                    self.expect_kw("cost")?;
                    a.default_cost = Some(self.u32()?);
                }
            }
            "translator" => return self.skip_stmt(),
            "networks" => {
                self.expect_p("{")?;
                while !self.eat_p("}") {
                    let p = self.prefix()?;
                    let hidden = self.eat_kw("hidden");
                    self.eat_kw("external");
                    a.networks.push((p, hidden));
                    self.end()?;
                }
            }
            "stubnet" => {
                let p = self.prefix()?;
                let (mut hidden, mut cost) = (false, None);
                if self.eat_p("{") {
                    while !self.eat_p("}") {
                        match self.ident()?.as_str() {
                            "hidden" => hidden = self.bool_opt()?,
                            "summary" => {
                                self.bool_opt()?;
                            }
                            "cost" => cost = Some(self.u32()?),
                            x => return self.err(format!("unknown stubnet option '{x}'")),
                        }
                        self.end()?;
                    }
                } else {
                    hidden = self.eat_kw("hidden");
                }
                a.stubnets.push((p, hidden, cost));
            }
            "interface" => {
                let mut ic = OspfIfConf { patterns: self.iface_patterns()?, ..Default::default() };
                let braced = self.eat_p("{");
                if braced {
                    while !self.eat_p("}") {
                        self.ospf_if_option(&mut ic, v3)?;
                    }
                }
                ic.auth = match &ic.auth {
                    Auth::None => Auth::None,
                    Auth::Simple(_) => Auth::Simple(ic.passwords.first().map(|p| p.1.clone()).unwrap_or_default()),
                    Auth::Crypto(_) if ic.passwords.is_empty() => return self.err("cryptographic authentication needs a password"),
                    Auth::Crypto(_) => Auth::Crypto(ic.passwords.clone()),
                };
                a.ifaces.push(ic);
                if braced {
                    self.eat_p(";");
                    return Ok(());
                }
            }
            "virtual" => {
                log::warn!("ospf: virtual links are not supported yet; ignored");
                return self.skip_stmt();
            }
            _ => return self.err(format!("unknown ospf area option '{kw}'")),
        }
        self.end()
    }

    fn ospf_if_option(&mut self, ic: &mut OspfIfConf, v3: bool) -> PResult<()> {
        let kw = self.ident()?;
        match kw.as_str() {
            "cost" => ic.cost = self.u32()?.clamp(1, 65535) as u16,
            "stub" => ic.stub = self.bool_opt()?,
            "hello" => ic.hello = self.u32()?.clamp(1, 65535) as u16,
            "poll" => {
                self.u32()?;
            }
            "retransmit" => ic.retransmit = self.u32()?.max(1),
            "transmit" => {
                self.expect_kw("delay")?;
                ic.transmit_delay = self.u32()?.clamp(1, 65535) as u16;
            }
            "priority" => ic.priority = self.u32()?.min(255) as u8,
            "wait" => ic.wait = Some(self.u32()?.max(1)),
            "dead" => {
                if self.eat_kw("count") {
                    ic.dead_count = self.u32()?.max(1);
                } else {
                    ic.dead = Some(self.u32()?.max(1));
                }
            }
            "type" => {
                ic.typ = Some(match self.ident()?.as_str() {
                    "broadcast" | "bcast" => IfType::Broadcast,
                    "pointopoint" | "ptp" => IfType::PtP,
                    "pointomultipoint" | "ptmp" => IfType::PtMp,
                    t @ ("nonbroadcast" | "nbma") => return self.err(format!("ospf interface type '{t}' is not supported yet")),
                    t => return self.err(format!("unknown ospf interface type '{t}'")),
                })
            }
            "check" => {
                self.expect_kw("link")?;
                ic.check_link = self.bool_opt()?;
            }
            "bfd" => ic.bfd = self.bool_opt()?,
            "ttl" => {
                self.expect_kw("security")?;
                ic.ttl_security = self.bool_opt()?;
            }
            "ecmp" | "link" | "real" | "strict" | "ptp" | "rx" | "tx" | "neighbors" => return self.skip_stmt(),
            "authentication" => {
                ic.auth = match self.ident()?.as_str() {
                    "none" => Auth::None,
                    "simple" if !v3 => Auth::Simple(vec![]),
                    "cryptographic" => Auth::Crypto(vec![]),
                    a => return self.err(format!("unknown ospf authentication '{a}'")),
                }
            }
            "password" => {
                let pw = self.string()?.into_bytes();
                let (mut id, mut alg) = (1u8, CryptoAlg::Md5);
                if self.eat_p("{") {
                    while !self.eat_p("}") {
                        match self.ident()?.as_str() {
                            "id" => id = self.u32()?.clamp(0, 255) as u8,
                            "algorithm" => {
                                let a = self.ident()?;
                                alg = match (a.as_str(), if a == "keyed" || a == "hmac" { self.ident()? } else { String::new() }.as_str()) {
                                    ("keyed", "md5") => CryptoAlg::Md5,
                                    ("hmac", "sha1") => CryptoAlg::HmacSha1,
                                    ("hmac", "sha256") => CryptoAlg::HmacSha256,
                                    ("hmac", "sha384") => CryptoAlg::HmacSha384,
                                    ("hmac", "sha512") => CryptoAlg::HmacSha512,
                                    (x, y) => return self.err(format!("unsupported ospf algorithm '{x} {y}'")),
                                };
                            }
                            _ => {
                                // generate/accept from/to: key lifetimes are not enforced
                                while !self.is_p(";") {
                                    self.next();
                                }
                            }
                        }
                        self.end()?;
                    }
                }
                ic.passwords.push((id, pw, alg));
            }
            _ => return self.err(format!("unknown ospf interface option '{kw}'")),
        }
        self.end()
    }
}
