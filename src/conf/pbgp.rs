//! Channel and BGP option parsing.

use super::config::*;
use super::lexer::Tok;
use super::parser::{PResult, Parser};

impl Parser {
    pub fn channel_option(&mut self, ch: &mut ChannelConf) -> PResult<()> {
        let kw = self.ident()?;
        match kw.as_str() {
            "table" => ch.table = self.ident()?,
            "import" => {
                if self.eat_kw("limit") {
                    ch.import_limit = self.limit()?;
                } else if self.eat_kw("keep") {
                    self.expect_kw("filtered")?;
                    ch.import_keep_filtered = self.bool_opt()?;
                } else if self.eat_kw("table") {
                    ch.import_table = self.bool_opt()?;
                } else {
                    ch.import = self.filter_spec()?;
                }
            }
            "export" => {
                if self.eat_kw("limit") {
                    ch.export_limit = self.limit()?;
                } else if self.eat_kw("table") {
                    ch.export_table = self.bool_opt()?;
                } else {
                    ch.export = self.filter_spec()?;
                }
            }
            "receive" => {
                self.expect_kw("limit")?;
                ch.receive_limit = self.limit()?;
            }
            "preference" => ch.preference = Some(self.u32()?),
            "next" => {
                self.expect_kw("hop")?;
                if self.eat_kw("self") {
                    ch.next_hop_self = self.nh_mode()?;
                } else if self.eat_kw("keep") {
                    ch.next_hop_keep = self.nh_mode()?;
                } else if self.eat_kw("address") {
                    ch.next_hop_address = Some(self.ip()?);
                } else if self.eat_kw("prefer") {
                    ch.next_hop_prefer_global = self.eat_kw("global");
                } else {
                    return self.err("bad next hop option");
                }
            }
            "gateway" => {
                ch.gateway_recursive = Some(match self.ident()?.as_str() {
                    "recursive" => true,
                    "direct" => false,
                    g => return self.err(format!("bad gateway mode {g}")),
                })
            }
            "add" => {
                self.expect_kw("paths")?;
                ch.add_path = match self.peek() {
                    Tok::Ident(s) => match s.as_str() {
                        "rx" => AddPath::Rx,
                        "tx" => AddPath::Tx,
                        "off" | "no" => AddPath::Off,
                        _ => AddPath::Both,
                    },
                    _ => AddPath::Both,
                };
                if !self.is_p(";") {
                    self.next();
                }
            }
            "graceful" => {
                self.expect_kw("restart")?;
                ch.graceful_restart = Some(self.bool_opt()?);
            }
            "long" => {
                self.expect_kw("lived")?;
                if self.eat_kw("stale") {
                    self.expect_kw("time")?;
                    ch.llgr_stale_time = Some(self.time()?);
                } else {
                    self.expect_kw("graceful")?;
                    self.expect_kw("restart")?;
                    ch.llgr = Some(self.bool_opt()?);
                }
            }
            "extended" => {
                self.expect_kw("next")?;
                self.expect_kw("hop")?;
                ch.extended_next_hop = self.bool_opt()?;
            }
            "mandatory" => ch.mandatory = self.bool_opt()?,
            "secondary" => ch.secondary = self.bool_opt()?,
            "igp" => {
                self.expect_kw("table")?;
                ch.igp_table = Some(self.ident()?);
            }
            "rpki" => {
                self.expect_kw("reload")?;
                ch.rpki_reload = self.bool_opt()?;
            }
            _ => {
                log::warn!("line {}: channel option '{kw}' ignored", self.line());
                return self.skip_stmt();
            }
        }
        self.end()
    }

    fn nh_mode(&mut self) -> PResult<NextHopSelf> {
        Ok(if self.eat_kw("ebgp") {
            NextHopSelf::Ebgp
        } else if self.eat_kw("ibgp") {
            NextHopSelf::Ibgp
        } else if self.bool_opt()? {
            NextHopSelf::Yes
        } else {
            NextHopSelf::No
        })
    }


    fn as_num(&mut self) -> PResult<u32> {
        self.u32()
    }

    pub fn bgp_option(&mut self, b: &mut BgpConf) -> PResult<()> {
        let kw = self.ident()?;
        let two = |p: &mut Parser, k: &str| p.expect_kw(k);
        match kw.as_str() {
            "local" => {
                if self.eat_kw("role") {
                    b.local_role = Some(self.role()?);
                } else if self.eat_kw("port") {
                    b.local_port = self.u16()?;
                } else {
                    if let Tok::Ip(_) = self.peek() {
                        b.local_ip = Some(self.ip()?);
                    }
                    if self.eat_kw("port") {
                        b.local_port = self.u16()?;
                    }
                    if self.eat_kw("as") {
                        b.local_as = self.as_num()?;
                    }
                }
            }
            "neighbor" => {
                if self.eat_kw("range") {
                    b.neighbor_range = Some(self.prefix()?);
                } else if let Tok::Ip(_) = self.peek() {
                    b.neighbor_ip = Some(self.ip()?);
                    if self.eat_p("%") {
                        b.interface = Some(match self.next() {
                            Tok::Ident(s) | Tok::Str(s) => s,
                            t => return self.err(format!("interface expected, found {t:?}")),
                        });
                    }
                }
                if self.eat_kw("port") {
                    b.neighbor_port = self.u16()?;
                }
                if self.eat_kw("as") {
                    b.neighbor_as = Some(NeighborAs::Asn(self.as_num()?));
                } else if self.eat_kw("internal") {
                    b.neighbor_as = Some(NeighborAs::Internal);
                } else if self.eat_kw("external") {
                    b.neighbor_as = Some(NeighborAs::External);
                }
            }
            "interface" => b.interface = Some(self.string()?),
            "source" => {
                two(self, "address")?;
                b.local_ip = Some(self.ip()?);
            }
            "multihop" => b.multihop = Some(if let Tok::Num(_) = self.peek() { self.num()? as u8 } else { 64 }),
            "direct" => b.direct = true,
            "passive" => b.passive = self.bool_opt()?,
            "rr" => {
                if self.eat_kw("client") {
                    b.rr_client = self.bool_opt()?;
                } else {
                    two(self, "cluster")?;
                    two(self, "id")?;
                    b.rr_cluster_id = Some(self.quad()?);
                }
            }
            "rs" => {
                two(self, "client")?;
                b.rs_client = self.bool_opt()?;
            }
            "confederation" => {
                if self.eat_kw("member") {
                    b.confederation_member = self.bool_opt()?;
                } else {
                    b.confederation = Some(self.as_num()?);
                }
            }
            "hold" => {
                two(self, "time")?;
                b.hold_time = self.time()? as u16;
            }
            "startup" => {
                two(self, "hold")?;
                two(self, "time")?;
                b.startup_hold_time = self.time()? as u16;
            }
            "keepalive" => {
                two(self, "time")?;
                b.keepalive_time = Some(self.time()? as u16);
            }
            "min" => {
                if self.eat_kw("hold") {
                    two(self, "time")?;
                    b.min_hold_time = self.time()? as u16;
                } else {
                    two(self, "keepalive")?;
                    two(self, "time")?;
                    b.min_keepalive_time = self.time()? as u16;
                }
            }
            "connect" => {
                if self.eat_kw("retry") {
                    two(self, "time")?;
                    b.connect_retry_time = self.time()?;
                } else {
                    two(self, "delay")?;
                    two(self, "time")?;
                    b.connect_delay_time = self.time()?;
                }
            }
            "error" => {
                if self.eat_kw("wait") {
                    two(self, "time")?;
                    let a = self.time()?;
                    self.expect_p(",")?;
                    b.error_wait_time = (a, self.time()?);
                } else {
                    two(self, "forget")?;
                    two(self, "time")?;
                    b.error_forget_time = self.time()?;
                }
            }
            "disable" => {
                two(self, "after")?;
                if self.eat_kw("error") {
                    b.disable_after_error = self.bool_opt()?;
                } else {
                    two(self, "cease")?;
                    b.disable_after_cease = self.bool_opt()?;
                    if !self.is_p(";") {
                        self.skip_stmt()?;
                        return Ok(());
                    }
                }
            }
            "path" => {
                two(self, "metric")?;
                b.path_metric = self.bool_opt()?;
            }
            "med" => {
                two(self, "metric")?;
                b.med_metric = self.bool_opt()?;
            }
            "igp" => {
                two(self, "metric")?;
                b.igp_metric = self.bool_opt()?;
            }
            "prefer" => {
                two(self, "older")?;
                b.prefer_older = self.bool_opt()?;
            }
            "deterministic" => {
                two(self, "med")?;
                b.deterministic_med = self.bool_opt()?;
            }
            "default" => {
                if self.eat_kw("bgp_med") {
                    b.default_med = self.u32()?;
                } else {
                    two(self, "bgp_local_pref")?;
                    b.default_local_pref = self.u32()?;
                }
            }
            _ => return self.bgp_option2(kw, b),
        }
        self.end()
    }
}
