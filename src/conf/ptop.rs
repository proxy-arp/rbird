//! Top-level configuration parsing.

use super::config::*;
use super::lexer::Tok;
use super::parser::{PResult, Parser};
use crate::filter::*;
use crate::net::Afi;
use std::sync::Arc;

pub fn parse_config(src: &str) -> PResult<Config> {
    let mut p = Parser::new(src)?;
    while *p.peek() != Tok::Eof {
        p.top()?;
    }
    Ok(p.cfg)
}

impl Parser {
    fn top(&mut self) -> PResult<()> {
        let kw = self.ident()?;
        match kw.as_str() {
            "router" => {
                self.expect_kw("id")?;
                if self.eat_kw("from") {
                    self.skip_stmt()?; // `router id from ...` not applicable
                    return Ok(());
                }
                self.cfg.router_id = Some(self.quad()?);
                self.end()
            }
            "hostname" => {
                self.cfg.hostname = Some(self.string()?);
                self.end()
            }
            "define" => {
                let n = self.ident()?;
                self.expect_p("=")?;
                let e = self.expr()?;
                let v = eval_const(&e, &self.cfg.funcs).or_else(|e| self.err(e))?;
                self.cfg.defines.insert(n, v);
                self.end()
            }
            "roa4" | "roa6" => {
                let afi = if kw == "roa4" { Afi::Ipv4 } else { Afi::Ipv6 };
                self.expect_kw("table")?;
                let n = self.ident()?;
                if self.is_p("{") {
                    self.skip_block()?;
                }
                if self.cfg.roa_tables.iter().any(|(x, _)| *x == n) || self.cfg.tables.iter().any(|(x, _)| *x == n) {
                    return self.err(format!("duplicate table name '{n}'"));
                }
                self.cfg.roa_tables.push((n, afi));
                self.end()
            }
            "ipv4" | "ipv6" => {
                let afi = if kw == "ipv4" { Afi::Ipv4 } else { Afi::Ipv6 };
                self.expect_kw("table")?;
                let n = self.ident()?;
                if self.is_p("{") {
                    self.skip_block()?;
                }
                self.cfg.tables.push((n, afi));
                self.end()
            }
            "log" => self.log_stmt(),
            "debug" => {
                if self.eat_kw("protocols") {
                    self.cfg.debug_protocols = !matches!(self.peek(), Tok::Ident(s) if s == "off");
                }
                self.skip_stmt()
            }
            "graceful" => {
                self.expect_kw("restart")?;
                self.expect_kw("wait")?;
                self.cfg.graceful_restart_wait = Some(self.time()?);
                self.end()
            }
            "cli" => {
                self.cfg.cli_listen = Some(self.string()?);
                self.end()
            }
            "filter" => self.filter_def(),
            "function" => self.function_def(),
            "protocol" => self.protocol(false),
            "template" => self.protocol(true),
            "mrtdump" => {
                if self.eat_kw("protocols") {
                    self.cfg.mrtdump = self.mrt_flags()?;
                } else {
                    self.cfg.mrtdump_file = Some(self.string()?);
                }
                self.end()
            }
            "timeformat" | "attribute" | "include" | "watchdog" | "vpn4"
            | "vpn6" | "flow4" | "flow6" | "mpls" => {
                log::warn!("config: '{kw}' ignored");
                self.skip_stmt()
            }
            _ => self.err(format!("unknown keyword '{kw}'")),
        }
    }

    fn log_stmt(&mut self) -> PResult<()> {
        let dest = match self.next() {
            Tok::Str(s) => s,
            Tok::Ident(s) if s == "stderr" || s == "syslog" => {
                if s == "syslog" && self.eat_kw("name") {
                    self.string()?;
                }
                s
            }
            t => return self.err(format!("log destination expected, found {t:?}")),
        };
        // optional size limit for file logs: `log "f" 1000000 "f.old" all;`
        if let Tok::Num(_) = self.peek() {
            self.next();
            self.string()?;
        }
        let mut classes = Vec::new();
        if self.eat_kw("all") {
            classes.push("all".into());
        } else if self.eat_p("{") {
            while !self.eat_p("}") {
                classes.push(self.ident()?);
                self.eat_p(",");
            }
        }
        self.cfg.logs.push(LogTarget { dest, classes });
        self.end()
    }

    fn filter_def(&mut self) -> PResult<()> {
        let n = self.ident()?;
        self.locals.push(Vec::new());
        let mut pre = Vec::new();
        while self.is_type() {
            pre.push(self.stmt()?);
        }
        let body = self.block();
        self.locals.pop();
        pre.extend(body?);
        self.cfg.filters.insert(n.clone(), Filter::Named(n, Arc::new(pre)));
        Ok(())
    }

    fn function_def(&mut self) -> PResult<()> {
        let n = self.ident()?;
        self.expect_p("(")?;
        let mut params = Vec::new();
        while !self.eat_p(")") {
            self.type_name()?;
            params.push(self.ident()?);
            if !self.eat_p(";") {
                self.eat_p(",");
            }
        }
        if self.eat_p("->") {
            self.type_name()?;
        }
        self.locals.push(params.clone());
        // Register before body so recursion parses as a call
        self.cfg.funcs.insert(n.clone(), Arc::new(Function { name: n.clone(), params: params.clone(), body: vec![] }));
        let mut pre = Vec::new();
        while self.is_type() {
            match self.stmt() {
                Ok(s) => pre.push(s),
                Err(e) => {
                    self.locals.pop();
                    return Err(e);
                }
            }
        }
        let body = self.block();
        self.locals.pop();
        pre.extend(body?);
        self.cfg.funcs.insert(n.clone(), Arc::new(Function { name: n, params, body: pre }));
        Ok(())
    }

    /// `all` | `none` | `filter NAME` | `filter { ... }` | `where EXPR`
    pub fn filter_spec(&mut self) -> PResult<Filter> {
        if self.eat_kw("all") {
            return Ok(Filter::AcceptAll);
        }
        if self.eat_kw("none") {
            return Ok(Filter::RejectAll);
        }
        if self.eat_kw("where") {
            self.locals.push(Vec::new());
            let e = self.expr();
            self.locals.pop();
            return Ok(Filter::Where(Arc::new(e?)));
        }
        self.expect_kw("filter")?;
        if self.is_p("{") {
            self.locals.push(Vec::new());
            let b = self.block();
            self.locals.pop();
            return Ok(Filter::Inline(Arc::new(b?)));
        }
        let n = self.ident()?;
        match self.cfg.filters.get(&n) {
            Some(f) => Ok(f.clone()),
            None => self.err(format!("unknown filter '{n}'")),
        }
    }
}
