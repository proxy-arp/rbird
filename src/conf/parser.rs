//! Recursive-descent parser: token helpers.

use super::config::Config;
use super::lexer::{Tok, Token, lex};
use crate::filter::Value;
use std::net::IpAddr;

pub struct Parser {
    pub toks: Vec<Token>,
    pub pos: usize,
    pub cfg: Config,
    /// Names of local variables in the current function/filter scope
    pub locals: Vec<Vec<String>>,
}

pub type PResult<T> = Result<T, String>;

impl Parser {
    pub fn new(src: &str) -> PResult<Parser> {
        Ok(Parser { toks: lex(src)?, pos: 0, cfg: Config::default(), locals: Vec::new() })
    }

    pub fn peek(&self) -> &Tok {
        &self.toks[self.pos].tok
    }
    pub fn peek_at(&self, n: usize) -> &Tok {
        &self.toks[(self.pos + n).min(self.toks.len() - 1)].tok
    }
    pub fn line(&self) -> usize {
        self.toks[self.pos].line
    }
    pub fn next(&mut self) -> Tok {
        let t = self.toks[self.pos].tok.clone();
        if self.pos < self.toks.len() - 1 {
            self.pos += 1;
        }
        t
    }
    pub fn err<T>(&self, m: impl std::fmt::Display) -> PResult<T> {
        Err(format!("line {}: {m}", self.line()))
    }

    pub fn is_p(&self, p: &str) -> bool {
        matches!(self.peek(), Tok::P(x) if *x == p)
    }
    pub fn eat_p(&mut self, p: &str) -> bool {
        if self.is_p(p) {
            self.next();
            true
        } else {
            false
        }
    }
    pub fn expect_p(&mut self, p: &str) -> PResult<()> {
        if self.eat_p(p) { Ok(()) } else { self.err(format!("expected '{p}', found {:?}", self.peek())) }
    }

    pub fn is_kw(&self, k: &str) -> bool {
        matches!(self.peek(), Tok::Ident(x) if x == k)
    }
    pub fn eat_kw(&mut self, k: &str) -> bool {
        if self.is_kw(k) {
            self.next();
            true
        } else {
            false
        }
    }
    pub fn expect_kw(&mut self, k: &str) -> PResult<()> {
        if self.eat_kw(k) { Ok(()) } else { self.err(format!("expected '{k}', found {:?}", self.peek())) }
    }

    pub fn ident(&mut self) -> PResult<String> {
        match self.next() {
            Tok::Ident(s) => Ok(s),
            t => self.err(format!("identifier expected, found {t:?}")),
        }
    }
    pub fn string(&mut self) -> PResult<String> {
        match self.next() {
            Tok::Str(s) => Ok(s),
            t => self.err(format!("string expected, found {t:?}")),
        }
    }

    /// Number, possibly given by a `define`d constant.
    pub fn num(&mut self) -> PResult<u64> {
        match self.next() {
            Tok::Num(n) => Ok(n),
            Tok::Ident(s) => match self.cfg.defines.get(&s) {
                Some(Value::Int(i)) if *i >= 0 => Ok(*i as u64),
                _ => self.err(format!("number expected, found '{s}'")),
            },
            Tok::P("(") => {
                // constant expression in parentheses
                self.pos -= 1;
                let e = self.expr()?;
                match crate::filter::eval_const(&e, &self.cfg.funcs) {
                    Ok(Value::Int(i)) if i >= 0 => Ok(i as u64),
                    _ => self.err("constant number expected"),
                }
            }
            t => self.err(format!("number expected, found {t:?}")),
        }
    }
    pub fn u32(&mut self) -> PResult<u32> {
        let n = self.num()?;
        u32::try_from(n).or_else(|_| self.err("number out of range"))
    }
    pub fn u16(&mut self) -> PResult<u16> {
        let n = self.num()?;
        u16::try_from(n).or_else(|_| self.err("number out of range"))
    }
    /// Time value in seconds; accepts optional unit `s`, `ms`, `us`.
    pub fn time(&mut self) -> PResult<u32> {
        let n = self.u32()?;
        if self.eat_kw("ms") {
            return Ok(n.div_ceil(1000));
        }
        if self.eat_kw("us") {
            return Ok(n.div_ceil(1_000_000));
        }
        self.eat_kw("s");
        Ok(n)
    }

    /// Time in microseconds; default unit seconds (BIRD: "20 ms", "1 s", "500 us").
    pub fn time_us(&mut self) -> PResult<u32> {
        let n = self.u32()? as u64;
        let us = if self.eat_kw("ms") {
            n * 1000
        } else if self.eat_kw("us") {
            n
        } else {
            self.eat_kw("s");
            n * 1_000_000
        };
        u32::try_from(us).or_else(|_| self.err("time out of range"))
    }

    pub fn ip(&mut self) -> PResult<IpAddr> {
        match self.next() {
            Tok::Ip(ip) => Ok(ip),
            Tok::Ident(s) => match self.cfg.defines.get(&s) {
                Some(Value::Ip(ip)) => Ok(*ip),
                _ => self.err(format!("IP address expected, found '{s}'")),
            },
            t => self.err(format!("IP address expected, found {t:?}")),
        }
    }

    /// Router ID: quad-dotted or number.
    pub fn quad(&mut self) -> PResult<u32> {
        match self.peek().clone() {
            Tok::Ip(IpAddr::V4(a)) => {
                self.next();
                Ok(a.into())
            }
            _ => self.u32(),
        }
    }

    pub fn prefix(&mut self) -> PResult<crate::net::Prefix> {
        let ip = self.ip()?;
        self.expect_p("/")?;
        let l = self.num()?;
        crate::filter::ops::make_prefix(ip, l as u8).or_else(|e| self.err(e))
    }

    /// Bool switch: `opt;` / `opt yes|no|on|off|true|false;`
    pub fn bool_opt(&mut self) -> PResult<bool> {
        let v = match self.peek() {
            Tok::Ident(s) => match s.as_str() {
                "yes" | "on" | "true" => Some(true),
                "no" | "off" | "false" => Some(false),
                _ => None,
            },
            _ => None,
        };
        if let Some(v) = v {
            self.next();
            return Ok(v);
        }
        Ok(true)
    }

    pub fn end(&mut self) -> PResult<()> {
        self.expect_p(";")
    }

    /// Skip a balanced block `{ ... }` (for unsupported sections).
    pub fn skip_block(&mut self) -> PResult<()> {
        self.expect_p("{")?;
        let mut d = 1;
        while d > 0 {
            match self.next() {
                Tok::P("{") => d += 1,
                Tok::P("}") => d -= 1,
                Tok::Eof => return self.err("unexpected end of file"),
                _ => {}
            }
        }
        Ok(())
    }
    /// Skip until `;` at current nesting level.
    pub fn skip_stmt(&mut self) -> PResult<()> {
        loop {
            match self.peek() {
                Tok::P(";") => {
                    self.next();
                    return Ok(());
                }
                Tok::P("{") => self.skip_block()?,
                Tok::Eof => return self.err("unexpected end of file"),
                _ => {
                    self.next();
                }
            }
        }
    }

    pub fn is_local(&self, n: &str) -> bool {
        self.locals.iter().any(|s| s.iter().any(|x| x == n))
    }
}
