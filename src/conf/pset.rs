//! Set literal parsing: `[ 1, 5..10, 10.0.0.0/8+, (65000, *), (1, 2, 3..5) ]`.

use super::lexer::Tok;
use super::parser::{PResult, Parser};
use crate::filter::*;
use crate::net::Prefix;

impl Parser {
    /// Parse after the opening `[`, through the closing `]`.
    pub fn set_body(&mut self) -> PResult<Set> {
        let mut s = Set::default();
        if self.eat_p("]") {
            return Ok(s);
        }
        loop {
            s.items.push(self.set_item()?);
            if self.eat_p("]") {
                return Ok(s);
            }
            self.expect_p(",")?;
        }
    }

    fn set_item(&mut self) -> PResult<SetItem> {
        if let Tok::Ip(_) = self.peek() {
            let ip = self.ip()?;
            if self.eat_p("/") {
                let l = self.num()? as u8;
                let p = ops::make_prefix(ip, l).or_else(|e| self.err(e))?;
                return self.prefix_pattern(p);
            }
            let hi = if self.eat_p("..") { self.ip()? } else { ip };
            return Ok(SetItem::Range(Value::Ip(ip), Value::Ip(hi)));
        }
        if self.eat_p("(") {
            return self.tuple_pattern();
        }
        // Enum constant / defined value / number
        if let Tok::Ident(n) = self.peek().clone() {
            if let Some(v) = enum_const(&n) {
                self.next();
                return Ok(SetItem::Range(v.clone(), v));
            }
            if let Some(v) = self.cfg.defines.get(&n).cloned() {
                if let Value::Set(inner) = &v {
                    // nested defined set: flatten first item only if single
                    if inner.items.len() == 1 {
                        self.next();
                        return Ok(inner.items[0].clone());
                    }
                }
                if !matches!(v, Value::Int(_)) {
                    self.next();
                    return Ok(match v {
                        Value::Prefix(p) => SetItem::Pfx(p, p.len, p.len),
                        v => SetItem::Range(v.clone(), v),
                    });
                }
            }
        }
        let a = self.num()? as i64;
        let b = if self.eat_p("..") { self.num()? as i64 } else { a };
        Ok(SetItem::Range(Value::Int(a), Value::Int(b)))
    }

    fn prefix_pattern(&mut self, p: Prefix) -> PResult<SetItem> {
        let max = p.afi().max_len();
        if self.eat_p("+") {
            return Ok(SetItem::Pfx(p, p.len, max));
        }
        if self.eat_p("-") {
            return Ok(SetItem::Ancestor(p));
        }
        if self.eat_p("{") {
            let lo = self.num()? as u8;
            self.expect_p(",")?;
            let hi = self.num()? as u8;
            self.expect_p("}")?;
            if lo < p.len || hi < lo || hi > max {
                return self.err("invalid prefix pattern range");
            }
            return Ok(SetItem::Pfx(p, lo, hi));
        }
        Ok(SetItem::Pfx(p, p.len, p.len))
    }

    /// One component of a pair/lc pattern: `*`, `n`, `n..m`.
    fn range_comp(&mut self, max: u32) -> PResult<(u32, u32)> {
        if self.eat_p("*") {
            return Ok((0, max));
        }
        let a = self.u32()?;
        let b = if self.eat_p("..") { self.u32()? } else { a };
        if a > max || b > max {
            return self.err("value out of range in set");
        }
        Ok((a, b))
    }

    fn tuple_pattern(&mut self) -> PResult<SetItem> {
        if let Tok::Ident(k) = self.peek().clone()
            && matches!(k.as_str(), "rt" | "ro" | "generic")
        {
            self.next();
            self.expect_p(",")?;
            let key = self.expr()?;
            self.expect_p(",")?;
            let (lo, hi) = self.range_comp(u32::MAX)?;
            self.expect_p(")")?;
            let mk = |p: &Parser, v: u32| -> PResult<Value> {
                let e = Expr::Ec(k.clone(), Box::new(key.clone()), Box::new(Expr::Const(Value::Int(v as i64))));
                eval_const(&e, &p.cfg.funcs).or_else(|e| p.err(e))
            };
            return Ok(SetItem::Range(mk(self, lo)?, mk(self, hi)?));
        }
        let a = self.range_comp(u32::MAX)?;
        self.expect_p(",")?;
        let b = self.range_comp(u32::MAX)?;
        if self.eat_p(")") {
            let clip = |x: (u32, u32)| (x.0.min(0xFFFF), x.1.min(0xFFFF));
            let (a, b) = (clip(a), clip(b));
            return Ok(SetItem::Pair(a.0, a.1, b.0, b.1));
        }
        self.expect_p(",")?;
        let c = self.range_comp(u32::MAX)?;
        self.expect_p(")")?;
        Ok(SetItem::Lc([a, b, c]))
    }
}
