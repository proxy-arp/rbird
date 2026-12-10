//! Filter expression parsing.

use super::lexer::Tok;
use super::parser::{PResult, Parser};
use crate::filter::*;
use std::sync::Arc;

fn bin(op: BinOp, a: Expr, b: Expr) -> Expr {
    Expr::Bin(op, Box::new(a), Box::new(b))
}

impl Parser {
    pub fn expr(&mut self) -> PResult<Expr> {
        let mut l = self.expr_and()?;
        while self.eat_p("||") {
            l = bin(BinOp::Or, l, self.expr_and()?);
        }
        Ok(l)
    }
    fn expr_and(&mut self) -> PResult<Expr> {
        let mut l = self.expr_cmp()?;
        while self.eat_p("&&") {
            l = bin(BinOp::And, l, self.expr_cmp()?);
        }
        Ok(l)
    }
    fn expr_cmp(&mut self) -> PResult<Expr> {
        let l = self.expr_add()?;
        let op = match self.peek() {
            Tok::P("=") | Tok::P("==") => BinOp::Eq,
            Tok::P("!=") => BinOp::Ne,
            Tok::P("<") => BinOp::Lt,
            Tok::P("<=") => BinOp::Le,
            Tok::P(">") => BinOp::Gt,
            Tok::P(">=") => BinOp::Ge,
            Tok::P("~") => BinOp::Match,
            Tok::P("!~") => BinOp::NotMatch,
            _ => return Ok(l),
        };
        self.next();
        Ok(bin(op, l, self.expr_add()?))
    }
    fn expr_add(&mut self) -> PResult<Expr> {
        let mut l = self.expr_mul()?;
        loop {
            let op = match self.peek() {
                Tok::P("+") if !self.is_empty_marker() => BinOp::Add,
                Tok::P("-") if !self.is_empty_marker() => BinOp::Sub,
                Tok::P("|") => BinOp::BitOr,
                Tok::P("&") => BinOp::BitAnd,
                _ => return Ok(l),
            };
            self.next();
            l = bin(op, l, self.expr_mul()?);
        }
    }
    fn expr_mul(&mut self) -> PResult<Expr> {
        let mut l = self.expr_unary()?;
        loop {
            let op = match self.peek() {
                Tok::P("*") => BinOp::Mul,
                Tok::P("/") => BinOp::Div,
                Tok::P("%") => BinOp::Mod,
                _ => return Ok(l),
            };
            self.next();
            l = bin(op, l, self.expr_unary()?);
        }
    }
    pub fn expr_unary(&mut self) -> PResult<Expr> {
        if self.eat_p("!") {
            return Ok(Expr::Not(Box::new(self.expr_unary()?)));
        }
        if self.is_p("-") && !self.is_empty_marker() {
            self.next();
            return Ok(Expr::Neg(Box::new(self.expr_unary()?)));
        }
        let mut e = self.primary()?;
        while self.eat_p(".") {
            let m = self.ident()?;
            let args = if self.eat_p("(") { self.args()? } else { vec![] };
            e = Expr::Method(Box::new(e), m, args);
        }
        Ok(e)
    }

    pub fn args(&mut self) -> PResult<Vec<Expr>> {
        let mut v = Vec::new();
        if self.eat_p(")") {
            return Ok(v);
        }
        loop {
            v.push(self.expr()?);
            if self.eat_p(")") {
                return Ok(v);
            }
            self.expect_p(",")?;
        }
    }

    /// `+empty+`, `-empty-`, `--empty--`, `---empty---`
    fn is_empty_marker(&self) -> bool {
        let mut i = 0;
        let c = match self.peek() {
            Tok::P(p @ ("+" | "-")) => *p,
            _ => return false,
        };
        while matches!(self.peek_at(i), Tok::P(p) if *p == c) {
            i += 1;
        }
        matches!(self.peek_at(i), Tok::Ident(s) if s == "empty")
    }

    fn primary(&mut self) -> PResult<Expr> {
        if self.is_empty_marker() {
            let Tok::P(c) = self.next() else { unreachable!() };
            let mut n = 1;
            while self.eat_p(c) {
                n += 1;
            }
            self.expect_kw("empty")?;
            for _ in 0..n {
                self.expect_p(c)?;
            }
            return Ok(Expr::Const(match (c, n) {
                ("+", _) => Value::Path(crate::attrs::AsPath::new()),
                (_, 1) => Value::Clist(vec![]),
                (_, 2) => Value::EcList(vec![]),
                _ => Value::LcList(vec![]),
            }));
        }
        match self.next() {
            Tok::Num(n) => Ok(Expr::Const(Value::Int(n as i64))),
            Tok::Str(s) => Ok(Expr::Const(Value::Str(s))),
            Tok::Ip(ip) => {
                if self.is_p("/") && matches!(self.peek_at(1), Tok::Num(_)) {
                    self.next();
                    let l = self.num()?;
                    let p = ops::make_prefix(ip, l as u8).or_else(|e| self.err(e))?;
                    Ok(Expr::Const(Value::Prefix(p)))
                } else {
                    Ok(Expr::Const(Value::Ip(ip)))
                }
            }
            Tok::P("(") => self.paren(),
            Tok::P("[") => {
                if self.eat_p("=") {
                    return self.path_mask();
                }
                Ok(Expr::Const(Value::Set(Arc::new(self.set_body()?))))
            }
            Tok::Ident(s) => self.ident_expr(s),
            t => self.err(format!("unexpected {t:?} in expression")),
        }
    }

    fn paren(&mut self) -> PResult<Expr> {
        // (rt, a, b) extended community
        if let Tok::Ident(k) = self.peek().clone()
            && matches!(k.as_str(), "rt" | "ro" | "generic" | "unknown")
            && matches!(self.peek_at(1), Tok::P(",") | Tok::Num(_))
        {
            self.next();
            let kind = if k == "unknown" { self.num()?.to_string() } else { k };
            self.expect_p(",")?;
            let a = self.expr()?;
            self.expect_p(",")?;
            let b = self.expr()?;
            self.expect_p(")")?;
            return Ok(Expr::Ec(kind, Box::new(a), Box::new(b)));
        }
        let a = self.expr()?;
        if self.eat_p(")") {
            return Ok(a);
        }
        self.expect_p(",")?;
        let b = self.expr()?;
        if self.eat_p(")") {
            return Ok(Expr::Pair(Box::new(a), Box::new(b)));
        }
        self.expect_p(",")?;
        let c = self.expr()?;
        self.expect_p(")")?;
        Ok(Expr::Lc(Box::new(a), Box::new(b), Box::new(c)))
    }

    fn path_mask(&mut self) -> PResult<Expr> {
        let mut items = Vec::new();
        loop {
            if self.eat_p("=") {
                self.expect_p("]")?;
                return Ok(Expr::PathMask(items));
            }
            if self.eat_p("*") {
                items.push(MaskE::Star);
            } else if self.eat_p("?") {
                items.push(MaskE::Question);
            } else {
                let a = self.expr_unary()?;
                if self.eat_p("..") {
                    let b = self.expr_unary()?;
                    items.push(MaskE::Range(a, b));
                } else {
                    items.push(MaskE::Expr(a));
                }
            }
        }
    }

    fn ident_expr(&mut self, s: String) -> PResult<Expr> {
        match s.as_str() {
            "true" | "TRUE" => return Ok(Expr::Const(Value::Bool(true))),
            "false" | "FALSE" => return Ok(Expr::Const(Value::Bool(false))),
            "defined" => {
                self.expect_p("(")?;
                let a = self.ident()?;
                let id = AttrId::from_name(&a).ok_or_else(|| format!("unknown attribute {a}"))?;
                self.expect_p(")")?;
                return Ok(Expr::Defined(id));
            }
            _ => {}
        }
        if self.is_local(&s) {
            return Ok(Expr::Var(s));
        }
        if self.is_p("(") {
            self.next();
            let a = self.args()?;
            return Ok(Expr::Call(s, a));
        }
        if let Some(a) = AttrId::from_name(&s) {
            return Ok(Expr::Attr(a));
        }
        if let Some(v) = enum_const(&s) {
            return Ok(Expr::Const(v));
        }
        if self.cfg.roa_tables.iter().any(|(n, _)| *n == s) {
            return Ok(Expr::Const(crate::filter::Value::Str(s)));
        }
        if let Some(v) = self.cfg.defines.get(&s) {
            return Ok(Expr::Const(v.clone()));
        }
        self.err(format!("unknown symbol '{s}'"))
    }
}
