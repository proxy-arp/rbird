//! Filter statement parsing.

use super::lexer::Tok;
use super::parser::{PResult, Parser};
use crate::filter::*;
use std::sync::Arc;

const TYPES: &[&str] = &[
    "int", "bool", "ip", "prefix", "pair", "quad", "ec", "lc", "string", "bgppath", "clist", "eclist", "lclist",
    "bgpmask", "rd", "enum", "bytestring",
];

const MUTATORS: &[&str] = &["add", "delete", "filter", "prepend", "empty"];

impl Parser {
    pub fn is_type(&self) -> bool {
        matches!(self.peek(), Tok::Ident(s) if TYPES.contains(&s.as_str()))
    }

    /// Parse a type name, e.g. `int`, `prefix set`.
    pub fn type_name(&mut self) -> PResult<String> {
        let t = self.ident()?;
        if self.eat_kw("set") {
            return Ok(format!("{t} set"));
        }
        Ok(t)
    }

    pub fn declare(&mut self, n: &str) {
        if let Some(s) = self.locals.last_mut() {
            s.push(n.to_string());
        }
    }

    /// `{ stmts }` with its own scope.
    pub fn block(&mut self) -> PResult<Vec<Stmt>> {
        self.expect_p("{")?;
        self.locals.push(Vec::new());
        let mut v = Vec::new();
        while !self.eat_p("}") {
            v.push(self.stmt()?);
        }
        self.locals.pop();
        Ok(v)
    }

    /// Single statement or a block (used after then/else/do).
    fn body(&mut self) -> PResult<Vec<Stmt>> {
        if self.is_p("{") { self.block() } else { Ok(vec![self.stmt()?]) }
    }

    pub fn stmt(&mut self) -> PResult<Stmt> {
        if self.is_p("{") {
            return Ok(Stmt::Block(self.block()?));
        }
        if self.is_type() {
            self.type_name()?;
            let n = self.ident()?;
            self.declare(&n);
            let init = if self.eat_p("=") { Some(self.expr()?) } else { None };
            self.end()?;
            return Ok(Stmt::Decl(n, init));
        }
        let Tok::Ident(kw) = self.peek().clone() else {
            return self.err(format!("statement expected, found {:?}", self.peek()));
        };
        match kw.as_str() {
            "if" => {
                self.next();
                let c = self.expr()?;
                self.expect_kw("then")?;
                let t = self.body()?;
                let e = if self.eat_kw("else") { self.body()? } else { vec![] };
                return Ok(Stmt::If(c, t, e));
            }
            "case" => {
                self.next();
                return self.case_stmt();
            }
            "for" => {
                self.next();
                if self.is_type() {
                    self.type_name()?;
                }
                let v = self.ident()?;
                self.expect_kw("in")?;
                let e = self.expr()?;
                self.expect_kw("do")?;
                self.locals.push(vec![v.clone()]);
                let b = self.body();
                self.locals.pop();
                return Ok(Stmt::For(v, e, b?));
            }
            "accept" | "reject" | "return" => {
                self.next();
                let e = if self.is_p(";") { None } else { Some(self.expr()?) };
                self.end()?;
                return Ok(match kw.as_str() {
                    "accept" => Stmt::Accept(e),
                    "reject" => Stmt::Reject(e),
                    _ => Stmt::Return(e),
                });
            }
            "print" | "printn" => {
                self.next();
                let mut v = Vec::new();
                if !self.is_p(";") {
                    loop {
                        v.push(self.expr()?);
                        if !self.eat_p(",") {
                            break;
                        }
                    }
                }
                self.end()?;
                return Ok(Stmt::Print(v, kw == "print"));
            }
            "unset" => {
                self.next();
                self.expect_p("(")?;
                let a = self.ident()?;
                let id = AttrId::from_name(&a).ok_or_else(|| format!("unknown attribute {a}"))?;
                self.expect_p(")")?;
                self.end()?;
                return Ok(Stmt::Unset(id));
            }
            _ => {}
        }
        // assignment or mutation or call
        let lv = if self.is_local(&kw) {
            Some(LValue::Var(kw.clone()))
        } else {
            AttrId::from_name(&kw).map(LValue::Attr)
        };
        if let Some(lv) = lv {
            if matches!(self.peek_at(1), Tok::P("=")) {
                self.next();
                self.next();
                let e = self.expr()?;
                self.end()?;
                return Ok(Stmt::Assign(lv, e));
            }
            if matches!(self.peek_at(1), Tok::P("."))
                && matches!(self.peek_at(2), Tok::Ident(m) if MUTATORS.contains(&m.as_str()))
            {
                self.next();
                self.next();
                let m = self.ident()?;
                let args = if self.eat_p("(") { self.args()? } else { vec![] };
                self.end()?;
                let cur = match &lv {
                    LValue::Var(n) => Expr::Var(n.clone()),
                    LValue::Attr(a) => Expr::Attr(*a),
                };
                return Ok(Stmt::Assign(lv, Expr::Method(Box::new(cur), m, args)));
            }
        }
        let e = self.expr()?;
        self.end()?;
        Ok(Stmt::Expr(e))
    }

    fn case_label(&mut self) -> PResult<CaseLabel> {
        if self.eat_p("[") {
            return Ok(CaseLabel::Set(Arc::new(self.set_body()?)));
        }
        let a = self.expr_label()?;
        if self.eat_p("..") {
            let b = self.expr_label()?;
            return Ok(CaseLabel::Range(a, b));
        }
        Ok(CaseLabel::Value(a))
    }

    /// Expression in a case label; `(a, b)` pair or constant.
    fn expr_label(&mut self) -> PResult<Expr> {
        self.expr()
    }

    /// Try to parse `label, label ... :`; restores position on failure.
    fn try_labels(&mut self) -> Option<Vec<CaseLabel>> {
        let save = self.pos;
        let mut v = Vec::new();
        loop {
            match self.case_label() {
                Ok(l) => v.push(l),
                Err(_) => {
                    self.pos = save;
                    return None;
                }
            }
            if self.eat_p(":") {
                return Some(v);
            }
            if !self.eat_p(",") {
                self.pos = save;
                return None;
            }
        }
    }

    fn case_stmt(&mut self) -> PResult<Stmt> {
        let e = self.expr()?;
        self.expect_p("{")?;
        let mut arms: Vec<(Vec<CaseLabel>, Vec<Stmt>)> = Vec::new();
        let mut els = Vec::new();
        let mut in_else = false;
        while !self.eat_p("}") {
            if self.is_kw("else") && matches!(self.peek_at(1), Tok::P(":")) {
                self.next();
                self.next();
                in_else = true;
                continue;
            }
            if !in_else && let Some(l) = self.try_labels() {
                arms.push((l, Vec::new()));
                continue;
            }
            let s = self.stmt()?;
            match (in_else, arms.last_mut()) {
                (true, _) => els.push(s),
                (false, Some(a)) => a.1.push(s),
                (false, None) => return self.err("case: label expected"),
            }
        }
        Ok(Stmt::Case(e, arms, els))
    }
}
