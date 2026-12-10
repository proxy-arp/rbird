//! Filter interpreter.

use super::ast::*;
use super::value::*;
use crate::attrs::{Attrs, ExtCommunity, LargeCommunity, Origin};
use crate::rib::{Dest, Route, Source};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

pub type Funcs = HashMap<String, Arc<Function>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Reject,
}

enum Flow {
    Next,
    Accept,
    Reject,
    Return(Value),
}

type R<T> = Result<T, String>;

pub struct Env<'a> {
    pub route: &'a mut Route,
    pub funcs: &'a Funcs,
    scopes: Vec<HashMap<String, Value>>,
    depth: usize,
}

/// Run a filter over a route (may modify it). Errors reject the route (as BIRD does).
pub fn run_filter(f: &Filter, route: &mut Route, funcs: &Funcs) -> Verdict {
    match f {
        Filter::AcceptAll => Verdict::Accept,
        Filter::RejectAll => Verdict::Reject,
        Filter::Where(e) => {
            let mut env = Env::new(route, funcs);
            match env.eval(e) {
                Ok(Value::Bool(true)) => Verdict::Accept,
                Ok(_) => Verdict::Reject,
                Err(e) => {
                    log::error!("Filter error: {e}");
                    Verdict::Reject
                }
            }
        }
        Filter::Named(_, body) | Filter::Inline(body) => {
            let mut env = Env::new(route, funcs);
            match env.exec_block(body) {
                Ok(Flow::Accept) => Verdict::Accept,
                Ok(Flow::Reject) => Verdict::Reject,
                Ok(_) => {
                    // Falling off the end of a filter rejects (BIRD semantics)
                    Verdict::Reject
                }
                Err(e) => {
                    log::error!("Filter {} error: {e}", if let Filter::Named(n, _) = f { n } else { "<inline>" });
                    Verdict::Reject
                }
            }
        }
    }
}

/// Evaluate a constant expression outside of any route context (for `define`, `eval`).
pub fn eval_const(e: &Expr, funcs: &Funcs) -> R<Value> {
    let mut dummy = Route::new("0.0.0.0/0".parse().unwrap(), usize::MAX, "", Source::Static);
    let mut env = Env::new(&mut dummy, funcs);
    env.eval(e)
}

fn int(v: &Value) -> R<i64> {
    match v {
        Value::Int(i) => Ok(*i),
        Value::Enum(_, i) => Ok(*i as i64),
        x => Err(format!("integer expected, got {x}")),
    }
}
fn u32v(v: &Value) -> R<u32> {
    let i = int(v)?;
    u32::try_from(i).map_err(|_| format!("value {i} out of range"))
}

impl<'a> Env<'a> {
    pub fn new(route: &'a mut Route, funcs: &'a Funcs) -> Self {
        Env { route, funcs, scopes: vec![HashMap::new()], depth: 0 }
    }

    fn attrs_mut(&mut self) -> &mut Attrs {
        Arc::make_mut(&mut self.route.attrs)
    }

    fn lookup(&self, n: &str) -> Option<&Value> {
        self.scopes.iter().rev().find_map(|s| s.get(n))
    }

    fn exec_block(&mut self, b: &[Stmt]) -> R<Flow> {
        for s in b {
            match self.exec(s)? {
                Flow::Next => {}
                f => return Ok(f),
            }
        }
        Ok(Flow::Next)
    }

    fn exec(&mut self, s: &Stmt) -> R<Flow> {
        match s {
            Stmt::Decl(n, init) => {
                let v = match init {
                    Some(e) => self.eval(e)?,
                    None => Value::Void,
                };
                self.scopes.last_mut().unwrap().insert(n.clone(), v);
            }
            Stmt::Assign(LValue::Var(n), e) => {
                let v = self.eval(e)?;
                match self.scopes.iter_mut().rev().find(|s| s.contains_key(n)) {
                    Some(sc) => {
                        sc.insert(n.clone(), v);
                    }
                    None => return Err(format!("unknown variable {n}")),
                }
            }
            Stmt::Assign(LValue::Attr(a), e) => {
                let v = self.eval(e)?;
                self.set_attr(*a, v)?;
            }
            Stmt::If(c, t, e) => {
                let c = self.eval(c)?;
                let b = match c {
                    Value::Bool(b) => b,
                    x => return Err(format!("if: boolean expected, got {x}")),
                };
                return self.scoped(if b { t } else { e });
            }
            Stmt::Case(e, arms, els) => {
                let v = self.eval(e)?;
                for (labels, body) in arms {
                    for l in labels {
                        let hit = match l {
                            CaseLabel::Value(x) => equal(&self.eval(x)?, &v),
                            CaseLabel::Range(a, b) => {
                                let (a, b) = (self.eval(a)?, self.eval(b)?);
                                matches!(cmp(&a, &v), Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal))
                                    && matches!(cmp(&v, &b), Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal))
                            }
                            CaseLabel::Set(s) => s.contains(&v),
                        };
                        if hit {
                            return self.scoped(body);
                        }
                    }
                }
                return self.scoped(els);
            }
            Stmt::For(var, e, body) => {
                let items: Vec<Value> = match self.eval(e)? {
                    Value::Path(p) => p.all_asns().into_iter().map(|a| Value::Int(a as i64)).collect(),
                    Value::Clist(l) => l.into_iter().map(Value::Pair).collect(),
                    Value::EcList(l) => l.into_iter().map(Value::Ec).collect(),
                    Value::LcList(l) => l.into_iter().map(Value::Lc).collect(),
                    x => return Err(format!("cannot iterate over {x}")),
                };
                for it in items {
                    self.scopes.push(HashMap::from([(var.clone(), it)]));
                    let r = self.exec_block(body);
                    self.scopes.pop();
                    match r? {
                        Flow::Next => {}
                        f => return Ok(f),
                    }
                }
            }
            Stmt::Accept(m) | Stmt::Reject(m) => {
                if let Some(m) = m {
                    let v = self.eval(m)?;
                    log::info!("{}: {}", self.route.net, v);
                }
                return Ok(if matches!(s, Stmt::Accept(_)) { Flow::Accept } else { Flow::Reject });
            }
            Stmt::Return(e) => {
                let v = match e {
                    Some(e) => self.eval(e)?,
                    None => Value::Void,
                };
                return Ok(Flow::Return(v));
            }
            Stmt::Print(es, _nl) => {
                let mut s = String::new();
                for e in es {
                    s.push_str(&self.eval(e)?.to_string());
                }
                log::info!("{s}");
            }
            Stmt::Unset(a) => self.unset_attr(*a),
            Stmt::Expr(e) => {
                self.eval(e)?;
            }
            Stmt::Block(b) => return self.scoped(b),
        }
        Ok(Flow::Next)
    }

    fn scoped(&mut self, b: &[Stmt]) -> R<Flow> {
        self.scopes.push(HashMap::new());
        let r = self.exec_block(b);
        self.scopes.pop();
        r
    }

    pub fn eval(&mut self, e: &Expr) -> R<Value> {
        Ok(match e {
            Expr::Const(v) => v.clone(),
            Expr::Var(n) => self.lookup(n).cloned().ok_or_else(|| format!("unknown symbol {n}"))?,
            Expr::Attr(a) => self.get_attr(*a),
            Expr::Defined(a) => Value::Bool(!matches!(self.get_attr(*a), Value::Void)),
            Expr::Not(x) => match self.eval(x)? {
                Value::Bool(b) => Value::Bool(!b),
                v => return Err(format!("! applied to {v}")),
            },
            Expr::Neg(x) => Value::Int(-int(&self.eval(x)?)?),
            Expr::Bin(BinOp::And, a, b) => {
                if self.eval(a)? == Value::Bool(false) {
                    Value::Bool(false)
                } else {
                    Value::Bool(self.eval(b)? == Value::Bool(true))
                }
            }
            Expr::Bin(BinOp::Or, a, b) => {
                if self.eval(a)? == Value::Bool(true) {
                    Value::Bool(true)
                } else {
                    Value::Bool(self.eval(b)? == Value::Bool(true))
                }
            }
            Expr::Bin(op, a, b) => {
                let (a, b) = (self.eval(a)?, self.eval(b)?);
                super::ops::binop(*op, &a, &b)?
            }
            Expr::Pair(a, b) => {
                let (a, b) = (u32v(&self.eval(a)?)?, u32v(&self.eval(b)?)?);
                if a > 0xFFFF || b > 0xFFFF {
                    return Err("pair component out of range".into());
                }
                Value::Pair((a << 16) | b)
            }
            Expr::Lc(a, b, c) => {
                Value::Lc(LargeCommunity(u32v(&self.eval(a)?)?, u32v(&self.eval(b)?)?, u32v(&self.eval(c)?)?))
            }
            Expr::Ec(kind, a, b) => {
                let k = match kind.as_str() {
                    "rt" => crate::attrs::EcKind::Rt,
                    "ro" => crate::attrs::EcKind::Ro,
                    "generic" => crate::attrs::EcKind::Generic,
                    _ => crate::attrs::EcKind::Unknown(kind.parse().unwrap_or(0)),
                };
                let av = self.eval(a)?;
                let bv = u32v(&self.eval(b)?)?;
                match av {
                    Value::Ip(IpAddr::V4(ip)) => Value::Ec(ExtCommunity::build_ip(k, ip, bv as u16)),
                    Value::Quad(q) => Value::Ec(ExtCommunity::build_ip(k, q.into(), bv as u16)),
                    v => Value::Ec(ExtCommunity::build(k, int(&v)? as u64, bv)?),
                }
            }
            Expr::PathMask(items) => {
                let mut m = Vec::new();
                for it in items {
                    m.push(match it {
                        MaskE::Star => MaskItem::Star,
                        MaskE::Question => MaskItem::Question,
                        MaskE::Range(a, b) => MaskItem::Range(u32v(&self.eval(a)?)?, u32v(&self.eval(b)?)?),
                        MaskE::Expr(x) => match self.eval(x)? {
                            Value::Set(s) => MaskItem::Set(s),
                            v => MaskItem::Asn(u32v(&v)?),
                        },
                    });
                }
                Value::PathMask(Arc::new(m))
            }
            Expr::Call(name, args) => {
                let vals = args.iter().map(|a| self.eval(a)).collect::<R<Vec<_>>>()?;
                self.call(name, vals)?
            }
            Expr::Method(obj, name, args) => {
                let o = self.eval(obj)?;
                let vals = args.iter().map(|a| self.eval(a)).collect::<R<Vec<_>>>()?;
                super::ops::method(o, name, vals)?
            }
        })
    }

    /// roa_check(table) or roa_check(table, prefix, asn) -> ROA_UNKNOWN/VALID/INVALID
    fn roa_check(&mut self, args: Vec<Value>) -> R<Value> {
        let (t, net, asn) = match args.as_slice() {
            [Value::Str(t)] => (t.clone(), self.route.net, self.route.attrs.as_path.last_nonaggregated().unwrap_or(0)),
            [Value::Str(t), Value::Prefix(p), Value::Int(a)] => (t.clone(), *p, *a as u32),
            _ => return Err("roa_check: expected (roa table) or (roa table, prefix, asn)".into()),
        };
        let v = crate::rpki::check(&t, &net, asn).ok_or_else(|| format!("roa_check: unknown ROA table {t}"))?;
        Ok(Value::Enum(super::value::EnumKind::Roa, v))
    }

    fn call(&mut self, name: &str, args: Vec<Value>) -> R<Value> {
        if name == "roa_check" {
            return self.roa_check(args);
        }
        if let Some(v) = super::ops::builtin(name, &args)? {
            return Ok(v);
        }
        let f = self.funcs.get(name).cloned().ok_or_else(|| format!("unknown function {name}"))?;
        if f.params.len() != args.len() {
            return Err(format!("function {name}: expected {} arguments", f.params.len()));
        }
        if self.depth > 64 {
            return Err("recursion too deep".into());
        }
        let saved = std::mem::replace(&mut self.scopes, vec![f.params.iter().cloned().zip(args).collect()]);
        self.depth += 1;
        let r = self.exec_block(&f.body);
        self.depth -= 1;
        self.scopes = saved;
        match r? {
            Flow::Return(v) => Ok(v),
            Flow::Next => Ok(Value::Void),
            Flow::Accept => Err("accept inside function not supported here".into()),
            Flow::Reject => Err("reject inside function".into()),
        }
    }

    pub fn get_attr(&self, a: AttrId) -> Value {
        let r = &self.route;
        let at = &r.attrs;
        let opt_int = |v: Option<u32>| v.map(|x| Value::Int(x as i64)).unwrap_or(Value::Void);
        match a {
            AttrId::Net => Value::Prefix(r.net),
            AttrId::Scope => Value::Enum(EnumKind::Scope, r.scope as u32),
            AttrId::Preference => Value::Int(r.preference as i64),
            AttrId::From => r.from.map(Value::Ip).unwrap_or(Value::Void),
            AttrId::Gw => r.gw.map(Value::Ip).unwrap_or(Value::Void),
            AttrId::Proto => Value::Str(r.proto_name.clone()),
            AttrId::Source => Value::Enum(EnumKind::Source, r.source as u32),
            AttrId::Dest => Value::Enum(EnumKind::Dest, r.dest as u32),
            AttrId::IfName => Value::Str(r.ifname.clone().unwrap_or_default()),
            AttrId::IfIndex => Value::Int(0),
            AttrId::IgpMetric => opt_int(r.igp_metric),
            AttrId::BgpOrigin => Value::Enum(EnumKind::Origin, at.origin as u32),
            AttrId::BgpPath => Value::Path(at.as_path.clone()),
            AttrId::BgpNextHop => at.next_hop.map(Value::Ip).unwrap_or(Value::Void),
            AttrId::BgpMed => opt_int(at.med),
            AttrId::BgpLocalPref => opt_int(at.local_pref),
            AttrId::BgpAtomicAggr => {
                if at.atomic_aggr {
                    Value::Bool(true)
                } else {
                    Value::Void
                }
            }
            AttrId::BgpAggregator => at.aggregator.map(|(_, ip)| Value::Ip(IpAddr::V4(ip))).unwrap_or(Value::Void),
            AttrId::BgpCommunity => Value::Clist(at.communities.clone()),
            AttrId::BgpOriginatorId => at.originator_id.map(Value::Quad).unwrap_or(Value::Void),
            AttrId::BgpClusterList => Value::Clist(at.cluster_list.clone()),
            AttrId::BgpExtCommunity => Value::EcList(at.ext_communities.clone()),
            AttrId::BgpLargeCommunity => Value::LcList(at.large_communities.clone()),
            AttrId::BgpOtc => opt_int(at.otc),
            AttrId::Igp(crate::attrs::igp::OSPF_ROUTER_ID) => at.igp_get(crate::attrs::igp::OSPF_ROUTER_ID).map(Value::Quad).unwrap_or(Value::Void),
            AttrId::Igp(i) => opt_int(at.igp_get(i)),
        }
    }

    fn set_attr(&mut self, a: AttrId, v: Value) -> R<()> {
        let bad = |v: &Value| Err(format!("cannot assign {v} to {}", a.name()));
        match (a, v) {
            (AttrId::Preference, v) => self.route.preference = u32v(&v)?,
            (AttrId::Scope, Value::Enum(EnumKind::Scope, s)) => self.route.scope = s as u8,
            (AttrId::Gw, Value::Ip(ip)) => self.route.gw = Some(ip),
            (AttrId::From, Value::Ip(ip)) => self.route.from = Some(ip),
            (AttrId::Dest, Value::Enum(EnumKind::Dest, d)) => {
                self.route.dest = match d {
                    0 => Dest::Unicast,
                    1 => Dest::Blackhole,
                    2 => Dest::Unreachable,
                    _ => Dest::Prohibit,
                }
            }
            (AttrId::IfName, Value::Str(s)) => self.route.ifname = Some(s),
            (AttrId::IgpMetric, v) => self.route.igp_metric = Some(u32v(&v)?),
            (AttrId::BgpOrigin, Value::Enum(EnumKind::Origin, o)) => {
                self.attrs_mut().origin = Origin::from_u8(o as u8).unwrap_or(Origin::Incomplete)
            }
            (AttrId::BgpPath, Value::Path(p)) => self.attrs_mut().as_path = p,
            (AttrId::BgpNextHop, Value::Ip(ip)) => self.attrs_mut().next_hop = Some(ip),
            (AttrId::BgpMed, v) => self.attrs_mut().med = Some(u32v(&v)?),
            (AttrId::BgpLocalPref, v) => self.attrs_mut().local_pref = Some(u32v(&v)?),
            (AttrId::BgpAtomicAggr, Value::Bool(b)) => self.attrs_mut().atomic_aggr = b,
            (AttrId::BgpCommunity, Value::Clist(l)) => self.attrs_mut().communities = l,
            (AttrId::BgpClusterList, Value::Clist(l)) => self.attrs_mut().cluster_list = l,
            (AttrId::BgpOriginatorId, Value::Quad(q)) => self.attrs_mut().originator_id = Some(q),
            (AttrId::BgpOriginatorId, Value::Ip(IpAddr::V4(q))) => self.attrs_mut().originator_id = Some(q.into()),
            (AttrId::BgpExtCommunity, Value::EcList(l)) => self.attrs_mut().ext_communities = l,
            (AttrId::BgpLargeCommunity, Value::LcList(l)) => self.attrs_mut().large_communities = l,
            (AttrId::BgpOtc, v) => self.attrs_mut().otc = Some(u32v(&v)?),
            (AttrId::Igp(i), Value::Quad(q)) => self.attrs_mut().igp_set(i, Some(q)),
            (AttrId::Igp(i), Value::Ip(IpAddr::V4(q))) => self.attrs_mut().igp_set(i, Some(q.into())),
            (AttrId::Igp(i), v) => self.attrs_mut().igp_set(i, Some(u32v(&v)?)),
            (_, v) => return bad(&v),
        }
        Ok(())
    }

    fn unset_attr(&mut self, a: AttrId) {
        let at = self.attrs_mut();
        match a {
            AttrId::BgpMed => at.med = None,
            AttrId::BgpLocalPref => at.local_pref = None,
            AttrId::BgpAtomicAggr => at.atomic_aggr = false,
            AttrId::BgpAggregator => at.aggregator = None,
            AttrId::BgpCommunity => at.communities.clear(),
            AttrId::BgpOriginatorId => at.originator_id = None,
            AttrId::BgpClusterList => at.cluster_list.clear(),
            AttrId::BgpExtCommunity => at.ext_communities.clear(),
            AttrId::BgpLargeCommunity => at.large_communities.clear(),
            AttrId::BgpOtc => at.otc = None,
            AttrId::IgpMetric => self.route.igp_metric = None,
            AttrId::Igp(i) => self.attrs_mut().igp_set(i, None),
            _ => {}
        }
    }
}
