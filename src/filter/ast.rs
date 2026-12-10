//! Filter language AST.

use super::value::{Set, Value};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttrId {
    Net,
    Scope,
    Preference,
    From,
    Gw,
    Proto,
    Source,
    Dest,
    IfName,
    IfIndex,
    IgpMetric,
    BgpOrigin,
    BgpPath,
    BgpNextHop,
    BgpMed,
    BgpLocalPref,
    BgpAtomicAggr,
    BgpAggregator,
    BgpCommunity,
    BgpOriginatorId,
    BgpClusterList,
    BgpExtCommunity,
    BgpLargeCommunity,
    BgpOtc,
    Igp(u8),
}

use crate::attrs::igp;

impl AttrId {
    pub fn from_name(s: &str) -> Option<AttrId> {
        use AttrId::*;
        Some(match s {
            "net" => Net,
            "scope" => Scope,
            "preference" => Preference,
            "from" => From,
            "gw" => Gw,
            "proto" => Proto,
            "source" => Source,
            "dest" => Dest,
            "ifname" => IfName,
            "ifindex" => IfIndex,
            "igp_metric" => IgpMetric,
            "bgp_origin" => BgpOrigin,
            "bgp_path" => BgpPath,
            "bgp_next_hop" => BgpNextHop,
            "bgp_med" => BgpMed,
            "bgp_local_pref" => BgpLocalPref,
            "bgp_atomic_aggr" => BgpAtomicAggr,
            "bgp_aggregator" => BgpAggregator,
            "bgp_community" => BgpCommunity,
            "bgp_originator_id" => BgpOriginatorId,
            "bgp_cluster_list" => BgpClusterList,
            "bgp_ext_community" => BgpExtCommunity,
            "bgp_large_community" => BgpLargeCommunity,
            "bgp_otc" => BgpOtc,
            "rip_metric" => Igp(igp::RIP_METRIC),
            "rip_tag" => Igp(igp::RIP_TAG),
            "ospf_metric1" => Igp(igp::OSPF_METRIC1),
            "ospf_metric2" => Igp(igp::OSPF_METRIC2),
            "ospf_tag" => Igp(igp::OSPF_TAG),
            "ospf_router_id" => Igp(igp::OSPF_ROUTER_ID),
            "babel_metric" => Igp(igp::BABEL_METRIC),
            "ra_preference" => Igp(igp::RA_PREFERENCE),
            "ra_lifetime" => Igp(igp::RA_LIFETIME),
            _ => return None,
        })
    }
    pub fn name(&self) -> &'static str {
        use AttrId::*;
        match self {
            Net => "net",
            Scope => "scope",
            Preference => "preference",
            From => "from",
            Gw => "gw",
            Proto => "proto",
            Source => "source",
            Dest => "dest",
            IfName => "ifname",
            IfIndex => "ifindex",
            IgpMetric => "igp_metric",
            BgpOrigin => "bgp_origin",
            BgpPath => "bgp_path",
            BgpNextHop => "bgp_next_hop",
            BgpMed => "bgp_med",
            BgpLocalPref => "bgp_local_pref",
            BgpAtomicAggr => "bgp_atomic_aggr",
            BgpAggregator => "bgp_aggregator",
            BgpCommunity => "bgp_community",
            BgpOriginatorId => "bgp_originator_id",
            BgpClusterList => "bgp_cluster_list",
            BgpExtCommunity => "bgp_ext_community",
            BgpLargeCommunity => "bgp_large_community",
            BgpOtc => "bgp_otc",
            Igp(igp::RIP_METRIC) => "rip_metric",
            Igp(igp::RIP_TAG) => "rip_tag",
            Igp(igp::OSPF_METRIC1) => "ospf_metric1",
            Igp(igp::OSPF_METRIC2) => "ospf_metric2",
            Igp(igp::OSPF_TAG) => "ospf_tag",
            Igp(igp::OSPF_ROUTER_ID) => "ospf_router_id",
            Igp(igp::RA_PREFERENCE) => "ra_preference",
            Igp(igp::RA_LIFETIME) => "ra_lifetime",
            Igp(_) => "babel_metric",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    And,
    Or,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Match,
    NotMatch,
    BitAnd,
    BitOr,
}

#[derive(Clone, Debug, PartialEq)]
pub enum MaskE {
    Expr(Expr),
    Range(Expr, Expr),
    Star,
    Question,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Const(Value),
    Var(String),
    Attr(AttrId),
    Not(Box<Expr>),
    Neg(Box<Expr>),
    Bin(BinOp, Box<Expr>, Box<Expr>),
    /// (a, b) pair or (a, b, c) large community, or (kind, a, b) ec
    Pair(Box<Expr>, Box<Expr>),
    Lc(Box<Expr>, Box<Expr>, Box<Expr>),
    Ec(String, Box<Expr>, Box<Expr>),
    PathMask(Vec<MaskE>),
    Call(String, Vec<Expr>),
    Method(Box<Expr>, String, Vec<Expr>),
    Defined(AttrId),
}

#[derive(Clone, Debug, PartialEq)]
pub enum LValue {
    Var(String),
    Attr(AttrId),
}

#[derive(Clone, Debug, PartialEq)]
pub enum CaseLabel {
    Value(Expr),
    Range(Expr, Expr),
    Set(Arc<Set>),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Stmt {
    Decl(String, Option<Expr>),
    Assign(LValue, Expr),
    If(Expr, Vec<Stmt>, Vec<Stmt>),
    Case(Expr, Vec<(Vec<CaseLabel>, Vec<Stmt>)>, Vec<Stmt>),
    For(String, Expr, Vec<Stmt>),
    Accept(Option<Expr>),
    Reject(Option<Expr>),
    Return(Option<Expr>),
    Print(Vec<Expr>, bool),
    Unset(AttrId),
    Expr(Expr),
    Block(Vec<Stmt>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Function {
    pub name: String,
    pub params: Vec<String>,
    pub body: Vec<Stmt>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Filter {
    AcceptAll,
    RejectAll,
    Named(String, Arc<Vec<Stmt>>),
    /// `where <expr>` shorthand
    Where(Arc<Expr>),
    Inline(Arc<Vec<Stmt>>),
}
