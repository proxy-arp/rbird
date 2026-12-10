//! `show ...` command implementations.

use super::Reply;
use crate::daemon::Daemon;
use crate::filter::{Filter, Verdict, run_filter};
use crate::net::{Prefix, fmt_quad};
use crate::rib::{Dest, Route};
use crate::util::{fmt_since, fmt_time};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

pub fn status(d: &Daemon) -> Reply {
    let mut r = Reply::with(1000, vec![format!("rbird {}", env!("CARGO_PKG_VERSION"))]);
    r.push(1011, format!("Router ID is {}", fmt_quad(d.ctx.router_id)));
    r.push(1011, format!("Hostname is {}", d.ctx.hostname));
    r.push(1011, format!("Current server time is {}", fmt_time(std::time::SystemTime::now())));
    r.push(1011, format!("Last reboot on {}", fmt_time(d.started)));
    r.push(1011, format!("Last reconfiguration on {}", fmt_time(d.reconfigured)));
    for l in crate::gr::status().unwrap_or_default() {
        r.push(1011, l);
    }
    r.end(13, if d.shutting_down { "Shutdown in progress" } else { "Daemon is up and running" })
}

/// `show interfaces` (BIRD codes 1001 interface, 1004 flags, 1003 address).
pub fn interfaces(_d: &Daemon) -> Reply {
    let ifs = match crate::os::kroute::interfaces() {
        Ok(v) => v,
        Err(e) => return Reply::err(8001, format!("Cannot list interfaces: {e}")),
    };
    let mut r = Reply::with(0, vec![]);
    for i in ifs {
        r.push(1001, format!("{} {} (index={})", i.name, if i.up { "up" } else { "down" }, i.index));
        let kind = if i.loopback { "Loopback" } else { "MultiAccess" };
        r.push(1004, format!("	{kind} {} MTU={}", if i.up { "AdminUp LinkUp" } else { "AdminDown LinkDown" }, i.mtu));
        for (a, l) in &i.addrs {
            r.push(1003, format!("	{a}/{l}"));
        }
    }
    r
}

fn filter_name(f: &Filter) -> String {
    match f {
        Filter::AcceptAll => "ACCEPT".into(),
        Filter::RejectAll => "REJECT".into(),
        Filter::Named(n, _) => n.clone(),
        Filter::Where(_) | Filter::Inline(_) => "(unnamed)".into(),
    }
}

pub fn protocols(d: &Daemon, pat: &str, all: bool) -> Reply {
    let mut l: Vec<(u16, String)> = vec![(2002, format!("{:<12} {:<10} {:<10} {:<6} {:<12} Info", "Name", "Proto", "Table", "State", "Since"))];
    for h in d.find(pat) {
        let st = h.status.lock().unwrap().clone();
        let chans = h.channels.lock().unwrap().clone();
        let table = if chans.len() == 1 { chans[0].table.name.clone() } else { "---".into() };
        let mut info = st.info.clone();
        if st.state != crate::proto::State::Up
            && let Some(e) = &st.last_error
        {
            info = format!("{info:<12}  {e}");
        }
        l.push((1002, format!(
            "{:<12} {:<10} {:<10} {:<6} {:<12} {}",
            h.conf.name,
            h.conf.kind.type_name(),
            table,
            st.state.name(),
            fmt_since(st.since),
            info
        )));
        if !all {
            continue;
        }
        if let Some(desc) = &h.conf.description {
            l.push((1006, format!("  Description:    {desc}")));
        }
        for x in &st.details {
            l.push((1006, format!("  {x}")));
        }
        if let Some(e) = &st.last_error {
            l.push((1006, format!("  Last error:     {e}")));
        }
        for ch in chans {
            let preferred = ch
                .table
                .snapshot()
                .iter()
                .filter(|(_, v)| v.first().is_some_and(|r| r.proto_id == h.id))
                .count();
            let s = &ch.stats;
            l.push((1006, format!("  Channel {}", if ch.conf.afi == crate::net::Afi::Ipv4 { "ipv4" } else { "ipv6" })));
            l.push((1006, format!("    State:          {}", if st.state == crate::proto::State::Up { "UP" } else { "DOWN" })));
            l.push((1006, format!("    Table:          {}", ch.table.name)));
            l.push((1006, format!("    Preference:     {}", ch.default_pref)));
            l.push((1006, format!("    Input filter:   {}", filter_name(&ch.conf.import))));
            l.push((1006, format!("    Output filter:  {}", filter_name(&ch.conf.export))));
            if let Some(li) = ch.conf.import_limit {
                l.push((1006, format!("    Import limit:   {} action {:?}", li.max, li.action)));
            }
            l.push((1006, format!(
                "    Routes:         {} imported, {} filtered, {} exported, {} preferred",
                ch.imported_count(),
                ch.filtered_count(),
                s.exported.load(Relaxed),
                preferred
            )));
            l.push((1006, "    Route change stats:     received   rejected   filtered    ignored   accepted".into()));
            l.push((1006, format!(
                "      Import updates:     {:>10} {:>10} {:>10} {:>10} {:>10}",
                s.import_updates.load(Relaxed),
                0,
                s.import_rejected.load(Relaxed),
                0,
                s.import_updates.load(Relaxed).saturating_sub(s.import_rejected.load(Relaxed))
            )));
            l.push((1006, format!("      Import withdraws:   {:>10} {:>10} {:>10} {:>10} {:>10}", s.import_withdraws.load(Relaxed), 0, "---", 0, s.import_withdraws.load(Relaxed))));
            l.push((1006, format!("      Export updates:     {:>10} {:>10} {:>10} {:>10} {:>10}", s.export_updates.load(Relaxed) + s.export_rejected.load(Relaxed), 0, s.export_rejected.load(Relaxed), "---", s.export_updates.load(Relaxed))));
            l.push((1006, format!("      Export withdraws:   {:>10} {:>10} {:>10} {:>10} {:>10}", s.export_withdraws.load(Relaxed), "---", "---", "---", s.export_withdraws.load(Relaxed))));
        }
        l.push((1006, String::new()));
    }
    let mut r = Reply::with(0, vec![]);
    for (c, x) in l {
        r.push(c, x);
    }
    r
}

fn dest_str(r: &Route) -> &'static str {
    match r.dest {
        Dest::Unicast => "unicast",
        Dest::Blackhole => "blackhole",
        Dest::Unreachable => "unreachable",
        Dest::Prohibit => "prohibited",
    }
}

/// Protocol metric shown as "(pref/metric)" like BIRD.
fn igp_metric_of(r: &Route) -> Option<u32> {
    use crate::attrs::igp::*;
    let a = &r.attrs;
    match r.source {
        crate::rib::Source::Rip => a.igp_get(RIP_METRIC),
        crate::rib::Source::Babel => a.igp_get(BABEL_METRIC),
        crate::rib::Source::OspfExt2 => a.igp_get(OSPF_METRIC2),
        crate::rib::Source::Ospf | crate::rib::Source::OspfIa | crate::rib::Source::OspfExt1 => a.igp_get(OSPF_METRIC1),
        _ => None,
    }
}

/// Source name as BIRD prints it in `Type:` (`OSPF-E2`, not `OSPF_EXT2`).
fn type_name(s: crate::rib::Source) -> &'static str {
    use crate::rib::Source::*;
    match s {
        OspfIa => "OSPF-IA",
        OspfExt1 => "OSPF-E1",
        OspfExt2 => "OSPF-E2",
        _ => s.name().trim_start_matches("RTS_"),
    }
}

/// BIRD's OSPF route info: `I (150/20) [rid]`, `E2 (150/10/777) [2a] [rid]`.
fn ospf_info(r: &Route) -> Option<String> {
    use crate::attrs::igp::*;
    use crate::rib::Source::*;
    let t = match r.source {
        Ospf => "I",
        OspfIa => "IA",
        OspfExt1 => "E1",
        OspfExt2 => "E2",
        _ => return None,
    };
    let a = &r.attrs;
    let mut s = format!("{t} ({}/{}", r.preference, a.igp_get(OSPF_METRIC1).unwrap_or(0));
    if r.source == OspfExt2 {
        s += &format!("/{}", a.igp_get(OSPF_METRIC2).unwrap_or(0));
    }
    s.push(')');
    if let Some(tag) = a.igp_get(OSPF_TAG).filter(|t| *t != 0 && r.source == OspfExt2) {
        s += &format!(" [{tag:x}]");
    }
    if let Some(id) = a.igp_get(OSPF_ROUTER_ID).filter(|i| *i != 0) {
        s += &format!(" [{}]", fmt_quad(id));
    }
    Some(s)
}

pub fn fmt_route(r: &Route, best: bool, all: bool, out: &mut Vec<String>, first: bool) {
    let net = if first { r.net.to_string() } else { String::new() };
    let mut extra = String::new();
    if r.bgp.is_some() {
        let o = match r.attrs.origin {
            crate::attrs::Origin::Igp => "i",
            crate::attrs::Origin::Egp => "e",
            crate::attrs::Origin::Incomplete => "?",
        };
        let p = r.attrs.as_path.to_string();
        extra = if p.is_empty() { format!(" [{o}]") } else { format!(" [AS{}{o}]", r.attrs.as_path.last().map(|x| x.to_string()).unwrap_or(p)) };
    }
    out.push(format!(
        "{:<20} {} [{} {}{}] {}{}{}",
        net,
        dest_str(r),
        r.proto_name,
        fmt_since(r.since),
        r.from.filter(|f| Some(*f) != r.gw).map(|f| format!(" from {f}")).unwrap_or_default(),
        if best { "* " } else { "" },
        match (ospf_info(r), igp_metric_of(r)) {
            (Some(o), _) => o,
            (None, Some(m)) => format!("({}/{m})", r.preference),
            (None, None) => format!("({})", r.preference),
        },
        extra
    ));
    if r.dest == Dest::Unicast {
        match (r.gw, &r.ifname) {
            (Some(g), Some(i)) => out.push(format!("\tvia {g} on {i}")),
            (Some(g), None) => out.push(format!("\tvia {g}")),
            (None, Some(i)) => out.push(format!("\tdev {i}")),
            _ => {}
        }
    }
    if !all {
        return;
    }
    out.push(format!("\tType: {} univ", type_name(r.source)));
    if let Some(m) = r.igp_metric {
        out.push(format!("\tigp_metric: {m}"));
    }
    for (id, v) in &r.attrs.igp {
        use crate::attrs::igp::*;
        out.push(match *id {
            RIP_METRIC => format!("\trip_metric: {v}"),
            RIP_TAG => format!("\trip_tag: {v:04x}"),
            OSPF_METRIC1 => format!("\tospf_metric1: {v}"),
            OSPF_METRIC2 => format!("\tospf_metric2: {v}"),
            OSPF_TAG => format!("\tospf_tag: 0x{v:08x}"),
            OSPF_ROUTER_ID => format!("\tospf_router_id: {}", fmt_quad(*v)),
            RA_PREFERENCE => format!("\tra_preference: {}", match v { 0x18 => "low", 0x08 => "high", _ => "medium" }),
            RA_LIFETIME => format!("\tra_lifetime: {v}"),
            _ => format!("\tbabel_metric: {v}"),
        });
    }
    if r.bgp.is_none() && r.attrs.as_path.segs.is_empty() && r.attrs.communities.is_empty() {
        return;
    }
    let a = &r.attrs;
    out.push(format!("\tBGP.origin: {}", a.origin));
    out.push(format!("\tBGP.as_path: {}", a.as_path));
    if let Some(n) = a.next_hop {
        let ll = a.next_hop_ll.map(|x| format!(" {x}")).unwrap_or_default();
        out.push(format!("\tBGP.next_hop: {n}{ll}"));
    }
    if let Some(m) = a.med {
        out.push(format!("\tBGP.med: {m}"));
    }
    if let Some(lp) = a.local_pref {
        out.push(format!("\tBGP.local_pref: {lp}"));
    }
    if a.atomic_aggr {
        out.push("\tBGP.atomic_aggr:".into());
    }
    if let Some((asn, ip)) = a.aggregator {
        out.push(format!("\tBGP.aggregator: {ip} AS{asn}"));
    }
    if !a.communities.is_empty() {
        let c: Vec<String> = a.communities.iter().map(|c| crate::attrs::fmt_community(*c)).collect();
        out.push(format!("\tBGP.community: {}", c.join(" ")));
    }
    if !a.ext_communities.is_empty() {
        let c: Vec<String> = a.ext_communities.iter().map(|c| c.to_string()).collect();
        out.push(format!("\tBGP.ext_community: {}", c.join(" ")));
    }
    if !a.large_communities.is_empty() {
        let c: Vec<String> = a.large_communities.iter().map(|c| c.to_string()).collect();
        out.push(format!("\tBGP.large_community: {}", c.join(" ")));
    }
    if let Some(o) = a.originator_id {
        out.push(format!("\tBGP.originator_id: {}", fmt_quad(o)));
    }
    if !a.cluster_list.is_empty() {
        let c: Vec<String> = a.cluster_list.iter().map(|c| fmt_quad(*c)).collect();
        out.push(format!("\tBGP.cluster_list: {}", c.join(" ")));
    }
    if let Some(o) = a.otc {
        out.push(format!("\tBGP.otc: {o}"));
    }
}

pub fn symbols(d: &Daemon) -> Reply {
    let mut l = Vec::new();
    for n in d.cfg.defines.keys() {
        l.push(format!("{n:<20} constant"));
    }
    for n in d.cfg.funcs.keys() {
        l.push(format!("{n:<20} function"));
    }
    for n in d.cfg.filters.keys() {
        l.push(format!("{n:<20} filter"));
    }
    for t in d.ctx.tables.keys() {
        l.push(format!("{t:<20} routing table"));
    }
    for (t, _) in &d.cfg.roa_tables {
        l.push(format!("{t:<20} ROA table"));
    }
    for p in &d.protos {
        l.push(format!("{:<20} protocol", p.conf.name));
    }
    for t in d.cfg.templates.keys() {
        l.push(format!("{t:<20} template"));
    }
    l.sort();
    Reply::with(1010, l)
}

pub fn memory(d: &Daemon) -> Reply {
    let (mut nets, mut routes) = (0, 0);
    for t in d.ctx.tables.values() {
        let (n, r) = t.count();
        nets += n;
        routes += r;
    }
    Reply::with(1018, vec![
        "BIRD memory usage (approximate)".into(),
        format!("  Routing tables: {} networks, {} routes (~{} kB)", nets, routes, routes * 400 / 1024),
        format!("  Protocols:      {}", d.protos.len()),
    ])
}

pub fn parse_expr(d: &Daemon, src: &str) -> Result<crate::filter::Expr, String> {
    let mut p = crate::conf::parser::Parser::new(src)?;
    p.cfg.defines = d.cfg.defines.clone();
    p.cfg.funcs = d.cfg.funcs.clone();
    p.cfg.filters = d.cfg.filters.clone();
    p.cfg.roa_tables = d.cfg.roa_tables.clone();
    p.locals.push(vec![]);
    p.expr()
}

pub fn eval(d: &Daemon, src: &str) -> Reply {
    match parse_expr(d, src).and_then(|e| crate::filter::eval_const(&e, &d.cfg.funcs)) {
        Ok(v) => Reply::ok(vec![v.to_string()]),
        Err(e) => Reply::err(8008, format!("runtime error: {e}")),
    }
}

pub fn route(d: &Daemon, line: &str, args: &[String]) -> Reply {
    let mut all = false;
    let mut count = false;
    let mut primary = false;
    let mut tables: Vec<String> = vec![];
    let mut proto: Option<String> = None;
    let mut for_addr: Option<String> = None;
    let mut exact: Option<Prefix> = None;
    let mut filt: Option<Filter> = None;
    let mut filtered = false;
    let mut export_of: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let w = args[i].as_str();
        match w {
            "all" => all = true,
            "count" => count = true,
            "primary" => primary = true,
            "filtered" => filtered = true,
            "table" => {
                i += 1;
                tables.push(args.get(i).cloned().unwrap_or_default())
            }
            "protocol" => {
                i += 1;
                proto = args.get(i).cloned()
            }
            "export" | "exported" => {
                i += 1;
                export_of = args.get(i).cloned()
            }
            "for" => {
                i += 1;
                for_addr = args.get(i).cloned()
            }
            "filter" => {
                i += 1;
                let n = args.get(i).cloned().unwrap_or_default();
                match d.cfg.filters.get(&n) {
                    Some(f) => filt = Some(f.clone()),
                    None => return Reply::err(8002, format!("unknown filter {n}")),
                }
            }
            "where" => {
                let rest = line.split_once(" where ").map(|x| x.1).unwrap_or("");
                match parse_expr(d, rest) {
                    Ok(e) => filt = Some(Filter::Where(Arc::new(e))),
                    Err(e) => return Reply::err(9001, e),
                }
                break;
            }
            s => match s.parse::<Prefix>() {
                Ok(p) => exact = Some(p),
                Err(_) => return Reply::err(9001, format!("syntax error, unexpected '{s}'")),
            },
        }
        i += 1;
    }
    if tables.is_empty() {
        tables = vec!["master4".into(), "master6".into()];
        for (n, _) in &d.cfg.tables {
            tables.push(n.clone());
        }
    }
    let ph = proto.as_ref().map(|p| d.find(p).into_iter().map(|h| h.id).collect::<Vec<_>>());
    let exp_h = export_of.as_ref().and_then(|p| d.find(p).into_iter().next());
    let mut out = Vec::new();
    let (mut n_routes, mut n_nets) = (0usize, 0usize);
    for tn in &tables {
        if d.cfg.roa_tables.iter().any(|(n, _)| n == tn) {
            let roas = crate::rpki::entries(tn);
            if count {
                n_routes += roas.len();
                n_nets += roas.len();
                continue;
            }
            out.push(format!("Table {tn}:"));
            for r in roas {
                out.push(format!("{}-{} AS{}", r.prefix, r.max_len, r.asn));
            }
            out.push(String::new());
            continue;
        }
        let Some(t) = d.ctx.tables.get(tn) else {
            return Reply::err(8001, format!("unknown table {tn}"));
        };
        let mut snap = t.snapshot();
        if filtered {
            snap = d
                .protos
                .iter()
                .flat_map(|h| h.channels.lock().unwrap().clone())
                .filter(|c| c.table.name == *tn)
                .flat_map(|c| c.filtered_routes())
                .map(|r| (r.net, vec![r]))
                .collect();
        }
        if let Some(fa) = &for_addr {
            let hit = if let Ok(ip) = fa.parse::<std::net::IpAddr>() {
                t.lookup(&ip).map(|r| r.net)
            } else if let Ok(p) = fa.parse::<Prefix>() {
                snap.iter().filter(|(n, _)| n.contains(&p)).map(|(n, _)| *n).max_by_key(|n| n.len)
            } else {
                None
            };
            snap.retain(|(n, _)| Some(*n) == hit);
        }
        if let Some(p) = exact {
            snap.retain(|(n, _)| *n == p);
        }
        let mut lines = Vec::new();
        for (_, routes) in snap {
            let mut first = true;
            let mut any = false;
            for (idx, r) in routes.iter().enumerate() {
                if primary && idx > 0 {
                    break;
                }
                if let Some(ids) = &ph
                    && !ids.contains(&r.proto_id)
                {
                    continue;
                }
                let mut r = r.clone();
                if let Some(h) = exp_h {
                    if idx > 0 {
                        break;
                    }
                    let chans = h.channels.lock().unwrap().clone();
                    let Some(ch) = chans.iter().find(|c| c.table.name == *tn) else { break };
                    match ch.export_net(&r.net, false).into_iter().next() {
                        Some(x) => r = x,
                        None => break,
                    }
                }
                if let Some(f) = &filt
                    && run_filter(f, &mut r, &d.cfg.funcs) == Verdict::Reject
                {
                    continue;
                }
                n_routes += 1;
                any = true;
                if !count {
                    fmt_route(&r, idx == 0 && !filtered, all, &mut lines, first);
                }
                first = false;
            }
            if any {
                n_nets += 1;
            }
        }
        if !lines.is_empty() {
            out.push(format!("Table {tn}:"));
            out.extend(lines);
            out.push(String::new());
        }
    }
    if count {
        return Reply::with(1007, out).end(14, format!("{n_routes} of {n_routes} routes for {n_nets} networks"));
    }
    Reply::with(1007, out)
}

/// `show bfd sessions`
pub fn bfd() -> Reply {
    let mut r = Reply::with(0, vec![]);
    r.push(1020, format!("{:<25} {:<10} {:<10} {:<12} {:>8} {:>8}", "IP address", "Interface", "State", "Since", "Interval", "Timeout"));
    for (k, i) in crate::bfd::sessions() {
        let state = if i.state == crate::bfd::packet::BState::Down && i.diag != 0 {
            format!("Down ({})", crate::bfd::packet::diag_name(i.diag))
        } else {
            i.state.name().to_string()
        };
        r.push(
            1020,
            format!(
                "{:<25} {:<10} {:<10} {:<12} {:>8.3} {:>8.3}{}",
                k.peer,
                if k.multihop { "multihop" } else { "---" },
                state,
                fmt_since(i.since),
                i.tx_us as f64 / 1e6,
                i.detect_us as f64 / 1e6,
                if i.owners.is_empty() { String::new() } else { format!("  [{}]", i.owners.join(", ")) }
            ),
        );
    }
    r
}

/// `mrt dump [table NAME|"PATTERN"] to "FILE" [filter NAME | where EXPR]`
pub fn mrt_dump(d: &Daemon, line: &str, args: &[String]) -> Reply {
    let (mut table, mut file, mut filt) = ("master4".to_string(), None, Filter::AcceptAll);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "table" => {
                i += 1;
                table = args.get(i).map(|s| s.trim_matches('"').to_string()).unwrap_or_default();
            }
            "to" => {
                i += 1;
                file = args.get(i).map(|s| s.trim_matches('"').to_string());
            }
            "filter" => {
                i += 1;
                let n = args.get(i).cloned().unwrap_or_default();
                match d.cfg.filters.get(&n) {
                    Some(f) => filt = f.clone(),
                    None => return Reply::err(8002, format!("unknown filter {n}")),
                }
            }
            "where" => {
                let rest = line.split_once(" where ").map(|x| x.1).unwrap_or("");
                match parse_expr(d, rest) {
                    Ok(e) => filt = Filter::Where(Arc::new(e)),
                    Err(e) => return Reply::err(9001, e),
                }
                break;
            }
            s => return Reply::err(9001, format!("syntax error, unexpected '{s}'")),
        }
        i += 1;
    }
    let Some(file) = file.filter(|f| !f.is_empty()) else {
        return Reply::err(8002, "File name not specified");
    };
    match crate::mrt::proto::dump_tables(&d.ctx, &table, &file, &filt, &d.cfg.funcs, false) {
        Ok(lines) => Reply::with(0, lines),
        Err(e) => Reply::err(8002, e),
    }
}

/// `show ospf [neighbors|interface|lsadb] [NAME]`
pub fn ospf(args: &[String]) -> Reply {
    let (what, name) = match args.first().map(|s| s.as_str()) {
        Some(w @ ("neighbors" | "interface" | "lsadb")) => (w, args.get(1)),
        Some(w) if !w.is_empty() => ("summary", args.first()),
        _ => ("summary", None),
    };
    let names = crate::ospf::show::names();
    let name = match name {
        Some(n) => n.trim_matches('"').to_string(),
        None if names.len() == 1 => names[0].clone(),
        None if names.is_empty() => return Reply::err(8005, "No OSPF protocol is up"),
        None => return Reply::err(8005, "There are multiple OSPF protocols running"),
    };
    let Some(s) = crate::ospf::show::get(&name) else { return Reply::err(8005, format!("{name}: OSPF protocol is not up")) };
    let mut r = Reply::with(0, vec![]);
    match what {
        "neighbors" => {
            r.push(1013, format!("{name}:"));
            r.push(1013, format!("{:<12}\t{:>3}\t{:<15}\t{:<5}\t{:<10} {:<12}", "Router ID", "Pri", "     State", "DTime", "Interface", "Router IP"));
            s.neighbors.into_iter().for_each(|l| r.push(1013, l));
        }
        "interface" => {
            r.push(1015, format!("{name}:"));
            s.interfaces.into_iter().for_each(|l| r.push(1015, l));
        }
        "lsadb" => s.lsadb.into_iter().for_each(|l| r.push(1015, l)),
        _ => {
            r.push(1014, format!("{name}:"));
            r.push(1014, format!("Neighbors: {}", s.neighbors.len()));
            r.push(1014, format!("LSAs: {}", s.lsadb.iter().filter(|l| l.starts_with(" 0")).count()));
        }
    }
    r
}
