//! Operators, methods and builtin functions of the filter language.

use super::ast::BinOp;
use super::value::*;
use crate::net::Prefix;
use std::cmp::Ordering;
use std::net::IpAddr;

type R<T> = Result<T, String>;

pub fn glob(pat: &str, s: &str) -> bool {
    let (p, s): (Vec<char>, Vec<char>) = (pat.chars().collect(), s.chars().collect());
    fn g(p: &[char], s: &[char]) -> bool {
        match p.first() {
            None => s.is_empty(),
            Some('*') => (0..=s.len()).any(|i| g(&p[1..], &s[i..])),
            Some('?') => !s.is_empty() && g(&p[1..], &s[1..]),
            Some(c) => s.first() == Some(c) && g(&p[1..], &s[1..]),
        }
    }
    g(&p, &s)
}

pub fn matches(a: &Value, b: &Value) -> R<bool> {
    use Value::*;
    Ok(match (a, b) {
        (_, Set(s)) => match a {
            Path(p) => p.all_asns().iter().any(|x| s.contains(&Int(*x as i64))),
            Clist(l) => l.iter().any(|c| s.contains(&Pair(*c))),
            EcList(l) => l.iter().any(|c| s.contains(&Ec(*c))),
            LcList(l) => l.iter().any(|c| s.contains(&Lc(*c))),
            v => s.contains(v),
        },
        (Prefix(x), Prefix(y)) => y.contains(x),
        (Ip(x), Prefix(y)) => y.contains_ip(x),
        (Path(p), PathMask(m)) => path_match(p, m),
        (Path(p), Int(x)) => p.contains(*x as u32),
        (Clist(l), Pair(c)) => l.contains(c),
        (EcList(l), Ec(c)) => l.contains(c),
        (LcList(l), Lc(c)) => l.contains(c),
        (Str(s), Str(p)) => glob(p, s),
        (Int(x), Clist(l)) => l.contains(&(*x as u32)),
        (Pair(x), Clist(l)) => l.contains(x),
        _ => return Err(format!("operator ~ not defined for {a} and {b}")),
    })
}

pub fn binop(op: BinOp, a: &Value, b: &Value) -> R<Value> {
    use Value::*;
    let ints = || -> R<(i64, i64)> {
        match (a, b) {
            (Int(x), Int(y)) => Ok((*x, *y)),
            _ => Err(format!("integers expected for {op:?}, got {a} and {b}")),
        }
    };
    Ok(match op {
        BinOp::Add => {
            let (x, y) = ints()?;
            Int(x + y)
        }
        BinOp::Sub => {
            let (x, y) = ints()?;
            Int(x - y)
        }
        BinOp::Mul => {
            let (x, y) = ints()?;
            Int(x * y)
        }
        BinOp::Div | BinOp::Mod => {
            let (x, y) = ints()?;
            if y == 0 {
                return Err("division by zero".into());
            }
            Int(if op == BinOp::Div { x / y } else { x % y })
        }
        BinOp::BitAnd => {
            let (x, y) = ints()?;
            Int(x & y)
        }
        BinOp::BitOr => {
            let (x, y) = ints()?;
            Int(x | y)
        }
        BinOp::Eq => Bool(equal(a, b)),
        BinOp::Ne => Bool(!equal(a, b)),
        BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
            let o = cmp(a, b).ok_or_else(|| format!("cannot compare {a} and {b}"))?;
            Bool(match op {
                BinOp::Lt => o == Ordering::Less,
                BinOp::Le => o != Ordering::Greater,
                BinOp::Gt => o == Ordering::Greater,
                _ => o != Ordering::Less,
            })
        }
        BinOp::Match => Bool(matches(a, b)?),
        BinOp::NotMatch => Bool(!matches(a, b)?),
        BinOp::And | BinOp::Or => unreachable!(),
    })
}

fn list_op(list: Value, x: &Value, op: &str) -> R<Value> {
    use Value::*;
    // op: add | delete | filter
    let keep = |item: &Value| -> R<bool> {
        let hit = match x {
            Set(s) => s.contains(item),
            Clist(l) => matches!(item, Pair(p) if l.contains(p)),
            EcList(l) => matches!(item, Ec(p) if l.contains(p)),
            LcList(l) => matches!(item, Lc(p) if l.contains(p)),
            v => equal(item, v),
        };
        Ok(if op == "delete" { !hit } else { hit })
    };
    Ok(match (list, op) {
        (Clist(mut l), "add") => {
            match x {
                Pair(p) => l.push(*p),
                Int(p) => l.push(*p as u32),
                Clist(o) => l.extend(o),
                v => return Err(format!("cannot add {v} to clist")),
            }
            l.sort();
            l.dedup();
            Clist(l)
        }
        (EcList(mut l), "add") => {
            match x {
                Ec(p) => l.push(*p),
                EcList(o) => l.extend(o),
                v => return Err(format!("cannot add {v} to eclist")),
            }
            l.sort();
            l.dedup();
            EcList(l)
        }
        (LcList(mut l), "add") => {
            match x {
                Lc(p) => l.push(*p),
                LcList(o) => l.extend(o),
                v => return Err(format!("cannot add {v} to lclist")),
            }
            l.sort();
            l.dedup();
            LcList(l)
        }
        (Clist(l), _) => {
            let mut o = Vec::new();
            for c in l {
                if keep(&Pair(c))? {
                    o.push(c)
                }
            }
            Clist(o)
        }
        (EcList(l), _) => {
            let mut o = Vec::new();
            for c in l {
                if keep(&Ec(c))? {
                    o.push(c)
                }
            }
            EcList(o)
        }
        (LcList(l), _) => {
            let mut o = Vec::new();
            for c in l {
                if keep(&Lc(c))? {
                    o.push(c)
                }
            }
            LcList(o)
        }
        (Path(mut p), "delete") => {
            match x {
                Int(a) => p.delete(|v| v == *a as u32),
                Set(s) => p.delete(|v| s.contains(&Int(v as i64))),
                v => return Err(format!("cannot delete {v} from path")),
            }
            Path(p)
        }
        (Path(mut p), "filter") => {
            match x {
                Int(a) => p.filter(|v| v == *a as u32),
                Set(s) => p.filter(|v| s.contains(&Int(v as i64))),
                v => return Err(format!("cannot filter path by {v}")),
            }
            Path(p)
        }
        (l, _) => return Err(format!("{op} not applicable to {l}")),
    })
}

pub fn builtin(name: &str, a: &[Value]) -> R<Option<Value>> {
    use Value::*;
    Ok(Some(match (name, a) {
        ("prepend", [Path(p), x]) => {
            let mut p = p.clone();
            p.prepend(match x {
                Int(i) => *i as u32,
                v => return Err(format!("prepend: ASN expected, got {v}")),
            });
            Path(p)
        }
        ("add" | "delete" | "filter", [l, x]) => list_op(l.clone(), x, name)?,
        ("format", [x]) => Str(x.to_string()),
        ("defined", [x]) => Bool(!matches!(x, Void)),
        ("from_hex", [Str(_)]) => return Err("from_hex: bytestrings not supported".into()),
        _ => return Ok(None),
    }))
}

pub fn method(o: Value, name: &str, args: Vec<Value>) -> R<Value> {
    use Value::*;
    Ok(match (o, name, args.as_slice()) {
        (Path(p), "len", []) => Int(p.length() as i64),
        (Path(p), "first", []) => Int(p.first().unwrap_or(0) as i64),
        (Path(p), "last", []) => Int(p.last().unwrap_or(0) as i64),
        (Path(p), "last_nonaggregated", []) => Int(p.last_nonaggregated().unwrap_or(0) as i64),
        (Path(p), "empty", []) => {
            let _ = p;
            Path(crate::attrs::AsPath::new())
        }
        (Path(p), "min", []) => Int(p.all_asns().into_iter().min().unwrap_or(0) as i64),
        (Path(p), "max", []) => Int(p.all_asns().into_iter().max().unwrap_or(0) as i64),
        (Path(p), "prepend", [x]) => builtin("prepend", &[Path(p), x.clone()])?.unwrap(),
        (Clist(l), "len", []) => Int(l.len() as i64),
        (EcList(l), "len", []) => Int(l.len() as i64),
        (LcList(l), "len", []) => Int(l.len() as i64),
        (Clist(_), "empty", []) => Clist(vec![]),
        (EcList(_), "empty", []) => EcList(vec![]),
        (LcList(_), "empty", []) => LcList(vec![]),
        (Clist(l), "min", []) => l.iter().min().map(|c| Pair(*c)).unwrap_or(Void),
        (Clist(l), "max", []) => l.iter().max().map(|c| Pair(*c)).unwrap_or(Void),
        (LcList(l), "min", []) => l.iter().min().map(|c| Lc(*c)).unwrap_or(Void),
        (LcList(l), "max", []) => l.iter().max().map(|c| Lc(*c)).unwrap_or(Void),
        (l @ (Clist(_) | EcList(_) | LcList(_) | Path(_)), m @ ("add" | "delete" | "filter"), [x]) => {
            list_op(l, x, m)?
        }
        (Prefix(p), "ip", []) => Ip(p.addr),
        (Prefix(p), "len", []) => Int(p.len as i64),
        (Prefix(p), "type", []) => Enum(EnumKind::NetType, if p.addr.is_ipv4() { 1 } else { 2 }),
        (Prefix(p), "is_v4", []) => Bool(p.addr.is_ipv4()),
        (Prefix(p), "src" | "dst", []) => Prefix(p),
        (Ip(ip), "mask", [Int(l)]) => Ip(crate::net::Prefix::new(ip, *l as u8).addr),
        (Ip(ip), "is_v4", []) => Bool(ip.is_ipv4()),
        (Prefix(p), "mask", [Int(l)]) => Prefix(crate::net::Prefix::new(p.addr, (*l as u8).min(p.len))),
        (Pair(p), "asn", []) => Int((p >> 16) as i64),
        (Pair(p), "data", []) => Int((p & 0xFFFF) as i64),
        (Lc(l), "asn", []) => Int(l.0 as i64),
        (Lc(l), "data1", []) => Int(l.1 as i64),
        (Lc(l), "data2", []) => Int(l.2 as i64),
        (Ec(e), "asn", []) => Int(((e.0 >> 32) & 0xFFFF) as i64),
        (Ec(e), "data", []) => Int((e.0 & 0xFFFF_FFFF) as i64),
        (Str(s), "len", []) => Int(s.len() as i64),
        (Quad(q), "is_v4", []) => {
            let _ = q;
            Bool(true)
        }
        (o, m, _) => return Err(format!("method .{m} not defined for {o}")),
    })
}

/// Helper used by parsers: an IP + length into a Prefix value.
pub fn make_prefix(ip: IpAddr, len: u8) -> R<Prefix> {
    if len > crate::net::Afi::of(&ip).max_len() {
        return Err(format!("prefix length {len} too long"));
    }
    Ok(Prefix::new(ip, len))
}
