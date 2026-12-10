//! Lexer shared by the configuration and filter language.

use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq)]
pub enum Tok {
    Ident(String),
    Num(u64),
    Ip(IpAddr),
    Str(String),
    /// Punctuation / operators: ; , { } ( ) [ ] = == != < > <= >= + - * / % ! && || ~ !~ . .. : -> ?
    P(&'static str),
    Eof,
}

#[derive(Clone, Debug)]
pub struct Token {
    pub tok: Tok,
    pub line: usize,
}

const PUNCT: &[&str] = &[
    "->", "..", "==", "!=", "<=", ">=", "&&", "||", "!~", "++", "--", ";", ",", "{", "}", "(", ")", "[", "]", "=", "<",
    ">", "+", "-", "*", "/", "%", "!", "~", ".", ":", "?", "&", "|",
];

pub fn lex(src: &str) -> Result<Vec<Token>, String> {
    let b = src.as_bytes();
    let mut i = 0;
    let mut line = 1;
    let mut out = Vec::new();
    while i < b.len() {
        let c = b[i];
        if c == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'#' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                if b[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            i += 2;
            continue;
        }
        if c == b'"' {
            let mut s = String::new();
            i += 1;
            while i < b.len() && b[i] != b'"' {
                if b[i] == b'\\' && i + 1 < b.len() {
                    i += 1;
                    s.push(match b[i] {
                        b'n' => '\n',
                        b't' => '\t',
                        x => x as char,
                    });
                } else {
                    if b[i] == b'\n' {
                        line += 1;
                    }
                    s.push(b[i] as char);
                }
                i += 1;
            }
            if i >= b.len() {
                return Err(format!("line {line}: unterminated string"));
            }
            i += 1;
            out.push(Token { tok: Tok::Str(s), line });
            continue;
        }
        // IPv6 literal attempt
        if c.is_ascii_hexdigit() || (c == b':' && b.get(i + 1) == Some(&b':')) {
            let mut j = i;
            while j < b.len() && (b[j].is_ascii_hexdigit() || b[j] == b':' || b[j] == b'.') {
                j += 1;
            }
            let s = &src[i..j];
            if s.contains(':') {
                // Try progressively shorter candidates (handles trailing ':' like "case 1:")
                let mut k = j;
                let mut found = false;
                while k > i {
                    if let Ok(ip) = src[i..k].parse::<std::net::Ipv6Addr>()
                        && src[i..k].contains(':')
                    {
                        out.push(Token { tok: Tok::Ip(IpAddr::V6(ip)), line });
                        i = k;
                        found = true;
                        break;
                    }
                    k -= 1;
                }
                if found {
                    continue;
                }
            }
        }
        if c.is_ascii_digit() {
            if c == b'0' && matches!(b.get(i + 1), Some(b'x') | Some(b'X')) {
                let mut j = i + 2;
                while j < b.len() && b[j].is_ascii_hexdigit() {
                    j += 1;
                }
                let v = u64::from_str_radix(&src[i + 2..j], 16).map_err(|e| format!("line {line}: {e}"))?;
                out.push(Token { tok: Tok::Num(v), line });
                i = j;
                continue;
            }
            let mut j = i;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            // IPv4 a.b.c.d (but not "1..5")
            let mut k = j;
            let mut dots = 0;
            while dots < 3 && k + 1 < b.len() && b[k] == b'.' && b[k + 1].is_ascii_digit() {
                k += 1;
                while k < b.len() && b[k].is_ascii_digit() {
                    k += 1;
                }
                dots += 1;
            }
            if dots == 3 {
                let ip: std::net::Ipv4Addr = src[i..k].parse().map_err(|_| format!("line {line}: bad IPv4 address"))?;
                out.push(Token { tok: Tok::Ip(IpAddr::V4(ip)), line });
                i = k;
                continue;
            }
            let v: u64 = src[i..j].parse().map_err(|e| format!("line {line}: {e}"))?;
            // time units: 5 s / ms are parsed by the parser; just number here
            out.push(Token { tok: Tok::Num(v), line });
            i = j;
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' {
            let mut j = i;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                j += 1;
            }
            out.push(Token { tok: Tok::Ident(src[i..j].to_string()), line });
            i = j;
            continue;
        }
        if c == b'\'' {
            // quoted symbol 'name with chars'
            let mut j = i + 1;
            while j < b.len() && b[j] != b'\'' {
                j += 1;
            }
            out.push(Token { tok: Tok::Ident(src[i + 1..j].to_string()), line });
            i = j + 1;
            continue;
        }
        match PUNCT.iter().find(|p| src[i..].starts_with(**p)) {
            Some(p) => {
                // "++"/"--" are not operators in BIRD; split them
                let p: &'static str = if *p == "++" { "+" } else if *p == "--" { "-" } else { p };
                out.push(Token { tok: Tok::P(p), line });
                i += p.len();
            }
            None => return Err(format!("line {line}: unexpected character '{}'", c as char)),
        }
    }
    out.push(Token { tok: Tok::Eof, line });
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lex_basic() {
        let t = lex("router id 1.2.3.4; net ~ [ 2001:db8::/32+, 10.0.0.0/8{16,24} ]; case x { 1: print \"a\"; } 1..5 # c").unwrap();
        let v: Vec<Tok> = t.into_iter().map(|t| t.tok).collect();
        assert_eq!(v[2], Tok::Ip("1.2.3.4".parse().unwrap()));
        assert!(v.contains(&Tok::Ip("2001:db8::".parse().unwrap())));
        assert!(v.contains(&Tok::P("..")));
        assert!(v.contains(&Tok::Str("a".into())));
        let i = v.iter().position(|x| *x == Tok::Ident("case".into())).unwrap();
        assert_eq!(v[i + 3], Tok::Num(1));
        assert_eq!(v[i + 4], Tok::P(":"));
    }
}
