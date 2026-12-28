//! Minimal JSON value, strict parser and canonical serializer.
//! Canonical form (sorted keys, no whitespace, normalized numbers) is what
//! gets hashed for cache keys and receipt digests, so key order and
//! whitespace in the input never change identity.
//!
//! Strictness that matters for a verifier: duplicate object keys are
//! rejected (a receipt must not say two things at once), nesting depth is
//! bounded, raw control characters in strings are rejected, and numbers
//! must follow the JSON grammar.

use std::collections::BTreeMap;

pub const MAX_DEPTH: usize = 128;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// Normalized numeric literal (integers exact within i64/u64).
    Num(String),
    Str(String),
    Arr(Vec<Value>),
    Obj(BTreeMap<String, Value>),
}

impl Value {
    pub fn obj(pairs: Vec<(&str, Value)>) -> Value {
        Value::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }
    pub fn s(v: &str) -> Value {
        Value::Str(v.to_string())
    }
    pub fn i(v: i64) -> Value {
        Value::Num(v.to_string())
    }
    pub fn u(v: u64) -> Value {
        Value::Num(v.to_string())
    }
    pub fn f(v: f64) -> Value {
        Value::Num(normalize_num(&v.to_string()))
    }
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(m) => m.get(key),
            _ => None,
        }
    }
    pub fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        match self {
            Value::Obj(m) => m.get_mut(key),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Num(n) => n.parse().ok(),
            _ => None,
        }
    }
    /// Integer value if this number is integral and fits in i64.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Num(n) => n.parse::<i64>().ok(),
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Num(n) => n.parse::<u64>().ok(),
            _ => None,
        }
    }
    pub fn is_integer(&self) -> bool {
        match self {
            Value::Num(n) => n.parse::<i64>().is_ok() || n.parse::<u64>().is_ok(),
            _ => false,
        }
    }
    /// Canonical serialization: sorted keys (BTreeMap), no whitespace.
    pub fn to_canonical(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, false, 0);
        out
    }
    /// Human-readable pretty form (2-space indent, sorted keys).
    pub fn to_pretty(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, true, 0);
        out.push('\n');
        out
    }
    fn write(&self, out: &mut String, pretty: bool, depth: usize) {
        match self {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Num(n) => out.push_str(n),
            Value::Str(s) => write_string(s, out),
            Value::Arr(a) => {
                if a.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    if pretty {
                        out.push('\n');
                        out.push_str(&"  ".repeat(depth + 1));
                    }
                    v.write(out, pretty, depth + 1);
                }
                if pretty {
                    out.push('\n');
                    out.push_str(&"  ".repeat(depth));
                }
                out.push(']');
            }
            Value::Obj(m) => {
                if m.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push('{');
                for (i, (k, v)) in m.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    if pretty {
                        out.push('\n');
                        out.push_str(&"  ".repeat(depth + 1));
                    }
                    write_string(k, out);
                    out.push(':');
                    if pretty {
                        out.push(' ');
                    }
                    v.write(out, pretty, depth + 1);
                }
                if pretty {
                    out.push('\n');
                    out.push_str(&"  ".repeat(depth));
                }
                out.push('}');
            }
        }
    }
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn normalize_num(raw: &str) -> String {
    if let Ok(i) = raw.parse::<i64>() {
        return i.to_string();
    }
    if let Ok(u) = raw.parse::<u64>() {
        return u.to_string();
    }
    match raw.parse::<f64>() {
        Ok(f) if f == f.trunc() && f.abs() < 9.007_199_254_740_992e15 => format!("{}", f as i64),
        Ok(f) => {
            let s = format!("{:.10}", f);
            let s = s.trim_end_matches('0').trim_end_matches('.').to_string();
            if s == "-0" {
                "0".to_string()
            } else {
                s
            }
        }
        Err(_) => raw.to_string(),
    }
}

pub struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
}

pub fn parse(input: &str) -> Result<Value, String> {
    let mut p = Parser {
        b: input.as_bytes(),
        pos: 0,
    };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.pos != p.b.len() {
        return Err(format!("trailing bytes at {}", p.pos));
    }
    Ok(v)
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.pos < self.b.len() && matches!(self.b[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Result<u8, String> {
        self.b
            .get(self.pos)
            .copied()
            .ok_or_else(|| "unexpected EOF".to_string())
    }
    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err(format!("nesting deeper than {MAX_DEPTH}"));
        }
        match self.peek()? {
            b'{' => {
                self.pos += 1;
                let mut map = BTreeMap::new();
                self.ws();
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Ok(Value::Obj(map));
                }
                loop {
                    self.ws();
                    let key = match self.value(depth + 1)? {
                        Value::Str(s) => s,
                        _ => return Err("object key must be string".into()),
                    };
                    self.ws();
                    if self.peek()? != b':' {
                        return Err("expected ':'".into());
                    }
                    self.pos += 1;
                    self.ws();
                    let v = self.value(depth + 1)?;
                    if map.insert(key.clone(), v).is_some() {
                        return Err(format!("duplicate key \"{key}\""));
                    }
                    self.ws();
                    match self.peek()? {
                        b',' => {
                            self.pos += 1;
                        }
                        b'}' => {
                            self.pos += 1;
                            break;
                        }
                        c => return Err(format!("expected ',' or '}}', got '{}'", c as char)),
                    }
                }
                Ok(Value::Obj(map))
            }
            b'[' => {
                self.pos += 1;
                let mut arr = Vec::new();
                self.ws();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Ok(Value::Arr(arr));
                }
                loop {
                    self.ws();
                    arr.push(self.value(depth + 1)?);
                    self.ws();
                    match self.peek()? {
                        b',' => {
                            self.pos += 1;
                        }
                        b']' => {
                            self.pos += 1;
                            break;
                        }
                        c => return Err(format!("expected ',' or ']', got '{}'", c as char)),
                    }
                }
                Ok(Value::Arr(arr))
            }
            b'"' => Ok(Value::Str(self.string()?)),
            b't' => self.lit("true", Value::Bool(true)),
            b'f' => self.lit("false", Value::Bool(false)),
            b'n' => self.lit("null", Value::Null),
            b'-' | b'0'..=b'9' => self.number(),
            c => Err(format!("unexpected '{}' at {}", c as char, self.pos)),
        }
    }
    fn lit(&mut self, s: &str, v: Value) -> Result<Value, String> {
        if self.b[self.pos..].starts_with(s.as_bytes()) {
            self.pos += s.len();
            Ok(v)
        } else {
            Err(format!("bad literal at {}", self.pos))
        }
    }
    fn number(&mut self) -> Result<Value, String> {
        // JSON grammar: -?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?
        let start = self.pos;
        if self.peek()? == b'-' {
            self.pos += 1;
        }
        match self.peek()? {
            b'0' => {
                self.pos += 1;
            }
            b'1'..=b'9' => {
                while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("bad number at {start}")),
        }
        if self.pos < self.b.len() && self.b[self.pos] == b'.' {
            self.pos += 1;
            if self.pos >= self.b.len() || !self.b[self.pos].is_ascii_digit() {
                return Err(format!("bad number at {start}"));
            }
            while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos < self.b.len() && matches!(self.b[self.pos], b'e' | b'E') {
            self.pos += 1;
            if self.pos < self.b.len() && matches!(self.b[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            if self.pos >= self.b.len() || !self.b[self.pos].is_ascii_digit() {
                return Err(format!("bad number at {start}"));
            }
            while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(&self.b[start..self.pos]).map_err(|e| e.to_string())?;
        raw.parse::<f64>()
            .map_err(|_| format!("bad number '{raw}'"))?;
        Ok(Value::Num(normalize_num(raw)))
    }
    fn string(&mut self) -> Result<String, String> {
        self.pos += 1; // opening quote
        let mut out = String::new();
        loop {
            let c = self.peek()?;
            match c {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let e = self.peek()?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            if (0xD800..0xDC00).contains(&hi) {
                                if self.b[self.pos..].starts_with(b"\\u") {
                                    self.pos += 2;
                                    let lo = self.hex4()?;
                                    if (0xDC00..0xE000).contains(&lo) {
                                        let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                        out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                                    } else {
                                        return Err("bad surrogate pair".into());
                                    }
                                } else {
                                    return Err("lone surrogate".into());
                                }
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err("lone surrogate".into());
                            } else {
                                out.push(char::from_u32(hi).ok_or("bad \\u escape")?);
                            }
                        }
                        _ => return Err("bad escape".into()),
                    }
                }
                0x00..=0x1f => return Err("raw control character in string".into()),
                _ => {
                    let rest =
                        std::str::from_utf8(&self.b[self.pos..]).map_err(|e| e.to_string())?;
                    let ch = rest.chars().next().ok_or("unexpected EOF")?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }
    fn hex4(&mut self) -> Result<u32, String> {
        if self.pos + 4 > self.b.len() {
            return Err("bad \\u escape".into());
        }
        let s = std::str::from_utf8(&self.b[self.pos..self.pos + 4]).map_err(|e| e.to_string())?;
        self.pos += 4;
        u32::from_str_radix(s, 16).map_err(|_| "bad \\u escape".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_sorts_keys_and_normalizes_numbers() {
        let v = parse(r#"{"b":1.0,"a":[true,null,"x\n"],"c":1e2}"#).unwrap();
        assert_eq!(v.to_canonical(), r#"{"a":[true,null,"x\n"],"b":1,"c":100}"#);
        let w = parse("{ \"c\" : 100, \"a\" : [ true, null, \"x\\n\" ], \"b\" : 1 }").unwrap();
        assert_eq!(v.to_canonical(), w.to_canonical());
    }
    #[test]
    fn unicode_escapes() {
        assert_eq!(parse(r#""\u4e2d\ud83d\ude00""#).unwrap(), Value::s("中😀"));
    }
    #[test]
    fn rejects_garbage_duplicates_and_depth() {
        assert!(parse("{").is_err());
        assert!(parse("{} extra").is_err());
        assert!(parse(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse("01").is_err());
        assert!(parse(&"[".repeat(200)).is_err());
        assert!(parse("\"a\u{0001}b\"").is_err());
    }
}
