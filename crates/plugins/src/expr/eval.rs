//! The evaluator: expr-lang's VM semantics (`vm/vm.go`, `vm/runtime`,
//! `builtin`) over the checked tree.

use std::net::IpAddr;

use kerndns_core::{Context, Request};
use regex::Regex;

use super::Env;
use super::check::regexp_error;
use super::gotime::{self, Loc, Time};
use super::json;
use super::value::{Map, MapKind, Value, compare, equal, format_value, less, type_name};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EnvFn {
    Type,
    Name,
    Class,
    Proto,
    Size,
    ClientIp,
    Port,
    Id,
    Opcode,
    Do,
    Bufsize,
    ServerIp,
    ServerPort,
    Incidr,
    Metadata,
    Group,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PredKind {
    All,
    None,
    Any,
    One,
    Filter,
    Map,
    Count,
    Sum,
    Find,
    FindIndex,
    FindLast,
    FindLastIndex,
    GroupBy,
    SortBy,
    Reduce,
}

impl PredKind {
    pub(super) fn of(name: &str) -> Option<PredKind> {
        Some(match name {
            "all" => PredKind::All,
            "none" => PredKind::None,
            "any" => PredKind::Any,
            "one" => PredKind::One,
            "filter" => PredKind::Filter,
            "map" => PredKind::Map,
            "count" => PredKind::Count,
            "sum" => PredKind::Sum,
            "find" => PredKind::Find,
            "findIndex" => PredKind::FindIndex,
            "findLast" => PredKind::FindLast,
            "findLastIndex" => PredKind::FindLastIndex,
            "groupBy" => PredKind::GroupBy,
            "sortBy" => PredKind::SortBy,
            "reduce" => PredKind::Reduce,
            _ => return None,
        })
    }
}

/// The checked program.
#[derive(Debug)]
pub(super) enum Expr {
    Lit(Value),
    Array(Vec<Expr>),
    Map(Vec<(Expr, Expr)>),
    /// A `template` variable.
    Var(usize),
    /// A `let` variable.
    Local(usize),
    Pointer,
    PointerIndex,
    PointerAcc,
    Env(EnvFn, Vec<Expr>),
    /// Calling a variable (never a function here: it fails when run).
    CallValue(Box<Expr>, Vec<Expr>),
    Method {
        recv: Box<Expr>,
        name: String,
        args: Vec<Expr>,
        optional: bool,
    },
    Builtin(&'static str, Vec<Expr>),
    Pred {
        kind: PredKind,
        coll: Box<Expr>,
        body: Option<Box<Expr>>,
        extra: Option<Box<Expr>>,
    },
    Not(Box<Expr>),
    Neg(Box<Expr>),
    Bin(&'static str, Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Coalesce(Box<Expr>, Box<Expr>),
    /// `x in [string literals...]` (the optimizer's `inArray`).
    InSet(Box<Expr>, Vec<String>),
    MatchRe(Box<Expr>, Regex),
    Cond(Box<Expr>, Box<Expr>, Box<Expr>),
    Chain(Box<Expr>),
    Fetch {
        base: Box<Expr>,
        prop: Box<Expr>,
        optional: bool,
    },
    Slice {
        base: Box<Expr>,
        from: Option<Box<Expr>>,
        to: Option<Box<Expr>>,
    },
    Let(usize, Box<Expr>, Box<Expr>),
    Seq(Vec<Expr>),
}

/// Why evaluation stopped: an error, or a `?.` on nil ending its chain.
enum Flow {
    Err(String),
    Nil,
}

impl From<String> for Flow {
    fn from(e: String) -> Flow {
        Flow::Err(e)
    }
}

type R = Result<Value, Flow>;

/// `conf.DefaultMemoryBudget`.
const MEMORY_BUDGET: u64 = 1_000_000;

struct Scope {
    items: Vec<Value>,
    index: usize,
    acc: Value,
}

pub(super) struct Rt<'a> {
    pub ctx: &'a Context,
    pub req: &'a Request,
    pub env: &'a Env<'a>,
    locals: Vec<Value>,
    scopes: Vec<Scope>,
    memory: u64,
}

pub(super) fn run(e: &Expr, slots: usize, ctx: &Context, req: &Request, env: &Env<'_>) -> Result<Value, String> {
    let mut rt = Rt {
        ctx,
        req,
        env,
        locals: vec![Value::Nil; slots],
        scopes: Vec::new(),
        memory: 0,
    };
    match rt.eval(e) {
        Ok(v) => Ok(v),
        Err(Flow::Err(e)) => Err(e),
        Err(Flow::Nil) => Ok(Value::Nil),
    }
}

fn s(v: Value) -> Result<String, String> {
    match v {
        Value::Str(s) => Ok(s),
        other => Err(format!(
            "interface conversion: interface {{}} is {}, not string",
            type_name(&other)
        )),
    }
}

fn boolean(v: &Value) -> Result<bool, String> {
    match v {
        Value::Bool(b) => Ok(*b),
        other => Err(format!(
            "interface conversion: interface {{}} is {}, not bool",
            type_name(other)
        )),
    }
}

/// `runtime.ToInt`.
fn to_int(v: &Value) -> Result<i64, String> {
    match v {
        Value::Int(i) => Ok(*i),
        Value::Float(f) => Ok(float_to_int(*f)),
        other => Err(format!("invalid operation: int({})", type_name(other))),
    }
}

/// Go's float64 → int conversion on amd64 (out of range is MinInt64).
fn float_to_int(f: f64) -> i64 {
    if f.is_nan() || f >= 9_223_372_036_854_775_808.0 || f < -9_223_372_036_854_775_808.0 {
        i64::MIN
    } else {
        f as i64
    }
}

/// `runtime.ToFloat64`.
fn to_float(v: &Value) -> Result<f64, String> {
    match v {
        Value::Int(i) => Ok(*i as f64),
        Value::Float(f) => Ok(*f),
        other => Err(format!("invalid operation: float({})", type_name(other))),
    }
}

/// `toInt` of the bit builtins (integers only).
fn bit_int(v: &Value, name: &str) -> Result<i64, String> {
    match v {
        Value::Int(i) => Ok(*i),
        other => Err(format!(
            "cannot use {} as argument (type int) to call {name}",
            type_name(other)
        )),
    }
}

fn is_nil(v: &Value) -> bool {
    matches!(v, Value::Nil)
}

/// The elements a predicate iterates (`OpBegin`).
fn iterate(v: Value) -> Result<Vec<Value>, String> {
    match v {
        Value::List(l) => Ok(l),
        Value::Bytes(b) => Ok(b.into_iter().map(|x| Value::Int(i64::from(x))).collect()),
        Value::Str(s) => Ok(s.bytes().map(|x| Value::Int(i64::from(x))).collect()),
        Value::Map(m) if m.is_empty() => Ok(Vec::new()),
        Value::Map(_) => Err("reflect: call of reflect.Value.Index on map Value".into()),
        Value::Nil => Err("reflect: call of reflect.Value.Len on zero Value".into()),
        other => Err(format!(
            "reflect: call of reflect.Value.Len on {} Value",
            kind_name(&other)
        )),
    }
}

fn kind_name(v: &Value) -> &'static str {
    match v {
        Value::Nil => "invalid",
        Value::Bool(_) => "bool",
        Value::Int(_) | Value::Month(_) | Value::Weekday(_) => "int",
        Value::Duration(_) => "int64",
        Value::Float(_) => "float64",
        Value::Str(_) => "string",
        Value::List(_) | Value::Bytes(_) => "slice",
        Value::Map(_) => "map",
        Value::Time(_) => "struct",
        Value::Location(_) => "ptr",
    }
}

/// A slice's elements, for the builtins that take any slice.
fn elements(v: &Value) -> Option<Vec<Value>> {
    match v {
        Value::List(l) => Some(l.clone()),
        Value::Bytes(b) => Some(b.iter().map(|x| Value::Int(i64::from(*x))).collect()),
        _ => None,
    }
}

/// `runtime.Fetch`.
fn fetch(from: &Value, i: &Value) -> Result<Value, String> {
    let index = |len: usize| -> Result<usize, String> {
        let mut idx = to_int(i)?;
        if idx < 0 {
            idx += len as i64;
        }
        if idx < 0 || idx >= len as i64 {
            return Err(format!("index out of range: {idx} (array length is {len})"));
        }
        Ok(idx as usize)
    };
    match from {
        Value::Nil => Err(format!("cannot fetch {} from <nil>", format_value(i))),
        Value::List(l) => Ok(l[index(l.len())?].clone()),
        Value::Bytes(b) => Ok(Value::Int(i64::from(b[index(b.len())?]))),
        Value::Str(s) => Ok(Value::Int(i64::from(s.as_bytes()[index(s.len())?]))),
        Value::Map(m) => map_index(m, i).map(|v| v.unwrap_or_else(|| map_zero(m))),
        Value::Time(_) | Value::Duration(_) | Value::Month(_) | Value::Weekday(_) | Value::Location(_) if matches!(i, Value::Str(n) if super::check::method_sig(&value_ty(from), n).is_some()) => {
            Err("method values are not supported by KernDNS's expression evaluator".into())
        }
        other => Err(format!("cannot fetch {} from {}", format_value(i), type_name(other))),
    }
}

fn value_ty(v: &Value) -> super::types::Ty {
    use super::types::Ty;
    match v {
        Value::Time(_) => Ty::Time,
        Value::Duration(_) => Ty::Duration,
        Value::Month(_) => Ty::Month,
        Value::Weekday(_) => Ty::Weekday,
        Value::Location(_) => Ty::Location,
        _ => Ty::Any,
    }
}

/// A missing key's value: the element type's zero value (a nil slice
/// prints like an empty one).
fn map_zero(m: &Map) -> Value {
    match m.kind {
        MapKind::AnyList => Value::List(Vec::new()),
        _ => Value::Nil,
    }
}

/// `reflect.Value.MapIndex` with Go's key type rules.
fn map_index(m: &Map, key: &Value) -> Result<Option<Value>, String> {
    match (m.kind, key) {
        (MapKind::StrAny, Value::Nil) => Ok(m.get(&Value::Str(String::new())).cloned()),
        (MapKind::StrAny, Value::Str(_)) | (MapKind::AnyAny | MapKind::AnyList, _) => {
            if matches!(key, Value::List(_) | Value::Map(_) | Value::Bytes(_)) {
                return Err(format!("runtime error: hash of unhashable type {}", type_name(key)));
            }
            Ok(m.get(key).cloned())
        }
        (MapKind::StrAny, other) => Err(format!(
            "reflect.Value.MapIndex: value of type {} is not assignable to type string",
            type_name(other)
        )),
    }
}

/// `runtime.In`.
fn contains_value(needle: &Value, array: &Value) -> Result<bool, String> {
    match array {
        Value::Nil => Ok(false),
        Value::List(l) => Ok(l.iter().any(|x| equal(x, needle))),
        Value::Bytes(b) => Ok(b.iter().any(|x| equal(&Value::Int(i64::from(*x)), needle))),
        Value::Map(m) => Ok(map_index(m, needle)?.is_some()),
        Value::Time(_) | Value::Location(_) => match needle {
            Value::Str(_) => Ok(false),
            other => Err(format!(
                "cannot use {} as field name of {}",
                type_name(other),
                type_name(array)
            )),
        },
        other => Err(format!("operator \"in\" not defined on {}", type_name(other))),
    }
}

/// `runtime.Add`, `Subtract`, ... for `op`.
fn arith(op: &str, a: Value, b: Value) -> Result<Value, String> {
    use Value::*;
    let bad = |a: &Value, b: &Value| {
        let op = if op == "%" { "%" } else { op };
        format!("invalid operation: {} {op} {}", type_name(a), type_name(b))
    };
    Ok(match op {
        "+" => match (a, b) {
            (Int(x), Int(y)) => Int(x.wrapping_add(y)),
            (Str(x), Str(y)) => Str(x + &y),
            (Time(t), Duration(d)) | (Duration(d), Time(t)) => Time(Box::new(t.add(d))),
            (Duration(x), Duration(y)) => Duration(x.wrapping_add(y)),
            (a @ (Int(_) | Float(_)), b @ (Int(_) | Float(_))) => Float(to_float(&a)? + to_float(&b)?),
            (a, b) => return Err(bad(&a, &b)),
        },
        "-" => match (a, b) {
            (Int(x), Int(y)) => Int(x.wrapping_sub(y)),
            (Time(t), Time(u)) => Duration(t.sub(&u)),
            (Time(t), Duration(d)) => Time(Box::new(t.add(d.wrapping_neg()))),
            (Duration(x), Duration(y)) => Duration(x.wrapping_sub(y)),
            (a @ (Int(_) | Float(_)), b @ (Int(_) | Float(_))) => Float(to_float(&a)? - to_float(&b)?),
            (a, b) => return Err(bad(&a, &b)),
        },
        "*" => match (a, b) {
            (Int(x), Int(y)) => Int(x.wrapping_mul(y)),
            (Int(x), Duration(y)) | (Duration(x), Int(y)) | (Duration(x), Duration(y)) => Duration(x.wrapping_mul(y)),
            (Float(x), Duration(y)) | (Duration(y), Float(x)) => Float(x * y as f64),
            (a @ (Int(_) | Float(_)), b @ (Int(_) | Float(_))) => Float(to_float(&a)? * to_float(&b)?),
            (a, b) => return Err(bad(&a, &b)),
        },
        "/" => match (&a, &b) {
            (Int(_) | Float(_), Int(_) | Float(_)) => Float(to_float(&a)? / to_float(&b)?),
            _ => return Err(bad(&a, &b)),
        },
        "%" => match (a, b) {
            (Int(_), Int(0)) => return Err("runtime error: integer divide by zero".into()),
            (Int(x), Int(y)) => Int(x.wrapping_rem(y)),
            (a, b) => return Err(bad(&a, &b)),
        },
        _ => Float(go_pow(to_float(&a)?, to_float(&b)?)),
    })
}

/// Go's `math.Pow` (its own algorithm, not libm's).
pub(super) fn go_pow(x: f64, y: f64) -> f64 {
    let is_odd_int = |x: f64| -> bool {
        if x.abs() >= (1u64 << 53) as f64 {
            return false;
        }
        let xi = x.trunc();
        xi == x && (xi as i64) & 1 == 1
    };
    match () {
        _ if y == 0.0 || x == 1.0 => return 1.0,
        _ if y == 1.0 => return x,
        _ if x.is_nan() || y.is_nan() => return f64::NAN,
        _ if x == 0.0 => {
            return if y < 0.0 {
                if x.is_sign_negative() && is_odd_int(y) {
                    f64::NEG_INFINITY
                } else {
                    f64::INFINITY
                }
            } else if x.is_sign_negative() && is_odd_int(y) {
                x
            } else {
                0.0
            };
        }
        _ if y.is_infinite() => {
            return if x == -1.0 {
                1.0
            } else if (x.abs() < 1.0) == (y > 0.0) {
                0.0
            } else {
                f64::INFINITY
            };
        }
        _ if x.is_infinite() => {
            if x < 0.0 {
                return go_pow(1.0 / x, -y);
            }
            return if y < 0.0 { 0.0 } else { f64::INFINITY };
        }
        _ if y == 0.5 => return x.sqrt(),
        _ if y == -0.5 => return 1.0 / x.sqrt(),
        _ => {}
    }
    let (mut yi, mut yf) = (y.abs().trunc(), y.abs().fract());
    if yf != 0.0 && x < 0.0 {
        return f64::NAN;
    }
    if yi >= (1u64 << 63) as f64 {
        return if x == -1.0 {
            1.0
        } else if (x.abs() < 1.0) == (y > 0.0) {
            0.0
        } else {
            f64::INFINITY
        };
    }
    let mut a1 = 1.0f64;
    let mut ae: i64 = 0;
    if yf != 0.0 {
        if yf > 0.5 {
            yf -= 1.0;
            yi += 1.0;
        }
        a1 = (yf * x.ln()).exp();
    }
    let (mut x1, xe) = frexp(x);
    let mut xe = i64::from(xe);
    let mut i = yi as i64;
    while i != 0 {
        if !(-(1 << 12)..=1 << 12).contains(&xe) {
            ae += xe;
            break;
        }
        if i & 1 == 1 {
            a1 *= x1;
            ae += xe;
        }
        x1 *= x1;
        xe <<= 1;
        if x1 < 0.5 {
            x1 += x1;
            xe -= 1;
        }
        i >>= 1;
    }
    if y < 0.0 {
        a1 = 1.0 / a1;
        ae = -ae;
    }
    ldexp(a1, ae)
}

fn frexp(f: f64) -> (f64, i32) {
    if f == 0.0 || f.is_infinite() || f.is_nan() {
        return (f, 0);
    }
    let (mut f, mut exp) = (f, 0i32);
    if f.abs() < f64::MIN_POSITIVE {
        f *= (1u64 << 52) as f64;
        exp = -52;
    }
    let bits = f.to_bits();
    exp += ((bits >> 52) & 0x7ff) as i32 - 1022;
    let bits = (bits & !(0x7ff << 52)) | (1022 << 52);
    (f64::from_bits(bits), exp)
}

fn ldexp(frac: f64, exp: i64) -> f64 {
    if frac == 0.0 || frac.is_infinite() || frac.is_nan() {
        return frac;
    }
    let (frac, e) = frexp(frac);
    let mut exp = exp + i64::from(e);
    let bits = frac.to_bits();
    exp += ((bits >> 52) & 0x7ff) as i64 - 1023;
    if exp < -1075 {
        return 0.0f64.copysign(frac);
    }
    if exp > 1023 {
        return if frac < 0.0 { f64::NEG_INFINITY } else { f64::INFINITY };
    }
    let mut m = 1.0;
    if exp < -1022 {
        exp += 53;
        m = 1.0 / (1u64 << 53) as f64;
    }
    let bits = (bits & !(0x7ff << 52)) | (((exp + 1023) as u64) << 52);
    m * f64::from_bits(bits)
}

/// Go's `strings.ReplaceAll`/`Replace` (an empty `old` inserts around every rune).
fn go_replace(x: &str, old: &str, new: &str, n: i64) -> String {
    if n == 0 || old == new {
        return x.to_string();
    }
    if old.is_empty() {
        let mut out = String::new();
        let mut count = 0;
        let limit = if n < 0 { i64::MAX } else { n };
        if count < limit {
            out.push_str(new);
            count += 1;
        }
        for c in x.chars() {
            out.push(c);
            if count < limit {
                out.push_str(new);
                count += 1;
            }
        }
        return out;
    }
    if n < 0 {
        x.replace(old, new)
    } else {
        x.replacen(old, new, n as usize)
    }
}

/// Go's `strings.SplitN` and `SplitAfterN` (`n < 0`: all).
fn go_split(x: &str, sep: &str, n: i64, after: bool) -> Vec<String> {
    if n == 0 {
        return Vec::new();
    }
    if sep.is_empty() {
        let mut parts: Vec<String> = x.chars().map(String::from).collect();
        if n > 0 && parts.len() > n as usize {
            let rest: String = parts[n as usize - 1..].concat();
            parts.truncate(n as usize - 1);
            parts.push(rest);
        }
        return parts;
    }
    let limit = if n < 0 { usize::MAX } else { n as usize };
    let mut out = Vec::new();
    let mut rest = x;
    while out.len() + 1 < limit {
        match rest.find(sep) {
            Some(i) => {
                let end = if after { i + sep.len() } else { i };
                out.push(rest[..end].to_string());
                rest = &rest[i + sep.len()..];
            }
            None => break,
        }
    }
    out.push(rest.to_string());
    out
}

/// Go's `strings.ToUpper`/`ToLower`: per-rune simple case mapping (where
/// Rust's full mapping has more runes, the simple one leaves the rune be,
/// but for İ's lowercase).
fn map_case(s: &str, upper: bool) -> String {
    s.chars()
        .map(|c| {
            let mut m: Vec<char> = if upper {
                c.to_uppercase().collect()
            } else {
                c.to_lowercase().collect()
            };
            match m.len() {
                1 => m.pop().expect("char"),
                _ if !upper && c == '\u{130}' => 'i',
                _ => c,
            }
        })
        .collect()
}

/// `strconv.Atoi`.
fn atoi(s: &str) -> Option<i64> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Whether `_` only separates digits (`strconv`'s `underscoreOK`).
fn underscore_ok(s: &str) -> bool {
    let b = s.strip_prefix(['+', '-']).unwrap_or(s).as_bytes();
    let mut saw = b'^';
    let mut i = 0;
    let mut hex = false;
    if b.len() >= 2 && b[0] == b'0' && matches!(b[1].to_ascii_lowercase(), b'b' | b'o' | b'x') {
        i = 2;
        saw = b'0';
        hex = b[1].eq_ignore_ascii_case(&b'x');
    }
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_digit() || (hex && c.is_ascii_hexdigit()) {
            saw = b'0';
        } else if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
        } else {
            if saw == b'_' {
                return false;
            }
            saw = b'!';
        }
        i += 1;
    }
    saw != b'_'
}

/// A hexadecimal float (`0x1.8p3`); the `p` exponent is required.
fn parse_hex_float(s: &str) -> Option<f64> {
    let (neg, body) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let body = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X"))?;
    let (mant, exp) = body.split_once(['p', 'P'])?;
    let exp: i32 = exp.parse().ok()?;
    let (int, frac) = mant.split_once('.').unwrap_or((mant, ""));
    if int.is_empty() && frac.is_empty() {
        return None;
    }
    let mut v = 0f64;
    for c in int.chars() {
        v = v * 16.0 + f64::from(c.to_digit(16)?);
    }
    let mut scale = 1.0 / 16.0;
    for c in frac.chars() {
        v += f64::from(c.to_digit(16)?) * scale;
        scale /= 16.0;
    }
    let v = v * 2f64.powi(exp);
    if v.is_infinite() {
        return None;
    }
    Some(if neg { -v } else { v })
}

/// `strconv.ParseFloat(s, 64)`: decimal and hexadecimal floats, `_`
/// between digits, the special values; out of range is an error.
fn parse_float(s: &str) -> Option<f64> {
    let body = s.strip_prefix(['+', '-']).unwrap_or(s);
    let lower = body.to_ascii_lowercase();
    if matches!(lower.as_str(), "inf" | "infinity") || s.eq_ignore_ascii_case("nan") {
        return s.parse().ok();
    }
    if s.contains('_') && !underscore_ok(s) {
        return None;
    }
    let s = s.replace('_', "");
    if lower.starts_with("0x") {
        return parse_hex_float(&s);
    }
    let body = s.strip_prefix(['+', '-']).unwrap_or(&s);
    if body.is_empty()
        || !body
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
    {
        return None;
    }
    let f: f64 = s.parse().ok()?;
    if f.is_infinite() {
        return None;
    }
    Some(f)
}

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    // Go's StdEncoding ignores \r and \n; trailing bits need not be zero
    let mut vals = Vec::new();
    let mut pad = 0;
    for (i, c) in s.bytes().enumerate() {
        let v = match c {
            b'\r' | b'\n' => continue,
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                pad += 1;
                continue;
            }
            _ => return Err(format!("illegal base64 data at input byte {i}")),
        };
        if pad > 0 {
            return Err(format!("illegal base64 data at input byte {i}"));
        }
        vals.push(v);
    }
    let rem = vals.len() % 4;
    if rem == 1 || (pad > 0 && (rem + pad) % 4 != 0) || (pad == 0 && rem != 0) || pad > 2 {
        return Err(format!(
            "illegal base64 data at input byte {}",
            s.len().min(vals.len() + pad)
        ));
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        let mut n: u32 = 0;
        for (j, v) in chunk.iter().enumerate() {
            n |= u32::from(*v) << (18 - 6 * j);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

/// `incidr` of `DefaultEnv`: `net.ParseIP` and `net.ParseCIDR`.
fn incidr(ip: &str, cidr: &str) -> Result<bool, String> {
    let ip: IpAddr = ip
        .parse()
        .map_err(|_| "first argument is not an IP address".to_string())?;
    Ok(kerndns_core::cidr::contains(&kerndns_core::cidr::parse_cidr(cidr)?, ip))
}

fn zero_time() -> Time {
    Time::new(-62_135_596_800, 0, Loc::Utc)
}

/// A method call on a value (`OpMethod`/`Fetch` + `OpCall`).
fn call_method(recv: &Value, name: &str, args: Vec<Value>) -> Result<Value, String> {
    let ty = value_ty(recv);
    let Some((params, _)) = super::check::method_sig(&ty, name) else {
        return Err(match recv {
            Value::Nil => format!("cannot fetch {name} from <nil>"),
            Value::Map(m) => match map_index(m, &Value::Str(name.to_string()))? {
                None | Some(Value::Nil) => "invalid operation: cannot call nil".to_string(),
                Some(v) => format!("invalid operation: cannot call non-function of type {}", type_name(&v)),
            },
            other => format!("cannot fetch {name} from {}", type_name(other)),
        });
    };
    if args.len() != params.len() {
        return Err(format!(
            "invalid number of arguments: expected {}, got {}",
            params.len(),
            args.len()
        ));
    }
    let bad = |v: &Value, want: &str| format!("reflect: Call using {} as type {want}", type_name(v));
    let dur = |v: &Value| -> Result<i64, String> {
        match v {
            Value::Duration(d) => Ok(*d),
            Value::Nil => Ok(0),
            o => Err(bad(o, "time.Duration")),
        }
    };
    let time = |v: &Value| -> Result<Time, String> {
        match v {
            Value::Time(t) => Ok((**t).clone()),
            Value::Nil => Ok(zero_time()),
            o => Err(bad(o, "time.Time")),
        }
    };
    let int = |v: &Value| -> Result<i64, String> {
        match v {
            Value::Int(i) => Ok(*i),
            Value::Nil => Ok(0),
            o => Err(bad(o, "int")),
        }
    };
    let t = |t: Time| Value::Time(Box::new(t));
    Ok(match recv {
        Value::Time(tm) => match name {
            "Add" => t(tm.add(dur(&args[0])?)),
            "AddDate" => t(tm.add_date(int(&args[0])?, int(&args[1])?, int(&args[2])?)),
            "After" => {
                let u = time(&args[0])?;
                Value::Bool((tm.secs, tm.nsec) > (u.secs, u.nsec))
            }
            "Before" => {
                let u = time(&args[0])?;
                Value::Bool((tm.secs, tm.nsec) < (u.secs, u.nsec))
            }
            "Equal" => {
                let u = time(&args[0])?;
                Value::Bool((tm.secs, tm.nsec) == (u.secs, u.nsec))
            }
            "Compare" => {
                let u = time(&args[0])?;
                Value::Int(match (tm.secs, tm.nsec).cmp(&(u.secs, u.nsec)) {
                    std::cmp::Ordering::Less => -1,
                    std::cmp::Ordering::Equal => 0,
                    std::cmp::Ordering::Greater => 1,
                })
            }
            "Day" => Value::Int(tm.day()),
            "Hour" => Value::Int(tm.hour()),
            "Minute" => Value::Int(tm.minute()),
            "Second" => Value::Int(tm.second()),
            "Nanosecond" => Value::Int(i64::from(tm.nsec)),
            "Year" => Value::Int(tm.year()),
            "YearDay" => Value::Int(tm.year_day()),
            "ISOWeek" => Value::Int(tm.iso_year()),
            "Format" => match &args[0] {
                Value::Str(l) => Value::Str(tm.format(l)),
                Value::Nil => Value::Str(String::new()),
                o => return Err(bad(o, "string")),
            },
            "In" => match &args[0] {
                Value::Location(l) => t(tm.with_loc((**l).clone())),
                Value::Nil => return Err("time: missing Location in call to Time.In".into()),
                o => return Err(bad(o, "*time.Location")),
            },
            "IsDST" => Value::Bool(tm.is_dst()),
            "IsZero" => Value::Bool(tm.is_zero()),
            "Local" => t(tm.with_loc(Loc::Local)),
            "UTC" => t(tm.with_loc(Loc::Utc)),
            "Location" => Value::Location(Box::new(tm.loc.clone())),
            "Month" => Value::Month(tm.month()),
            "Round" => t(tm.round(dur(&args[0])?)),
            "Truncate" => t(tm.truncate(dur(&args[0])?)),
            "String" => Value::Str(tm.to_string()),
            "Zone" => Value::Str(tm.zone().0),
            "Sub" => Value::Duration(tm.sub(&time(&args[0])?)),
            "Unix" => Value::Int(tm.secs),
            "UnixMilli" => Value::Int(tm.secs.wrapping_mul(1000).wrapping_add(i64::from(tm.nsec) / 1_000_000)),
            "UnixMicro" => Value::Int(tm.secs.wrapping_mul(1_000_000).wrapping_add(i64::from(tm.nsec) / 1000)),
            "UnixNano" => Value::Int(tm.unix_nano()),
            "Weekday" => Value::Weekday(tm.weekday()),
            _ => return Err(format!("cannot fetch {name} from time.Time")),
        },
        Value::Duration(d) => {
            let d = *d;
            match name {
                "Abs" => Value::Duration(if d >= 0 {
                    d
                } else if d == i64::MIN {
                    i64::MAX
                } else {
                    -d
                }),
                "Hours" => Value::Float((d / 3_600_000_000_000) as f64 + (d % 3_600_000_000_000) as f64 / 3.6e12),
                "Minutes" => Value::Float((d / 60_000_000_000) as f64 + (d % 60_000_000_000) as f64 / 6e10),
                "Seconds" => Value::Float((d / 1_000_000_000) as f64 + (d % 1_000_000_000) as f64 / 1e9),
                "Milliseconds" => Value::Int(d / 1_000_000),
                "Microseconds" => Value::Int(d / 1000),
                "Nanoseconds" => Value::Int(d),
                "Round" => Value::Duration(gotime::duration_round(d, dur(&args[0])?)),
                "Truncate" => {
                    let m = dur(&args[0])?;
                    Value::Duration(if m <= 0 { d } else { d - d % m })
                }
                _ => Value::Str(gotime::format_duration(d)),
            }
        }
        Value::Month(_) | Value::Weekday(_) | Value::Location(_) => Value::Str(format_value(recv)),
        _ => unreachable!("method_sig matched"),
    })
}

impl Rt<'_> {
    fn grow(&mut self, n: usize) -> Result<(), String> {
        self.memory = self.memory.saturating_add(n as u64);
        if self.memory >= MEMORY_BUDGET {
            return Err("memory budget exceeded".into());
        }
        Ok(())
    }

    fn eval_all(&mut self, es: &[Expr]) -> Result<Vec<Value>, Flow> {
        es.iter().map(|e| self.eval(e)).collect()
    }

    fn eval(&mut self, e: &Expr) -> R {
        super::parse::grow(|| self.eval_node(e))
    }

    fn eval_node(&mut self, e: &Expr) -> R {
        Ok(match e {
            Expr::Lit(v) => v.clone(),
            Expr::Array(items) => {
                let l = self.eval_all(items)?;
                self.grow(l.len())?;
                Value::List(l)
            }
            Expr::Map(pairs) => {
                let mut kv = Vec::with_capacity(pairs.len());
                for (k, v) in pairs {
                    let k = self.eval(k)?;
                    let v = self.eval(v)?;
                    kv.push((k, v));
                }
                self.grow(kv.len())?;
                // the VM pops the pairs last to first: the first duplicate wins
                let mut m = Map::new(MapKind::StrAny);
                for (k, v) in kv.into_iter().rev() {
                    let k = Value::Str(s(k)?);
                    m.insert(k, v)?;
                }
                Value::Map(Box::new(m))
            }
            Expr::Var(i) => self.env.vars.get(*i).cloned().unwrap_or(Value::Nil),
            Expr::Local(i) => self.locals[*i].clone(),
            Expr::Pointer => {
                let s = self.scopes.last().expect("predicate scope");
                s.items[s.index].clone()
            }
            Expr::PointerIndex => Value::Int(self.scopes.last().expect("predicate scope").index as i64),
            Expr::PointerAcc => self.scopes.last().expect("predicate scope").acc.clone(),
            Expr::Env(f, args) => {
                let args = self.eval_all(args)?;
                self.env_call(*f, args)?
            }
            Expr::CallValue(callee, args) => {
                let v = self.eval(callee)?;
                self.eval_all(args)?;
                return Err(Flow::Err(match v {
                    Value::Nil => "invalid operation: cannot call nil".into(),
                    v => format!("invalid operation: cannot call non-function of type {}", type_name(&v)),
                }));
            }
            Expr::Method {
                recv,
                name,
                args,
                optional,
            } => {
                let r = self.eval(recv)?;
                if *optional && is_nil(&r) {
                    return Err(Flow::Nil);
                }
                let args = self.eval_all(args)?;
                call_method(&r, name, args)?
            }
            Expr::Builtin(name, args) => {
                let args = self.eval_all(args)?;
                self.builtin(name, args)?
            }
            Expr::Pred {
                kind,
                coll,
                body,
                extra,
            } => self.pred(*kind, coll, body.as_deref(), extra.as_deref())?,
            Expr::Not(x) => Value::Bool(!boolean(&self.eval(x)?)?),
            Expr::Neg(x) => match self.eval(x)? {
                Value::Int(i) => Value::Int(i.wrapping_neg()),
                Value::Float(f) => Value::Float(-f),
                other => return Err(Flow::Err(format!("invalid operation: - {}", type_name(&other)))),
            },
            Expr::Bin(op, l, r) => {
                let a = self.eval(l)?;
                let b = self.eval(r)?;
                if *op == ".." {
                    let (lo, hi) = (to_int(&a)?, to_int(&b)?);
                    let size = hi.saturating_sub(lo).saturating_add(1).max(0);
                    self.grow(usize::try_from(size).unwrap_or(usize::MAX))?;
                    return Ok(Value::List((lo..=hi).map(Value::Int).collect()));
                }
                binop(op, a, b)?
            }
            Expr::And(l, r) => {
                let a = self.eval(l)?;
                if !boolean(&a)? {
                    return Ok(a);
                }
                self.eval(r)?
            }
            Expr::Or(l, r) => {
                let a = self.eval(l)?;
                if boolean(&a)? {
                    return Ok(a);
                }
                self.eval(r)?
            }
            Expr::Coalesce(l, r) => {
                let a = match self.eval(l) {
                    Ok(v) => v,
                    Err(Flow::Nil) => Value::Nil,
                    Err(e) => return Err(e),
                };
                if !is_nil(&a) {
                    return Ok(a);
                }
                self.eval(r)?
            }
            Expr::InSet(x, set) => match self.eval(x)? {
                Value::Nil => Value::Bool(set.binary_search(&String::new()).is_ok()),
                Value::Str(v) => Value::Bool(set.binary_search(&v).is_ok()),
                other => {
                    return Err(Flow::Err(format!(
                        "reflect.Value.MapIndex: value of type {} is not assignable to type string",
                        type_name(&other)
                    )));
                }
            },
            Expr::MatchRe(x, re) => match self.eval(x)? {
                Value::Nil => Value::Bool(false),
                Value::Str(v) => Value::Bool(re.is_match(&v)),
                Value::Bytes(b) => {
                    let re = regex::bytes::Regex::new(re.as_str()).map_err(|e| regexp_error(&e))?;
                    Value::Bool(re.is_match(&b))
                }
                other => {
                    return Err(Flow::Err(format!(
                        "interface conversion: interface {{}} is {}, not []uint8",
                        type_name(&other)
                    )));
                }
            },
            Expr::Cond(c, a, b) => {
                if boolean(&self.eval(c)?)? {
                    self.eval(a)?
                } else {
                    self.eval(b)?
                }
            }
            Expr::Chain(x) => match self.eval(x) {
                Err(Flow::Nil) => Value::Nil,
                r => r?,
            },
            Expr::Fetch { base, prop, optional } => {
                let b = self.eval(base)?;
                if *optional && is_nil(&b) {
                    return Err(Flow::Nil);
                }
                let p = self.eval(prop)?;
                fetch(&b, &p)?
            }
            Expr::Slice { base, from, to } => {
                let b = self.eval(base)?;
                let to = match to {
                    Some(t) => self.eval(t)?,
                    None => Value::Int(match &b {
                        Value::List(l) => l.len(),
                        Value::Bytes(x) => x.len(),
                        Value::Str(x) => x.len(),
                        Value::Map(m) => m.len(),
                        other => {
                            return Err(Flow::Err(format!(
                                "invalid argument for len (type {})",
                                type_name(other)
                            )));
                        }
                    } as i64),
                };
                let from = match from {
                    Some(f) => self.eval(f)?,
                    None => Value::Int(0),
                };
                slice(&b, &from, &to)?
            }
            Expr::Let(slot, v, body) => {
                let v = self.eval(v)?;
                self.locals[*slot] = v;
                self.eval(body)?
            }
            Expr::Seq(es) => {
                let mut last = Value::Nil;
                for e in es {
                    last = self.eval(e)?;
                }
                last
            }
        })
    }

    fn env_call(&mut self, f: EnvFn, args: Vec<Value>) -> Result<Value, String> {
        let req = self.req;
        let mut it = args.into_iter();
        let mut arg = || it.next().unwrap_or(Value::Nil);
        // incidr is called through reflection: nil is the zero string
        let reflect_str = |v: Value| -> Result<String, String> {
            match v {
                Value::Nil => Ok(String::new()),
                Value::Str(s) => Ok(s),
                o => Err(format!("reflect: Call using {} as type string", type_name(&o))),
            }
        };
        Ok(match f {
            EnvFn::Type => Value::Str(req.qtype().to_string()),
            EnvFn::Name => Value::Str(req.name()),
            EnvFn::Class => Value::Str(req.qclass().to_string()),
            EnvFn::Proto => Value::Str(req.proto().to_string()),
            EnvFn::Size => Value::Int(req.wire.as_ref().map_or(0, |w| w.len()) as i64),
            EnvFn::ClientIp => Value::Str(req.ip().to_string()),
            EnvFn::Port => Value::Str(req.port().to_string()),
            EnvFn::Id => Value::Int(i64::from(req.msg.metadata.id)),
            EnvFn::Opcode => Value::Int(i64::from(u8::from(req.msg.metadata.op_code))),
            EnvFn::Do => Value::Bool(req.do_bit()),
            EnvFn::Bufsize => Value::Int(i64::from(req.size())),
            EnvFn::ServerIp => Value::Str(req.local.ip().to_canonical().to_string()),
            EnvFn::ServerPort => Value::Str(req.local.port().to_string()),
            EnvFn::Metadata => {
                let l = s(arg())?;
                Value::Str(self.ctx.metadata.get(&l).cloned().unwrap_or_default())
            }
            EnvFn::Group => {
                let key = match arg() {
                    Value::Int(i) => i.to_string(),
                    Value::Str(x) => x,
                    _ => return Ok(Value::Str(String::new())),
                };
                Value::Str(self.env.groups.and_then(|g| g.get(&key)).cloned().unwrap_or_default())
            }
            EnvFn::Incidr => {
                let (ip, cidr) = (reflect_str(arg())?, reflect_str(arg())?);
                Value::Bool(incidr(&ip, &cidr)?)
            }
        })
    }

    fn pred(&mut self, kind: PredKind, coll: &Expr, body: Option<&Expr>, extra: Option<&Expr>) -> R {
        let items = iterate(self.eval(coll)?)?;
        let n = items.len();
        // sortBy evaluates its order first, reduce its initial value
        let mut desc = false;
        let mut acc = Value::Nil;
        match kind {
            PredKind::SortBy => {
                let order = match extra {
                    Some(x) => self.eval(x)?,
                    None => Value::Str("asc".into()),
                };
                desc = match order {
                    Value::Str(o) if o == "asc" => false,
                    Value::Str(o) if o == "desc" => true,
                    Value::Str(_) => return Err(Flow::Err("unknown order, use asc or desc".into())),
                    _ => return Err(Flow::Err("sortBy order argument must be a string".into())),
                };
            }
            PredKind::Reduce => {
                if let Some(x) = extra {
                    acc = self.eval(x)?;
                }
            }
            PredKind::Sum => acc = Value::Int(0),
            _ => {}
        }
        self.scopes.push(Scope { items, index: 0, acc });
        let r = self.pred_loop(kind, body, extra.is_some(), n, desc);
        self.scopes.pop();
        r
    }

    fn item(&self) -> Value {
        let s = self.scopes.last().expect("scope");
        s.items[s.index].clone()
    }

    fn set_index(&mut self, i: usize) {
        self.scopes.last_mut().expect("scope").index = i;
    }

    fn body(&mut self, body: Option<&Expr>) -> R {
        match body {
            Some(b) => self.eval(b),
            None => Ok(self.item()),
        }
    }

    fn pred_loop(&mut self, kind: PredKind, body: Option<&Expr>, has_extra: bool, n: usize, desc: bool) -> R {
        use PredKind::*;
        match kind {
            All | None | Any | One | Count | Filter => {
                let mut count = 0usize;
                let mut out = Vec::new();
                for i in 0..n {
                    self.set_index(i);
                    let b = boolean(&self.body(body)?)?;
                    match kind {
                        All if !b => return Ok(Value::Bool(false)),
                        None if b => return Ok(Value::Bool(false)),
                        Any if b => return Ok(Value::Bool(true)),
                        One | Count if b => count += 1,
                        Filter if b => {
                            count += 1;
                            out.push(self.item());
                        }
                        _ => {}
                    }
                }
                Ok(match kind {
                    All | None => Value::Bool(true),
                    Any => Value::Bool(false),
                    One => Value::Bool(count == 1),
                    Count => Value::Int(count as i64),
                    _ => {
                        self.grow(count)?;
                        Value::List(out)
                    }
                })
            }
            Map => {
                let mut out = Vec::with_capacity(n);
                for i in 0..n {
                    self.set_index(i);
                    out.push(self.body(body)?);
                }
                self.grow(n)?;
                Ok(Value::List(out))
            }
            Sum => {
                for i in 0..n {
                    self.set_index(i);
                    let v = self.body(body)?;
                    let acc = std::mem::replace(&mut self.scopes.last_mut().expect("scope").acc, Value::Nil);
                    self.scopes.last_mut().expect("scope").acc = arith("+", v, acc)?;
                }
                Ok(self.scopes.last().expect("scope").acc.clone())
            }
            Find | FindIndex => {
                for i in 0..n {
                    self.set_index(i);
                    if boolean(&self.body(body)?)? {
                        return Ok(if kind == Find {
                            self.item()
                        } else {
                            Value::Int(i as i64)
                        });
                    }
                }
                Ok(Value::Nil)
            }
            FindLast | FindLastIndex => {
                for i in (0..n).rev() {
                    self.set_index(i);
                    if boolean(&self.body(body)?)? {
                        return Ok(if kind == FindLast {
                            self.item()
                        } else {
                            Value::Int(i as i64)
                        });
                    }
                }
                Ok(Value::Nil)
            }
            GroupBy => {
                let mut m = super::value::Map::new(MapKind::AnyList);
                for i in 0..n {
                    self.set_index(i);
                    let key = self.body(body)?;
                    let item = self.item();
                    match m.get_mut(&key) {
                        Some(Value::List(l)) => l.push(item),
                        _ => m.insert(key, Value::List(vec![item]))?,
                    }
                }
                Ok(Value::Map(Box::new(m)))
            }
            SortBy => {
                let mut pairs = Vec::with_capacity(n);
                for i in 0..n {
                    self.set_index(i);
                    let v = self.body(body)?;
                    pairs.push((self.item(), v));
                }
                sort_by_key(&mut pairs, desc)?;
                self.grow(n)?;
                Ok(Value::List(pairs.into_iter().map(|(x, _)| x).collect()))
            }
            Reduce => {
                let mut start = 0;
                if !has_extra {
                    if n == 0 {
                        return Err(Flow::Err("reduce of empty array with no initial value".into()));
                    }
                    let first = self.item();
                    self.scopes.last_mut().expect("scope").acc = first;
                    start = 1;
                }
                for i in start..n {
                    self.set_index(i);
                    let v = self.body(body)?;
                    self.scopes.last_mut().expect("scope").acc = v;
                }
                Ok(self.scopes.last().expect("scope").acc.clone())
            }
        }
    }

    fn builtin(&mut self, name: &str, args: Vec<Value>) -> Result<Value, String> {
        let n = args.len();
        let mut it = args.into_iter();
        let mut arg = || it.next().unwrap_or(Value::Nil);
        Ok(match name {
            "len" => match arg() {
                Value::List(l) => Value::Int(l.len() as i64),
                Value::Bytes(b) => Value::Int(b.len() as i64),
                Value::Map(m) => Value::Int(m.len() as i64),
                Value::Str(s) => Value::Int(s.chars().count() as i64),
                other => return Err(format!("invalid argument for len (type {})", type_name(&other))),
            },
            "abs" => match arg() {
                Value::Int(i) => Value::Int(i.wrapping_abs()),
                Value::Float(f) => Value::Float(if f < 0.0 { -f } else { f }),
                other => return Err(format!("invalid argument for abs (type {})", type_name(&other))),
            },
            "ceil" | "floor" | "round" => {
                let v = arg();
                let f = match &v {
                    Value::Float(f) => match name {
                        "ceil" => f.ceil(),
                        "floor" => f.floor(),
                        _ => f.round(),
                    },
                    Value::Int(i) => *i as f64,
                    other => return Err(format!("invalid argument for {name} (type {})", type_name(other))),
                };
                Value::Float(f)
            }
            "int" => match arg() {
                Value::Int(i) | Value::Duration(i) | Value::Month(i) | Value::Weekday(i) => Value::Int(i),
                Value::Float(f) => Value::Int(float_to_int(f)),
                Value::Str(x) => Value::Int(atoi(&x).ok_or_else(|| format!("invalid operation: int({x})"))?),
                other => return Err(format!("invalid operation: int({})", type_name(&other))),
            },
            "float" => match arg() {
                Value::Int(i) => Value::Float(i as f64),
                Value::Float(f) => Value::Float(f),
                Value::Str(x) => Value::Float(parse_float(&x).ok_or_else(|| format!("invalid operation: float({x})"))?),
                other => return Err(format!("invalid operation: float({})", type_name(&other))),
            },
            "string" => Value::Str(format_value(&arg())),
            "trim" => {
                let x = s(arg())?;
                if n == 2 {
                    let cut = s(arg())?;
                    Value::Str(x.trim_matches(|c| cut.contains(c)).to_string())
                } else {
                    Value::Str(x.trim().to_string())
                }
            }
            "trimPrefix" | "trimSuffix" => {
                let x = s(arg())?;
                let p = if n == 2 { s(arg())? } else { " ".into() };
                let r = if name == "trimPrefix" {
                    x.strip_prefix(p.as_str())
                } else {
                    x.strip_suffix(p.as_str())
                };
                Value::Str(r.unwrap_or(&x).to_string())
            }
            "upper" => Value::Str(map_case(&s(arg())?, true)),
            "lower" => Value::Str(map_case(&s(arg())?, false)),
            "split" | "splitAfter" => {
                let (x, sep) = (s(arg())?, s(arg())?);
                let k = if n == 3 { to_int(&arg())? } else { -1 };
                Value::List(
                    go_split(&x, &sep, k, name == "splitAfter")
                        .into_iter()
                        .map(Value::Str)
                        .collect(),
                )
            }
            "replace" => {
                let (x, old, new) = (s(arg())?, s(arg())?, s(arg())?);
                let k = if n == 4 { to_int(&arg())? } else { -1 };
                Value::Str(go_replace(&x, &old, &new, k))
            }
            "repeat" => {
                let x = s(arg())?;
                let k = to_int(&arg())?;
                if k < 0 {
                    return Err(format!(
                        "invalid argument for repeat (expected positive integer, got {k})"
                    ));
                }
                if k > 1_000_000 {
                    return Err("memory budget exceeded".into());
                }
                let out = x.repeat(k as usize);
                self.grow(out.len())?;
                Value::Str(out)
            }
            "join" => {
                let items = match arg() {
                    Value::List(l) => l,
                    other => return Err(format!("invalid argument for join (type {})", type_name(&other))),
                };
                let glue = if n == 2 { s(arg())? } else { String::new() };
                let strs = items.into_iter().map(s).collect::<Result<Vec<_>, _>>()?;
                Value::Str(strs.join(&glue))
            }
            "indexOf" | "lastIndexOf" => {
                let (x, sub) = (s(arg())?, s(arg())?);
                let pos = if name == "indexOf" { x.find(&sub) } else { x.rfind(&sub) };
                // byte offsets, like strings.Index
                Value::Int(pos.map_or(-1, |p| p as i64))
            }
            "hasPrefix" => {
                let (a, b) = (s(arg())?, s(arg())?);
                Value::Bool(a.starts_with(&b))
            }
            "hasSuffix" => {
                let (a, b) = (s(arg())?, s(arg())?);
                Value::Bool(a.ends_with(&b))
            }
            "max" | "min" => {
                let vals: Vec<Value> = (0..n).map(|_| arg()).collect();
                min_max(name, &vals, 0)?
            }
            "mean" => {
                let vals: Vec<Value> = (0..n).map(|_| arg()).collect();
                let mut nums = Vec::new();
                collect_numbers("mean", &vals, &mut nums, 0)?;
                if nums.is_empty() {
                    Value::Float(0.0)
                } else {
                    Value::Float(nums.iter().sum::<f64>() / nums.len() as f64)
                }
            }
            "median" => {
                let vals: Vec<Value> = (0..n).map(|_| arg()).collect();
                let mut nums = Vec::new();
                collect_numbers("median", &vals, &mut nums, 0)?;
                nums.sort_by(|a, b| a.total_cmp(b));
                let k = nums.len();
                if k == 0 {
                    Value::Float(0.0)
                } else if k % 2 == 1 {
                    Value::Float(nums[k / 2])
                } else {
                    Value::Float((nums[k / 2 - 1] + nums[k / 2]) / 2.0)
                }
            }
            "toJSON" => Value::Str(json::marshal(&arg())?),
            "fromJSON" => json::unmarshal(&s(arg())?)?,
            "toBase64" => Value::Str(data_encoding::BASE64.encode(s(arg())?.as_bytes())),
            "fromBase64" => {
                let b = base64_decode(&s(arg())?)?;
                Value::Str(String::from_utf8_lossy(&b).into_owned())
            }
            "now" => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                let t = Time::new(now.as_secs() as i64, now.subsec_nanos(), Loc::Local);
                match (n, arg()) {
                    (0, _) => Value::Time(Box::new(t)),
                    (1, Value::Location(l)) => Value::Time(Box::new(t.with_loc(*l))),
                    _ => return Err(format!("invalid number of arguments (expected 0, got {n})")),
                }
            }
            "duration" => Value::Duration(gotime::parse_duration(&s(arg())?)?),
            "date" => {
                let mut args: Vec<Value> = (0..n).map(|_| arg()).collect();
                let tz = match args.first() {
                    Some(Value::Location(l)) => {
                        let l = (**l).clone();
                        args.remove(0);
                        Some(l)
                    }
                    _ => None,
                };
                let mut args = args.into_iter();
                let date = s(args.next().unwrap_or(Value::Nil))?;
                let rest: Vec<Value> = args.collect();
                let t = match rest.len() {
                    1 => {
                        let layout = s(rest[0].clone())?;
                        match &tz {
                            Some(tz) => gotime::parse(&layout, &date, tz, tz)?,
                            None => gotime::parse(&layout, &date, &Loc::Utc, &Loc::Local)?,
                        }
                    }
                    2 => {
                        let layout = s(rest[0].clone())?;
                        let tz = Loc::load(&s(rest[1].clone())?)?;
                        gotime::parse(&layout, &date, &tz, &tz)?
                    }
                    _ => {
                        const LAYOUTS: [&str; 7] = [
                            "2006-01-02",
                            "15:04:05",
                            "2006-01-02 15:04:05",
                            gotime::RFC3339,
                            "02 Jan 06 15:04 MST",
                            "Monday, 02-Jan-06 15:04:05 MST",
                            "Mon, 02 Jan 2006 15:04:05 MST",
                        ];
                        let mut found = None;
                        for layout in LAYOUTS {
                            let r = match &tz {
                                Some(tz) => gotime::parse(layout, &date, tz, tz),
                                None => gotime::parse(layout, &date, &Loc::Utc, &Loc::Local),
                            };
                            if let Ok(t) = r {
                                found = Some(t);
                                break;
                            }
                        }
                        found.ok_or_else(|| format!("invalid date {date}"))?
                    }
                };
                Value::Time(Box::new(t))
            }
            "timezone" => Value::Location(Box::new(Loc::load(&s(arg())?)?)),
            "first" | "last" => {
                let v = arg();
                let i = Value::Int(if name == "first" { 0 } else { -1 });
                fetch(&v, &i).unwrap_or(Value::Nil)
            }
            "get" => {
                let (from, i) = (arg(), arg());
                get(&from, &i)?
            }
            "take" => {
                let (v, k) = (arg(), arg());
                let items = elements(&v).ok_or_else(|| format!("cannot take from {}", kind_name(&v)))?;
                let k = match k {
                    Value::Int(k) => k,
                    other => return Err(format!("cannot take {} elements", kind_name(&other))),
                };
                if k < 0 {
                    return Err(format!("reflect.Value.Slice: slice index out of bounds: 0:{k}"));
                }
                let to = (k as usize).min(items.len());
                match v {
                    Value::Bytes(b) => Value::Bytes(b[..to].to_vec()),
                    _ => Value::List(items[..to].to_vec()),
                }
            }
            "keys" | "values" | "toPairs" => match arg() {
                Value::Map(m) => Value::List(
                    m.entries
                        .into_iter()
                        .map(|(k, v)| match name {
                            "keys" => k,
                            "values" => v,
                            _ => Value::List(vec![k, v]),
                        })
                        .collect(),
                ),
                other => {
                    return Err(match name {
                        "keys" => format!("cannot get keys from {}", kind_name(&other)),
                        "values" => format!("cannot get values from {}", kind_name(&other)),
                        _ => format!("cannot transform {} to pairs", kind_name(&other)),
                    });
                }
            },
            "fromPairs" => {
                let v = arg();
                let items = elements(&v).ok_or_else(|| format!("cannot transform {} from pairs", format_value(&v)))?;
                let mut m = Map::new(MapKind::AnyAny);
                for p in items {
                    let pair = elements(&p).ok_or_else(|| format!("invalid pair {}", format_value(&p)))?;
                    if pair.len() != 2 {
                        return Err(format!("invalid pair length {}", format_value(&p)));
                    }
                    let mut pair = pair.into_iter();
                    let (k, v) = (pair.next().expect("key"), pair.next().expect("value"));
                    m.insert(k, v)?;
                }
                Value::Map(Box::new(m))
            }
            "reverse" => {
                let v = arg();
                let mut items = elements(&v).ok_or_else(|| format!("cannot reverse {}", kind_name(&v)))?;
                items.reverse();
                self.grow(items.len())?;
                Value::List(items)
            }
            "uniq" => {
                let v = arg();
                let items = elements(&v).ok_or_else(|| format!("cannot uniq {}", kind_name(&v)))?;
                let mut out: Vec<Value> = Vec::new();
                for x in items {
                    if !out.iter().any(|r| equal(&x, r)) {
                        out.push(x);
                    }
                }
                Value::List(out)
            }
            "concat" => {
                let mut out = Vec::new();
                for _ in 0..n {
                    let v = arg();
                    out.extend(elements(&v).ok_or_else(|| format!("cannot concat {}", kind_name(&v)))?);
                }
                self.grow(out.len())?;
                Value::List(out)
            }
            "flatten" => {
                let v = arg();
                let items = elements(&v).ok_or_else(|| format!("cannot flatten {}", kind_name(&v)))?;
                let mut out = Vec::new();
                flatten(items, &mut out, 0)?;
                self.grow(out.len())?;
                Value::List(out)
            }
            "sort" => {
                let v = arg();
                let mut items = match v {
                    Value::List(l) => l,
                    _ => Vec::new(),
                };
                let desc = if n == 2 {
                    match arg() {
                        Value::Str(o) if o == "asc" => false,
                        Value::Str(o) if o == "desc" => true,
                        Value::Str(o) => return Err(format!("invalid order {o}, expected asc or desc")),
                        other => {
                            return Err(format!(
                                "sort order argument must be a string (got {})",
                                type_name(&other)
                            ));
                        }
                    }
                } else {
                    false
                };
                sort_values(&mut items, desc)?;
                self.grow(items.len())?;
                Value::List(items)
            }
            "bitand" | "bitor" | "bitxor" | "bitnand" | "bitshl" | "bitshr" | "bitushr" => {
                let x = bit_int(&arg(), name)?;
                let y = bit_int(&arg(), name)?;
                if matches!(name, "bitshl" | "bitshr" | "bitushr") && y < 0 {
                    return Err(format!("invalid operation: negative shift count {y} (type int)"));
                }
                Value::Int(match name {
                    "bitand" => x & y,
                    "bitor" => x | y,
                    "bitxor" => x ^ y,
                    "bitnand" => x & !y,
                    "bitshl" => {
                        if y >= 64 {
                            0
                        } else {
                            x << y
                        }
                    }
                    "bitshr" => {
                        if y >= 64 {
                            if x < 0 { -1 } else { 0 }
                        } else {
                            x >> y
                        }
                    }
                    _ => {
                        if y >= 64 {
                            0
                        } else {
                            ((x as u64) >> y) as i64
                        }
                    }
                })
            }
            "bitnot" => Value::Int(!bit_int(&arg(), name)?),
            other => return Err(format!("unknown builtin {other}")),
        })
    }
}

fn binop(op: &str, a: Value, b: Value) -> Result<Value, String> {
    Ok(match op {
        "==" => Value::Bool(equal(&a, &b)),
        "in" => Value::Bool(contains_value(&a, &b)?),
        "contains" | "startsWith" | "endsWith" => {
            if is_nil(&a) || is_nil(&b) {
                return Ok(Value::Bool(false));
            }
            let (x, y) = (s(a)?, s(b)?);
            Value::Bool(match op {
                "contains" => x.contains(&y),
                "startsWith" => x.starts_with(&y),
                _ => x.ends_with(&y),
            })
        }
        "matches" => {
            if is_nil(&a) || is_nil(&b) {
                return Ok(Value::Bool(false));
            }
            let pat = s(b)?;
            match a {
                Value::Bytes(x) => {
                    let re = regex::bytes::Regex::new(&pat).map_err(|e| regexp_error(&e))?;
                    Value::Bool(re.is_match(&x))
                }
                a => {
                    let x = s(a)?;
                    let re = Regex::new(&pat).map_err(|e| regexp_error(&e))?;
                    Value::Bool(re.is_match(&x))
                }
            }
        }
        "<" | "<=" | ">" | ">=" => Value::Bool(compare(&a, &b, op)?),
        _ => arith(op, a, b)?,
    })
}

/// `runtime.Slice`.
fn slice(v: &Value, from: &Value, to: &Value) -> Result<Value, String> {
    let len = match v {
        Value::List(l) => l.len(),
        Value::Bytes(b) => b.len(),
        Value::Str(s) => s.len(),
        _ => return Err(format!("cannot slice {}", format_value(from))),
    } as i64;
    let (mut a, mut b) = (to_int(from)?, to_int(to)?);
    if a < 0 {
        a += len;
    }
    if a < 0 {
        a = 0;
    }
    if b < 0 {
        b += len;
    }
    if b < 0 {
        b = 0;
    }
    if b > len {
        b = len;
    }
    if a > b {
        a = b;
    }
    let (a, b) = (a as usize, b as usize);
    Ok(match v {
        Value::List(l) => Value::List(l[a..b].to_vec()),
        Value::Bytes(x) => Value::Bytes(x[a..b].to_vec()),
        Value::Str(s) => Value::Str(String::from_utf8_lossy(&s.as_bytes()[a..b]).into_owned()),
        _ => unreachable!(),
    })
}

/// The `get` builtin: like fetching, but nil instead of errors.
fn get(from: &Value, i: &Value) -> Result<Value, String> {
    match from {
        Value::Nil => Ok(Value::Nil),
        Value::List(_) | Value::Bytes(_) | Value::Str(_) => {
            let len = match from {
                Value::List(l) => l.len(),
                Value::Bytes(b) => b.len(),
                Value::Str(s) => s.len(),
                _ => 0,
            } as i64;
            let mut idx = to_int(i)?;
            if idx < 0 {
                idx += len;
            }
            if 0 <= idx && idx < len {
                return fetch(from, &Value::Int(idx));
            }
            Ok(Value::Nil)
        }
        Value::Map(m) => Ok(map_index(m, i)?.unwrap_or(Value::Nil)),
        _ => Ok(Value::Nil),
    }
}

fn min_max(name: &str, args: &[Value], depth: usize) -> Result<Value, String> {
    if depth > 10_000 {
        return Err("recursion depth exceeded".into());
    }
    let ord = if name == "max" { "<" } else { ">" };
    let mut val: Option<Value> = None;
    let better = |val: &Option<Value>, e: &Value| -> Result<bool, String> {
        match val {
            None => Ok(true),
            // max: replace when val < e; min: when val > e
            Some(v) => compare(v, e, ord),
        }
    };
    for arg in args {
        match arg {
            Value::Int(_) | Value::Float(_) => {
                if better(&val, arg)? {
                    val = Some(arg.clone());
                }
            }
            Value::List(_) | Value::Bytes(_) => {
                let items = elements(arg).expect("slice");
                for e in &items {
                    let x = match e {
                        Value::Int(_) | Value::Float(_) => Some(e.clone()),
                        Value::List(_) | Value::Bytes(_) => match min_max(name, std::slice::from_ref(e), depth + 1)? {
                            Value::Nil => None,
                            v => Some(v),
                        },
                        other => return Err(format!("invalid argument for {name} (type {})", type_name(other))),
                    };
                    if let Some(x) = x
                        && better(&val, &x)?
                    {
                        val = Some(x);
                    }
                }
            }
            other => {
                if args.len() == 1 {
                    return Ok(other.clone());
                }
                return Err(format!("invalid argument for {name} (type {})", type_name(other)));
            }
        }
    }
    Ok(val.unwrap_or(Value::Nil))
}

fn collect_numbers(name: &str, args: &[Value], out: &mut Vec<f64>, depth: usize) -> Result<(), String> {
    if depth > 10_000 {
        return Err("recursion depth exceeded".into());
    }
    for arg in args {
        match arg {
            Value::Int(i) => out.push(*i as f64),
            Value::Float(f) => out.push(*f),
            Value::List(_) | Value::Bytes(_) => collect_numbers(name, &elements(arg).expect("slice"), out, depth + 1)?,
            other => return Err(format!("invalid argument for {name} (type {})", type_name(other))),
        }
    }
    Ok(())
}

fn flatten(items: Vec<Value>, out: &mut Vec<Value>, depth: usize) -> Result<(), String> {
    if depth > 10_000 {
        return Err("recursion depth exceeded".into());
    }
    for x in items {
        match x {
            Value::List(l) => flatten(l, out, depth + 1)?,
            Value::Bytes(b) => flatten(
                b.into_iter().map(|x| Value::Int(i64::from(x))).collect(),
                out,
                depth + 1,
            )?,
            x => out.push(x),
        }
    }
    Ok(())
}

/// A stable insertion sort by `runtime.Less` (Go's `sort.Sort` is an
/// insertion sort for up to 12 elements; comparisons may fail).
fn sort_values(items: &mut [Value], desc: bool) -> Result<(), String> {
    for i in 1..items.len() {
        let mut j = i;
        while j > 0 {
            let lt = if desc {
                less(&items[j - 1], &items[j], "<")?.is_lt()
            } else {
                less(&items[j], &items[j - 1], "<")?.is_lt()
            };
            if !lt {
                break;
            }
            items.swap(j, j - 1);
            j -= 1;
        }
    }
    Ok(())
}

fn sort_by_key(pairs: &mut [(Value, Value)], desc: bool) -> Result<(), String> {
    for i in 1..pairs.len() {
        let mut j = i;
        while j > 0 {
            let lt = if desc {
                less(&pairs[j - 1].1, &pairs[j].1, "<")?.is_lt()
            } else {
                less(&pairs[j].1, &pairs[j - 1].1, "<")?.is_lt()
            };
            if !lt {
                break;
            }
            pairs.swap(j, j - 1);
            j -= 1;
        }
    }
    Ok(())
}
