//! Runtime values: the Go values expr-lang's programs produce, with Go's
//! `%v` formatting, `runtime.Equal`/`Less` and `reflect.DeepEqual`.

use std::cmp::Ordering;
use std::fmt::Write;

use super::gotime::{Loc, Time, format_duration};

/// A value: a Go `interface {}` holding one of the types KernDNS's
/// expressions produce. Integers of every width are `Int` (only their
/// static [`Type`](super::Type) tells them apart).
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Nil,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    List(Vec<Value>),
    Map(Box<Map>),
    /// `[]byte` (`b'...'` literals).
    Bytes(Vec<u8>),
    Time(Box<Time>),
    Duration(i64),
    Month(i64),
    Weekday(i64),
    Location(Box<Loc>),
}

/// The Go map types expressions make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapKind {
    /// `map[string]interface {}`: map literals, `fromJSON`.
    StrAny,
    /// `map[interface {}]interface {}`: `fromPairs`.
    AnyAny,
    /// `map[interface {}][]interface {}`: `groupBy`.
    AnyList,
}

/// A map, its entries in key order (`fmt` prints maps sorted).
#[derive(Debug, Clone, PartialEq)]
pub struct Map {
    pub kind: MapKind,
    pub entries: Vec<(Value, Value)>,
}

impl Map {
    pub fn new(kind: MapKind) -> Map {
        Map {
            kind,
            entries: Vec::new(),
        }
    }

    fn position(&self, key: &Value) -> Result<usize, usize> {
        self.entries.binary_search_by(|(k, _)| key_cmp(k, key))
    }

    pub fn get(&self, key: &Value) -> Option<&Value> {
        self.position(key).ok().map(|i| &self.entries[i].1)
    }

    pub fn get_mut(&mut self, key: &Value) -> Option<&mut Value> {
        match self.position(key) {
            Ok(i) => Some(&mut self.entries[i].1),
            Err(_) => None,
        }
    }

    /// Set `key`; Go panics on keys that can't be hashed.
    pub fn insert(&mut self, key: Value, value: Value) -> Result<(), String> {
        if matches!(key, Value::List(_) | Value::Map(_) | Value::Bytes(_)) {
            return Err(format!("runtime error: hash of unhashable type {}", type_name(&key)));
        }
        match self.position(&key) {
            Ok(i) => self.entries[i].1 = value,
            Err(i) => self.entries.insert(i, (key, value)),
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// A rank per dynamic type, for ordering keys of different types (Go
/// orders them by an address, so any fixed order will do).
fn rank(v: &Value) -> u8 {
    match v {
        Value::Nil => 0,
        Value::Bool(_) => 1,
        Value::Int(_) => 2,
        Value::Float(_) => 3,
        Value::Str(_) => 4,
        Value::Duration(_) => 5,
        Value::Month(_) => 6,
        Value::Weekday(_) => 7,
        Value::Time(_) => 8,
        Value::Location(_) => 9,
        Value::List(_) => 10,
        Value::Bytes(_) => 11,
        Value::Map(_) => 12,
    }
}

/// `internal/fmtsort`'s order, which is also map key identity here.
fn key_cmp(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::Bool(x), Value::Bool(y)) => x.cmp(y),
        (Value::Int(x), Value::Int(y))
        | (Value::Duration(x), Value::Duration(y))
        | (Value::Month(x), Value::Month(y))
        | (Value::Weekday(x), Value::Weekday(y)) => x.cmp(y),
        (Value::Float(x), Value::Float(y)) => match x.partial_cmp(y) {
            Some(o) => o,
            // NaN sorts first
            None => x.is_nan().cmp(&y.is_nan()).reverse(),
        },
        (Value::Str(x), Value::Str(y)) => x.cmp(y),
        (Value::Time(x), Value::Time(y)) => (x.secs, x.nsec, x.loc.name()).cmp(&(y.secs, y.nsec, y.loc.name())),
        (Value::Location(x), Value::Location(y)) => x.name().cmp(&y.name()),
        _ => rank(a).cmp(&rank(b)),
    }
}

/// The dynamic type's name, as `%T` prints it.
pub fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Nil => "<nil>",
        Value::Bool(_) => "bool",
        Value::Int(_) => "int",
        Value::Float(_) => "float64",
        Value::Str(_) => "string",
        Value::List(_) => "[]interface {}",
        Value::Map(m) => match m.kind {
            MapKind::StrAny => "map[string]interface {}",
            MapKind::AnyAny => "map[interface {}]interface {}",
            MapKind::AnyList => "map[interface {}][]interface {}",
        },
        Value::Bytes(_) => "[]uint8",
        Value::Time(_) => "time.Time",
        Value::Duration(_) => "time.Duration",
        Value::Month(_) => "time.Month",
        Value::Weekday(_) => "time.Weekday",
        Value::Location(_) => "*time.Location",
    }
}

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const DAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

pub fn month_name(m: i64) -> String {
    match usize::try_from(m - 1).ok().and_then(|i| MONTHS.get(i)) {
        Some(n) => (*n).to_string(),
        None => format!("%!Month({m})"),
    }
}

pub fn weekday_name(d: i64) -> String {
    match usize::try_from(d).ok().and_then(|i| DAYS.get(i)) {
        Some(n) => (*n).to_string(),
        None => format!("%!Weekday({d})"),
    }
}

/// Go's `fmt.Sprintf("%v", v)`.
pub fn format_value(v: &Value) -> String {
    let mut s = String::new();
    write_value(&mut s, v);
    s
}

fn write_value(out: &mut String, v: &Value) {
    match v {
        Value::Nil => out.push_str("<nil>"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(i) => {
            let _ = write!(out, "{i}");
        }
        Value::Float(f) => out.push_str(&format_float(*f)),
        Value::Str(s) => out.push_str(s),
        Value::List(l) => {
            out.push('[');
            for (i, x) in l.iter().enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                write_value(out, x);
            }
            out.push(']');
        }
        Value::Bytes(b) => {
            out.push('[');
            for (i, x) in b.iter().enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                let _ = write!(out, "{x}");
            }
            out.push(']');
        }
        Value::Map(m) => {
            out.push_str("map[");
            for (i, (k, x)) in m.entries.iter().enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                write_value(out, k);
                out.push(':');
                write_value(out, x);
            }
            out.push(']');
        }
        Value::Time(t) => out.push_str(&t.to_string()),
        Value::Duration(d) => out.push_str(&format_duration(*d)),
        Value::Month(m) => out.push_str(&month_name(*m)),
        Value::Weekday(d) => out.push_str(&weekday_name(*d)),
        Value::Location(l) => out.push_str(&l.name()),
    }
}

/// The shortest decimal digits of `f` and its decimal exponent (the
/// position of the point: `digits` × 10^(`exp` − `digits.len()`)).
fn shortest(f: f64) -> (String, i32) {
    let e = format!("{:e}", f.abs());
    let (mant, exp) = e.split_once('e').expect("exponent");
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    (digits, exp.parse::<i32>().expect("exponent") + 1)
}

/// `strconv.FormatFloat(f, 'e', -1, 64)`.
pub fn format_float_e(f: f64) -> String {
    let (digits, dp) = shortest(f);
    let mut s = String::new();
    if f.is_sign_negative() {
        s.push('-');
    }
    s.push_str(&digits[..1]);
    if digits.len() > 1 {
        s.push('.');
        s.push_str(&digits[1..]);
    }
    let exp = if f == 0.0 { 0 } else { dp - 1 };
    let _ = write!(s, "e{}{:02}", if exp < 0 { '-' } else { '+' }, exp.abs());
    s
}

/// `strconv.FormatFloat(f, 'f', -1, 64)`.
pub fn format_float_f(f: f64) -> String {
    if f == 0.0 {
        return if f.is_sign_negative() { "-0" } else { "0" }.into();
    }
    format!("{f}")
}

/// Go's `%v` of a float64: `strconv.FormatFloat(f, 'g', -1, 64)`, the
/// shortest digits with an exponent when it is below -4 or from 6 on.
pub fn format_float(f: f64) -> String {
    if f.is_nan() {
        return "NaN".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "+Inf" } else { "-Inf" }.into();
    }
    if f == 0.0 {
        return if f.is_sign_negative() { "-0" } else { "0" }.into();
    }
    let exp = shortest(f).1 - 1;
    if !(-4..6).contains(&exp) {
        format_float_e(f)
    } else {
        format_float_f(f)
    }
}

fn num(v: &Value) -> Option<f64> {
    match v {
        Value::Int(i) => Some(*i as f64),
        Value::Float(f) => Some(*f),
        _ => None,
    }
}

/// `runtime.Equal`.
pub fn equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Int(x), Value::Int(y)) => x == y,
        (Value::Int(_) | Value::Float(_), Value::Int(_) | Value::Float(_)) => num(a) == num(b),
        (Value::List(x), Value::List(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| equal(p, q)),
        // []any against []uint8 compares the elements too
        (Value::List(x), Value::Bytes(y)) | (Value::Bytes(y), Value::List(x)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| equal(p, &Value::Int(i64::from(*q))))
        }
        (Value::Str(x), Value::Str(y)) => x == y,
        (Value::Time(x), Value::Time(y)) => x.secs == y.secs && x.nsec == y.nsec,
        (Value::Duration(x), Value::Duration(y)) => x == y,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Nil, Value::Nil) => true,
        _ => deep_equal(a, b),
    }
}

/// `reflect.DeepEqual`: same dynamic types all the way down.
pub fn deep_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Float(x), Value::Float(y)) => x == y,
        (Value::List(x), Value::List(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| deep_equal(p, q)),
        (Value::Map(x), Value::Map(y)) => {
            x.kind == y.kind
                && x.len() == y.len()
                && x.entries
                    .iter()
                    .all(|(k, v)| y.get(k).is_some_and(|w| deep_equal(v, w)))
        }
        (Value::Time(x), Value::Time(y)) => x.secs == y.secs && x.nsec == y.nsec && x.loc.name() == y.loc.name(),
        _ => a == b,
    }
}

/// `runtime.Less` and friends: numbers of any kind, strings, times and
/// durations; anything else panics. (NaN is handled by [`compare`].)
pub fn less(a: &Value, b: &Value, op: &str) -> Result<Ordering, String> {
    Ok(match (a, b) {
        (Value::Int(x), Value::Int(y)) => x.cmp(y),
        (Value::Int(_) | Value::Float(_), Value::Int(_) | Value::Float(_)) => {
            let (x, y) = (num(a).expect("num"), num(b).expect("num"));
            x.partial_cmp(&y).unwrap_or(Ordering::Equal)
        }
        (Value::Str(x), Value::Str(y)) => x.cmp(y),
        (Value::Time(x), Value::Time(y)) => (x.secs, x.nsec).cmp(&(y.secs, y.nsec)),
        (Value::Duration(x), Value::Duration(y)) => x.cmp(y),
        _ => return Err(format!("invalid operation: {} {op} {}", type_name(a), type_name(b))),
    })
}

/// Whether a comparison holds, with NaN making every comparison false.
pub fn compare(a: &Value, b: &Value, op: &str) -> Result<bool, String> {
    let ord = less(a, b, op)?;
    if matches!((num(a), num(b)), (Some(x), Some(y)) if x.is_nan() || y.is_nan()) {
        return Ok(false);
    }
    Ok(match op {
        "<" => ord.is_lt(),
        "<=" => ord.is_le(),
        ">" => ord.is_gt(),
        _ => ord.is_ge(),
    })
}
