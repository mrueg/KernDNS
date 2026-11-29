//! `toJSON` (`json.MarshalIndent(v, "", "  ")`) and `fromJSON`
//! (`json.Unmarshal` into `interface {}`), with encoding/json's output.

use std::fmt::Write;

use super::value::{Map, MapKind, Value, format_float_e, format_float_f, type_name};

pub(super) fn marshal(v: &Value) -> Result<String, String> {
    let mut out = String::new();
    write(&mut out, v, 0)?;
    Ok(out)
}

fn indent(out: &mut String, depth: usize) {
    out.push('\n');
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn write(out: &mut String, v: &Value, depth: usize) -> Result<(), String> {
    match v {
        Value::Nil => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(i) | Value::Duration(i) | Value::Month(i) | Value::Weekday(i) => {
            let _ = write!(out, "{i}");
        }
        Value::Float(f) => out.push_str(&float(*f)?),
        Value::Str(s) => string(out, s),
        Value::Bytes(b) => string(out, &data_encoding::BASE64.encode(b)),
        Value::List(l) => {
            if l.is_empty() {
                out.push_str("[]");
                return Ok(());
            }
            out.push('[');
            for (i, x) in l.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                indent(out, depth + 1);
                write(out, x, depth + 1)?;
            }
            indent(out, depth);
            out.push(']');
        }
        Value::Map(m) => {
            if m.kind != MapKind::StrAny {
                return Err(format!("json: unsupported type: {}", type_name(v)));
            }
            if m.is_empty() {
                out.push_str("{}");
                return Ok(());
            }
            out.push('{');
            for (i, (k, x)) in m.entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                indent(out, depth + 1);
                if let Value::Str(k) = k {
                    string(out, k);
                }
                out.push_str(": ");
                write(out, x, depth + 1)?;
            }
            indent(out, depth);
            out.push('}');
        }
        Value::Time(t) => {
            let y = t.year();
            if !(0..=9999).contains(&y) {
                return Err("json: error calling MarshalJSON for type time.Time: Time.MarshalJSON: year outside of range [0,9999]".into());
            }
            string(out, &t.format(super::gotime::RFC3339_NANO));
        }
        Value::Location(_) => out.push_str("{}"),
    }
    Ok(())
}

/// encoding/json's float format: `f` from 1e-6 to 1e21, `e` outside
/// (with `e-07` shortened to `e-7`).
fn float(f: f64) -> Result<String, String> {
    if f.is_nan() || f.is_infinite() {
        return Err(format!("json: unsupported value: {}", super::value::format_float(f)));
    }
    let abs = f.abs();
    if abs != 0.0 && !(1e-6..1e21).contains(&abs) {
        let mut s = format_float_e(f);
        let n = s.len();
        let b = s.as_bytes();
        if n >= 4 && b[n - 4] == b'e' && b[n - 3] == b'-' && b[n - 2] == b'0' {
            s.remove(n - 2);
        }
        return Ok(s);
    }
    Ok(format_float_f(f))
}

/// A JSON string with encoding/json's HTML-safe escaping.
fn string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub(super) fn unmarshal(s: &str) -> Result<Value, String> {
    let v: serde_json::Value = serde_json::from_str(s).map_err(|e| e.to_string())?;
    Ok(convert(v))
}

fn convert(v: serde_json::Value) -> Value {
    match v {
        serde_json::Value::Null => Value::Nil,
        serde_json::Value::Bool(b) => Value::Bool(b),
        serde_json::Value::Number(n) => Value::Float(n.as_f64().unwrap_or(f64::NAN)),
        serde_json::Value::String(s) => Value::Str(s),
        serde_json::Value::Array(a) => Value::List(a.into_iter().map(convert).collect()),
        serde_json::Value::Object(o) => {
            let mut m = Map::new(MapKind::StrAny);
            for (k, v) in o {
                let _ = m.insert(Value::Str(k), convert(v));
            }
            Value::Map(Box::new(m))
        }
    }
}
