//! Port of `text/template/funcs.go`: the builtin functions, plus
//! CoreDNS's `parseInt` (`strconv.ParseUint`).

use std::rc::Rc;

use super::data::{Ctx, is_stringer};
use super::fmt::Printer;
use super::strconv;
use super::value::{Kind, SliceV, Ty, Value, indirect, indirect_interface, is_true};

/// `truth`.
pub(super) fn truth(v: &Value) -> bool {
    is_true(&indirect_interface(v.clone()))
}

fn index_arg(index: &Value, cap: usize) -> Result<usize, String> {
    let x: i64 = match index {
        Value::Int(i, _) => *i,
        Value::Uint(u, _) => *u as i64,
        Value::Invalid => return Err("cannot index slice/array with nil".into()),
        v => return Err(format!("cannot index slice/array with type {}", v.ty())),
    };
    if x < 0 || x as u64 > cap as u64 {
        return Err(format!("index out of range: {x}"));
    }
    Ok(x as usize)
}

/// `index`.
pub(super) fn index(item: Value, indexes: &[Value]) -> Result<Value, String> {
    let mut item = indirect_interface(item);
    if !item.is_valid() {
        return Err("index of untyped nil".into());
    }
    for ix in indexes {
        let ix = indirect_interface(ix.clone());
        let (it, is_nil) = indirect(item);
        if is_nil {
            return Err("index of nil pointer".into());
        }
        item = match &it {
            Value::Slice(_, s) => {
                let len = s.as_ref().map_or(0, SliceV::len);
                let x = index_arg(&ix, len)?;
                match s {
                    Some(s) if x < s.len() => s.get(x),
                    _ => return Err("reflect: slice index out of range".into()),
                }
            }
            Value::Str(s) => {
                let x = index_arg(&ix, s.len())?;
                match s.as_bytes().get(x) {
                    Some(b) => Value::Uint((*b).into(), Ty::Uint8),
                    None => return Err("reflect: string index out of range".into()),
                }
            }
            Value::Map(t, m) => {
                let key = match &ix {
                    Value::Str(k) => k.clone(),
                    Value::Invalid => return Err("value is nil; should be of type string".into()),
                    v => return Err(format!("value has type {}; should be string", v.ty())),
                };
                match m.as_ref().and_then(|m| m.get(&*key)) {
                    Some(v) => v.clone(),
                    None => t.elem().zero(),
                }
            }
            v => return Err(format!("can't index item of type {}", v.ty())),
        };
    }
    Ok(item)
}

/// `slice`.
pub(super) fn slice(item: Value, indexes: &[Value]) -> Result<Value, String> {
    let item = indirect_interface(item);
    if !item.is_valid() {
        return Err("slice of untyped nil".into());
    }
    let (item, is_nil) = indirect(item);
    if is_nil {
        return Err("slice of nil pointer".into());
    }
    if indexes.len() > 3 {
        return Err(format!("too many slice indexes: {}", indexes.len()));
    }
    let (len, cap) = match &item {
        Value::Str(s) => {
            if indexes.len() == 3 {
                return Err("cannot 3-index slice a string".into());
            }
            (s.len(), s.len())
        }
        Value::Slice(_, s) => (s.as_ref().map_or(0, SliceV::len), s.as_ref().map_or(0, SliceV::cap)),
        v => return Err(format!("can't slice item of type {}", v.ty())),
    };
    let mut idx = [0, len, 0];
    for (i, ix) in indexes.iter().enumerate() {
        idx[i] = index_arg(ix, cap)?;
    }
    if idx[0] > idx[1] {
        return Err(format!("invalid slice index: {} > {}", idx[0], idx[1]));
    }
    if indexes.len() == 3 && idx[1] > idx[2] {
        return Err(format!("invalid slice index: {} > {}", idx[1], idx[2]));
    }
    Ok(match item {
        Value::Str(s) => {
            let b = &s.as_bytes()[idx[0]..idx[1]];
            Value::Str(Rc::from(String::from_utf8_lossy(b).as_ref()))
        }
        Value::Slice(t, s) => {
            let Some(s) = s else {
                return Ok(Value::Slice(t, None));
            };
            let max = if indexes.len() == 3 { s.lo + idx[2] } else { s.max };
            Value::Slice(
                t,
                Some(SliceV {
                    buf: s.buf.clone(),
                    lo: s.lo + idx[0],
                    hi: s.lo + idx[1],
                    max,
                }),
            )
        }
        _ => unreachable!("checked above"),
    })
}

/// `len`.
pub(super) fn length(item: Value) -> Result<Value, String> {
    let (item, is_nil) = indirect(item);
    if is_nil {
        return Err("len of nil pointer".into());
    }
    match item.kind() {
        Kind::Slice | Kind::Map | Kind::String => Ok(Value::int(item.len().unwrap_or(0) as i64)),
        Kind::Invalid => Err("reflect: call of reflect.Value.Type on zero Value".into()),
        _ => Err(format!("len of type {}", item.ty())),
    }
}

#[derive(PartialEq, Clone, Copy, Debug)]
enum BasicKind {
    Invalid,
    Bool,
    Complex,
    Int,
    Float,
    String,
    Uint,
}

fn basic_kind(v: &Value) -> BasicKind {
    match v.kind() {
        Kind::Bool => BasicKind::Bool,
        Kind::Int => BasicKind::Int,
        Kind::Uint => BasicKind::Uint,
        Kind::Float => BasicKind::Float,
        Kind::Complex => BasicKind::Complex,
        Kind::String => BasicKind::String,
        _ => BasicKind::Invalid,
    }
}

const BAD_COMPARISON: &str = "invalid type for comparison";

fn ival(v: &Value) -> i64 {
    match v {
        Value::Int(i, _) => *i,
        _ => 0,
    }
}

fn uval(v: &Value) -> u64 {
    match v {
        Value::Uint(u, _) => *u,
        _ => 0,
    }
}

fn fval(v: &Value) -> f64 {
    match v {
        Value::Float(f) => *f,
        _ => 0.0,
    }
}

fn is_nil_value(v: &Value) -> bool {
    !v.is_valid()
        || matches!(
            v.kind(),
            Kind::Interface | Kind::Map | Kind::Ptr | Kind::Slice | Kind::Func
        ) && v.is_nil()
}

/// Whether values of the type can be compared with `==`.
fn comparable(t: &Ty) -> bool {
    match t {
        Ty::Slice(_) | Ty::NetIp | Ty::Map(_) | Ty::Func(_) => false,
        Ty::Struct(n) => {
            matches!(
                &**n,
                "dns.Question"
                    | "dns.MsgHdr"
                    | "dns.RR_Header"
                    | "dns.EDNS0_NSID"
                    | "dns.EDNS0_COOKIE"
                    | "dns.EDNS0_EDE"
            ) || n.starts_with("dns.")
                && !n.starts_with("dns.EDNS0_")
                && !matches!(&**n, "dns.Msg" | "dns.A" | "dns.AAAA" | "dns.TXT" | "dns.OPT")
        }
        _ => true,
    }
}

/// `arg1.Interface() == arg2.Interface()` for values that are neither
/// basic nor nil.
fn same(ctx: &Ctx<'_, '_>, a: &Value, b: &Value) -> bool {
    let (a, b) = (a.interface(), b.interface());
    if a.ty() != b.ty() {
        return false;
    }
    match (&a, &b) {
        (Value::Ptr(_, Some(x)), Value::Ptr(_, Some(y))) => obj_ptr(x) == obj_ptr(y),
        // structs compare field by field
        _ => {
            let p = |v: &Value| Printer::new(ctx).sprintf("%#v", std::slice::from_ref(v));
            p(&a) == p(&b)
        }
    }
}

fn obj_ptr(o: &super::value::Obj) -> usize {
    use super::value::Obj;
    match o {
        Obj::Data => 1,
        Obj::Msg(m) => Rc::as_ptr(m) as usize,
        Obj::MsgHdr(m) => Rc::as_ptr(m) as usize + 1,
        Obj::Question(q) => Rc::as_ptr(q) as usize,
        Obj::Rr(r) => Rc::as_ptr(r) as usize,
        Obj::RrHeader(r) => Rc::as_ptr(r) as usize,
        Obj::Edns0(e) => Rc::as_ptr(e) as usize,
    }
}

fn fmt_value(ctx: &Ctx<'_, '_>, v: &Value) -> String {
    Printer::new(ctx).sprintf("%v", std::slice::from_ref(v))
}

/// `eq`.
pub(super) fn eq(ctx: &Ctx<'_, '_>, arg1: &Value, arg2: &[Value]) -> Result<bool, String> {
    let arg1 = indirect_interface(arg1.clone());
    if arg2.is_empty() {
        return Err("missing argument for comparison".into());
    }
    let k1 = basic_kind(&arg1);
    for arg in arg2 {
        let arg = indirect_interface(arg.clone());
        let k2 = basic_kind(&arg);
        let truth = if k1 != k2 {
            match (k1, k2) {
                (BasicKind::Int, BasicKind::Uint) => ival(&arg1) >= 0 && ival(&arg1) as u64 == uval(&arg),
                (BasicKind::Uint, BasicKind::Int) => ival(&arg) >= 0 && uval(&arg1) == ival(&arg) as u64,
                _ => {
                    if arg1.is_valid() && arg.is_valid() {
                        return Err(format!(
                            "incompatible types for comparison: {} and {}",
                            arg1.ty(),
                            arg.ty()
                        ));
                    }
                    false
                }
            }
        } else {
            match k1 {
                BasicKind::Bool => matches!((&arg1, &arg), (Value::Bool(a), Value::Bool(b)) if a == b),
                BasicKind::Complex => {
                    matches!((&arg1, &arg), (Value::Complex(a, b), Value::Complex(c, d)) if a == c && b == d)
                }
                BasicKind::Float => fval(&arg1) == fval(&arg),
                BasicKind::Int => ival(&arg1) == ival(&arg),
                BasicKind::String => matches!((&arg1, &arg), (Value::Str(a), Value::Str(b)) if a == b),
                BasicKind::Uint => uval(&arg1) == uval(&arg),
                BasicKind::Invalid => {
                    let can_compare = arg1.kind() == arg.kind() || !arg1.is_valid() || !arg.is_valid();
                    if !can_compare {
                        return Err(format!(
                            "non-comparable types {}: {}, {}: {}",
                            fmt_value(ctx, &arg1),
                            arg1.ty(),
                            arg.ty(),
                            fmt_value(ctx, &arg)
                        ));
                    }
                    if is_nil_value(&arg1) || is_nil_value(&arg) {
                        is_nil_value(&arg) == is_nil_value(&arg1)
                    } else {
                        if !comparable(&arg.ty()) {
                            return Err(format!("non-comparable type {}: {}", fmt_value(ctx, &arg), arg.ty()));
                        }
                        same(ctx, &arg1, &arg)
                    }
                }
            }
        };
        if truth {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `lt`.
pub(super) fn lt(arg1: &Value, arg2: &Value) -> Result<bool, String> {
    let arg1 = indirect_interface(arg1.clone());
    let k1 = basic_kind(&arg1);
    if k1 == BasicKind::Invalid {
        return Err(BAD_COMPARISON.into());
    }
    let arg2 = indirect_interface(arg2.clone());
    let k2 = basic_kind(&arg2);
    if k2 == BasicKind::Invalid {
        return Err(BAD_COMPARISON.into());
    }
    if k1 != k2 {
        return match (k1, k2) {
            (BasicKind::Int, BasicKind::Uint) => Ok(ival(&arg1) < 0 || (ival(&arg1) as u64) < uval(&arg2)),
            (BasicKind::Uint, BasicKind::Int) => Ok(ival(&arg2) >= 0 && uval(&arg1) < ival(&arg2) as u64),
            _ => Err(format!(
                "incompatible types for comparison: {} and {}",
                arg1.ty(),
                arg2.ty()
            )),
        };
    }
    Ok(match k1 {
        BasicKind::Bool | BasicKind::Complex => return Err(BAD_COMPARISON.into()),
        BasicKind::Float => fval(&arg1) < fval(&arg2),
        BasicKind::Int => ival(&arg1) < ival(&arg2),
        BasicKind::String => matches!((&arg1, &arg2), (Value::Str(a), Value::Str(b)) if a < b),
        BasicKind::Uint => uval(&arg1) < uval(&arg2),
        BasicKind::Invalid => return Err(BAD_COMPARISON.into()),
    })
}

/// `printableValue` of a function argument for `html`, `js`, `urlquery`.
fn printable_arg(v: &Value) -> Value {
    let mut v = v.interface();
    if v.kind() == Kind::Ptr {
        v = indirect(v).0;
    }
    if !v.is_valid() || (v.kind() == Kind::Interface && v.is_nil()) {
        return Value::str("<no value>");
    }
    if let Value::Struct(o, true) = &v
        && is_stringer(&Ty::ptr(o.ty()))
    {
        return Value::Ptr(Ty::ptr(o.ty()), Some(o.clone()));
    }
    v.interface()
}

/// `evalArgs`.
pub(super) fn eval_args(ctx: &Ctx<'_, '_>, args: &[Value]) -> String {
    if let [a] = args
        && let Value::Str(s) = a.interface()
    {
        return s.to_string();
    }
    let args: Vec<Value> = args.iter().map(printable_arg).collect();
    Printer::new(ctx).sprint(&args)
}

/// `template.HTMLEscapeString`.
pub(super) fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\0' => out.push('\u{fffd}'),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

/// `template.JSEscapeString`.
pub(super) fn js_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '"' => out.push_str("\\\""),
            '<' => out.push_str("\\u003C"),
            '>' => out.push_str("\\u003E"),
            '&' => out.push_str("\\u0026"),
            '=' => out.push_str("\\u003D"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u00{:02X}", c as u32)),
            c if c.is_ascii() || strconv::is_print(c) => out.push(c),
            c => out.push_str(&format!("\\u{:04X}", c as u32)),
        }
    }
    out
}

/// `url.QueryEscape`.
pub(super) fn query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b' ' => out.push('+'),
            b => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// `strconv.ParseUint`, as CoreDNS's `parseInt`.
pub(super) fn parse_int(s: &str, base: i64, bits: i64) -> Result<Value, String> {
    strconv::parse_uint(s, base, bits)
        .map(|u| Value::Uint(u, Ty::Uint64))
        .map_err(|e| format!("strconv.ParseUint: parsing {}: {e}", strconv::quote(s)))
}
