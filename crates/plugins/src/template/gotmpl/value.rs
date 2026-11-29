//! Go values as `text/template` sees them through reflection: typed
//! scalars, slices, maps, interfaces, pointers and the structs of the
//! template data (`*templateData`, `*dns.Msg` and what hangs off it).

use std::collections::BTreeMap;
use std::fmt;
use std::rc::Rc;

use super::dns::{Edns0, Msg, Question, Rr};

/// A Go type.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Ty {
    Bool,
    Int,
    Uint8,
    Uint16,
    Uint32,
    Uint64,
    Float64,
    Complex128,
    String,
    /// `interface {}`
    Any,
    /// A named interface with methods (`dns.RR`, `dns.EDNS0`).
    Iface(&'static str),
    Slice(Rc<Ty>),
    /// A map with string keys.
    Map(Rc<Ty>),
    /// `net.IP`, a `[]byte` with methods.
    NetIp,
    /// A named struct type (`dns.Msg`); `Rc<str>` for record types.
    Struct(Rc<str>),
    Ptr(Rc<Ty>),
    /// A named func type (`metadata.Func`).
    Func(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Kind {
    Invalid,
    Bool,
    Int,
    Uint,
    Float,
    Complex,
    String,
    Slice,
    Map,
    Interface,
    Ptr,
    Struct,
    Func,
}

impl fmt::Display for Ty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ty::Bool => f.write_str("bool"),
            Ty::Int => f.write_str("int"),
            Ty::Uint8 => f.write_str("uint8"),
            Ty::Uint16 => f.write_str("uint16"),
            Ty::Uint32 => f.write_str("uint32"),
            Ty::Uint64 => f.write_str("uint64"),
            Ty::Float64 => f.write_str("float64"),
            Ty::Complex128 => f.write_str("complex128"),
            Ty::String => f.write_str("string"),
            Ty::Any => f.write_str("interface {}"),
            Ty::Iface(n) | Ty::Func(n) => f.write_str(n),
            Ty::Slice(e) => write!(f, "[]{e}"),
            Ty::Map(e) => write!(f, "map[string]{e}"),
            Ty::NetIp => f.write_str("net.IP"),
            Ty::Struct(n) => f.write_str(n),
            Ty::Ptr(e) => write!(f, "*{e}"),
        }
    }
}

impl Ty {
    pub fn kind(&self) -> Kind {
        match self {
            Ty::Bool => Kind::Bool,
            Ty::Int => Kind::Int,
            Ty::Uint8 | Ty::Uint16 | Ty::Uint32 | Ty::Uint64 => Kind::Uint,
            Ty::Float64 => Kind::Float,
            Ty::Complex128 => Kind::Complex,
            Ty::String => Kind::String,
            Ty::Any | Ty::Iface(_) => Kind::Interface,
            Ty::Slice(_) | Ty::NetIp => Kind::Slice,
            Ty::Map(_) => Kind::Map,
            Ty::Struct(_) => Kind::Struct,
            Ty::Ptr(_) => Kind::Ptr,
            Ty::Func(_) => Kind::Func,
        }
    }

    /// The element type of a slice, map or pointer.
    pub fn elem(&self) -> Ty {
        match self {
            Ty::Slice(e) | Ty::Map(e) | Ty::Ptr(e) => (**e).clone(),
            Ty::NetIp => Ty::Uint8,
            t => t.clone(),
        }
    }

    pub fn can_be_nil(&self) -> bool {
        matches!(
            self.kind(),
            Kind::Interface | Kind::Map | Kind::Ptr | Kind::Slice | Kind::Func
        )
    }

    pub fn slice(e: Ty) -> Ty {
        Ty::Slice(Rc::new(e))
    }

    pub fn ptr(e: Ty) -> Ty {
        Ty::Ptr(Rc::new(e))
    }

    pub fn named(n: &str) -> Ty {
        Ty::Struct(Rc::from(n))
    }

    /// The zero value.
    pub fn zero(&self) -> Value {
        match self {
            Ty::Bool => Value::Bool(false),
            Ty::Int => Value::Int(0, Ty::Int),
            Ty::Uint8 | Ty::Uint16 | Ty::Uint32 | Ty::Uint64 => Value::Uint(0, self.clone()),
            Ty::Float64 => Value::Float(0.0),
            Ty::Complex128 => Value::Complex(0.0, 0.0),
            Ty::String => Value::str(""),
            Ty::Any | Ty::Iface(_) => Value::Iface(self.clone(), None),
            Ty::Slice(_) | Ty::NetIp => Value::Slice(self.clone(), None),
            Ty::Map(_) => Value::Map(self.clone(), None),
            Ty::Ptr(_) => Value::Ptr(self.clone(), None),
            Ty::Func(_) => Value::Func(self.clone(), false),
            // no zero values of the data's structs are ever needed
            Ty::Struct(_) => Value::Invalid,
        }
    }

    /// Whether a value of type `self` can be assigned to `to`.
    pub fn assignable_to(&self, to: &Ty) -> bool {
        if self == to || *to == Ty::Any {
            return true;
        }
        match to {
            Ty::Iface("dns.RR") => matches!(self, Ty::Ptr(e) if matches!(&**e, Ty::Struct(n) if is_rr_type(n))),
            Ty::Iface("dns.EDNS0") => {
                matches!(self, Ty::Ptr(e) if matches!(&**e, Ty::Struct(n) if n.starts_with("dns.EDNS0_")))
            }
            _ => false,
        }
    }
}

fn is_rr_type(n: &str) -> bool {
    n.starts_with("dns.")
        && !matches!(n, "dns.Msg" | "dns.MsgHdr" | "dns.Question" | "dns.RR_Header")
        && !n.starts_with("dns.EDNS0_")
}

/// A slice: a window on a backing array, so `slice` keeps the capacity.
#[derive(Debug, Clone)]
pub(super) struct SliceV {
    pub buf: Rc<[Value]>,
    pub lo: usize,
    pub hi: usize,
    pub max: usize,
}

impl SliceV {
    pub fn new(v: Vec<Value>) -> SliceV {
        let n = v.len();
        SliceV {
            buf: v.into(),
            lo: 0,
            hi: n,
            max: n,
        }
    }

    pub fn len(&self) -> usize {
        self.hi - self.lo
    }

    pub fn cap(&self) -> usize {
        self.max - self.lo
    }

    pub fn get(&self, i: usize) -> Value {
        self.buf[self.lo + i].clone()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Value> {
        self.buf[self.lo..self.hi].iter()
    }
}

/// A struct of the template data. `Data` and `Msg` are the request's.
#[derive(Debug, Clone)]
pub(super) enum Obj {
    Data,
    Msg(Rc<Msg>),
    MsgHdr(Rc<Msg>),
    Question(Rc<Question>),
    Rr(Rc<Rr>),
    /// The `Hdr` of a record.
    RrHeader(Rc<Rr>),
    Edns0(Rc<Edns0>),
}

impl Obj {
    pub fn type_name(&self) -> Rc<str> {
        match self {
            Obj::Data => "template.templateData".into(),
            Obj::Msg(_) => "dns.Msg".into(),
            Obj::MsgHdr(_) => "dns.MsgHdr".into(),
            Obj::Question(_) => "dns.Question".into(),
            Obj::Rr(r) => r.type_name().into(),
            Obj::RrHeader(_) => "dns.RR_Header".into(),
            Obj::Edns0(e) => e.type_name().into(),
        }
    }

    pub fn ty(&self) -> Ty {
        Ty::Struct(self.type_name())
    }
}

/// A Go value (`reflect.Value`).
#[derive(Debug, Clone)]
pub(super) enum Value {
    /// The zero `reflect.Value`: a missing map key, an absent value.
    Invalid,
    Bool(bool),
    Int(i64, Ty),
    Uint(u64, Ty),
    Float(f64),
    Complex(f64, f64),
    Str(Rc<str>),
    /// A slice of the type; `None` is a nil slice.
    Slice(Ty, Option<SliceV>),
    /// A map of the type; `None` is a nil map.
    Map(Ty, Option<Rc<BTreeMap<String, Value>>>),
    /// An interface value of the type; `None` is a nil interface.
    Iface(Ty, Option<Rc<Value>>),
    /// A pointer of the type; `None` is a nil pointer.
    Ptr(Ty, Option<Obj>),
    /// A struct; the flag tells whether it is addressable.
    Struct(Obj, bool),
    /// A func value (only `metadata.Func`); the flag is false for nil.
    Func(Ty, bool),
}

impl Value {
    pub fn str(s: &str) -> Value {
        Value::Str(Rc::from(s))
    }

    pub fn int(i: i64) -> Value {
        Value::Int(i, Ty::Int)
    }

    pub fn strings(l: &[String]) -> Value {
        Value::Slice(
            Ty::slice(Ty::String),
            Some(SliceV::new(l.iter().map(|s| Value::str(s)).collect())),
        )
    }

    pub fn bytes(ty: Ty, b: &[u8]) -> Value {
        Value::Slice(
            ty,
            Some(SliceV::new(
                b.iter().map(|c| Value::Uint((*c).into(), Ty::Uint8)).collect(),
            )),
        )
    }

    pub fn is_valid(&self) -> bool {
        !matches!(self, Value::Invalid)
    }

    pub fn ty(&self) -> Ty {
        match self {
            Value::Invalid => Ty::Any,
            Value::Bool(_) => Ty::Bool,
            Value::Int(_, t) | Value::Uint(_, t) => t.clone(),
            Value::Float(_) => Ty::Float64,
            Value::Complex(..) => Ty::Complex128,
            Value::Str(_) => Ty::String,
            Value::Slice(t, _) | Value::Map(t, _) | Value::Iface(t, _) | Value::Ptr(t, _) | Value::Func(t, _) => {
                t.clone()
            }
            Value::Struct(o, _) => o.ty(),
        }
    }

    pub fn kind(&self) -> Kind {
        match self {
            Value::Invalid => Kind::Invalid,
            v => v.ty().kind(),
        }
    }

    /// `IsNil` for kinds that can be nil.
    pub fn is_nil(&self) -> bool {
        match self {
            Value::Slice(_, s) => s.is_none(),
            Value::Map(_, m) => m.is_none(),
            Value::Iface(_, v) => v.is_none(),
            Value::Ptr(_, o) => o.is_none(),
            Value::Func(_, set) => !set,
            _ => false,
        }
    }

    /// `Elem` of an interface or pointer.
    pub fn elem(&self) -> Value {
        match self {
            Value::Iface(_, Some(v)) => (**v).clone(),
            Value::Ptr(_, Some(o)) => Value::Struct(o.clone(), true),
            _ => Value::Invalid,
        }
    }

    /// `Interface()`: the value as a function argument sees it, without
    /// interface wrapping and not addressable.
    pub fn interface(&self) -> Value {
        match self {
            Value::Iface(_, Some(v)) => v.interface(),
            Value::Struct(o, _) => Value::Struct(o.clone(), false),
            v => v.clone(),
        }
    }

    /// `Len` of a string, slice or map.
    pub fn len(&self) -> Option<usize> {
        match self {
            Value::Str(s) => Some(s.len()),
            Value::Slice(_, s) => Some(s.as_ref().map_or(0, SliceV::len)),
            Value::Map(_, m) => Some(m.as_ref().map_or(0, |m| m.len())),
            _ => None,
        }
    }
}

/// `indirect`: through pointers and interfaces to the value, stopping at
/// a nil one.
pub(super) fn indirect(v: Value) -> (Value, bool) {
    let mut v = v;
    loop {
        match v.kind() {
            Kind::Ptr | Kind::Interface => {
                if v.is_nil() {
                    return (v, true);
                }
                v = v.elem();
            }
            _ => return (v, false),
        }
    }
}

/// `indirectInterface`.
pub(super) fn indirect_interface(v: Value) -> Value {
    match v {
        Value::Iface(_, None) => Value::Invalid,
        Value::Iface(_, Some(inner)) => (*inner).clone(),
        v => v,
    }
}

/// `isTrue`.
pub(super) fn is_true(v: &Value) -> bool {
    match v {
        Value::Invalid => false,
        Value::Bool(b) => *b,
        Value::Int(i, _) => *i != 0,
        Value::Uint(u, _) => *u != 0,
        Value::Float(f) => *f != 0.0,
        Value::Complex(r, i) => *r != 0.0 || *i != 0.0,
        Value::Str(_) | Value::Slice(..) | Value::Map(..) => v.len().unwrap_or(0) > 0,
        Value::Iface(..) | Value::Ptr(..) | Value::Func(..) => !v.is_nil(),
        Value::Struct(..) => true,
    }
}

/// An expr-lang result as the Go value it is in `.Var` (`interface {}`).
pub(super) fn expr_value(v: &crate::expr::Value) -> Value {
    use crate::expr::Value as E;
    let inner = match v {
        E::Nil => return Value::Iface(Ty::Any, None),
        E::Bool(b) => Value::Bool(*b),
        E::Int(i) => Value::int(*i),
        E::Float(f) => Value::Float(*f),
        E::Str(s) => Value::str(s),
        E::List(l) => Value::Slice(
            Ty::slice(Ty::Any),
            Some(SliceV::new(l.iter().map(expr_value).collect())),
        ),
        // maps, times, durations...: as they print
        other => Value::str(&crate::expr::format_value(other)),
    };
    Value::Iface(Ty::Any, Some(Rc::new(inner)))
}
