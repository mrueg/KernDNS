//! Fields and methods of the template data, as reflection finds them on
//! CoreDNS's `*templateData` and miekg/dns's types.

use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use super::Data;
use super::dns::{Body, Edns0, Msg, Question, Rr, ip_string};
use super::value::{Obj, SliceV, Ty, Value, expr_value};

/// The data a template runs with, and the request converted to a Go
/// message on first use.
pub(super) struct Ctx<'d, 'a> {
    pub data: &'d Data<'a>,
    msg: OnceCell<Option<Rc<Msg>>>,
    question: OnceCell<Option<Rc<Question>>>,
}

pub(super) enum Field {
    Found(Value),
    Unexported,
    Missing,
}

/// A method the template data has.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Method {
    Meta,
    MsgString,
    MsgLen,
    MsgIsEdns0,
    HdrString,
    QuestionString,
    RrString,
    RrHeader,
    OptUdpSize,
    OptDo,
    OptCo,
    OptVersion,
    OptExtendedRcode,
    OptZ,
    Edns0String,
    Edns0Option,
    IpString,
    IpTo4,
    IpTo16,
}

impl Method {
    /// The parameter types and the result type.
    pub fn sig(self) -> (Vec<Ty>, Ty) {
        use Method::*;
        match self {
            Meta => (vec![Ty::String], Ty::String),
            MsgString | HdrString | QuestionString | RrString | Edns0String | IpString => (vec![], Ty::String),
            MsgLen | OptExtendedRcode => (vec![], Ty::Int),
            MsgIsEdns0 => (vec![], Ty::ptr(Ty::named("dns.OPT"))),
            RrHeader => (vec![], Ty::ptr(Ty::named("dns.RR_Header"))),
            OptUdpSize | OptZ | Edns0Option => (vec![], Ty::Uint16),
            OptDo | OptCo => (vec![], Ty::Bool),
            OptVersion => (vec![], Ty::Uint8),
            IpTo4 | IpTo16 => (vec![], Ty::NetIp),
        }
    }
}

const DATA_FIELDS: &[&str] = &[
    "Zone", "Name", "Regex", "Match", "Group", "Class", "Type", "Message", "Question", "Remote", "Var", "md",
];
const HDR_FIELDS: &[&str] = &[
    "Id",
    "Response",
    "Opcode",
    "Authoritative",
    "Truncated",
    "RecursionDesired",
    "RecursionAvailable",
    "Zero",
    "AuthenticatedData",
    "CheckingDisabled",
    "Rcode",
];
const MSG_FIELDS: &[&str] = &["MsgHdr", "Compress", "Question", "Answer", "Ns", "Extra"];

/// Whether the struct type has the (possibly promoted) field: a nil
/// pointer to it is an error then, not a missing field.
pub(super) fn has_field(type_name: &str, name: &str) -> bool {
    match type_name {
        "template.templateData" => DATA_FIELDS.contains(&name),
        "dns.Msg" => MSG_FIELDS.contains(&name) || HDR_FIELDS.contains(&name),
        "dns.MsgHdr" => HDR_FIELDS.contains(&name),
        "dns.Question" => matches!(name, "Name" | "Qtype" | "Qclass"),
        "dns.RR_Header" => matches!(name, "Name" | "Rrtype" | "Class" | "Ttl" | "Rdlength"),
        "dns.OPT" => matches!(name, "Hdr" | "Option"),
        t if t.starts_with("dns.EDNS0_") => true,
        _ => name == "Hdr",
    }
}

/// The method `name` of a pointer to (or value of) `ty`.
pub(super) fn find_method(ty: &Ty, name: &str) -> Option<Method> {
    use Method::*;
    if *ty == Ty::NetIp {
        return match name {
            "String" => Some(IpString),
            "To4" => Some(IpTo4),
            "To16" => Some(IpTo16),
            _ => None,
        };
    }
    let Ty::Ptr(e) = ty else { return None };
    let Ty::Struct(t) = &**e else { return None };
    match (&**t, name) {
        ("template.templateData", "Meta") => Some(Meta),
        ("dns.Msg", "String") => Some(MsgString),
        ("dns.Msg", "Len") => Some(MsgLen),
        ("dns.Msg", "IsEdns0") => Some(MsgIsEdns0),
        ("dns.MsgHdr", "String") => Some(HdrString),
        ("dns.Question", "String") => Some(QuestionString),
        ("dns.RR_Header", "String") => Some(HdrString),
        ("dns.RR_Header", "Header") => Some(RrHeader),
        ("template.templateData" | "dns.Msg" | "dns.MsgHdr" | "dns.Question", _) => None,
        (t, "String") if t.starts_with("dns.EDNS0_") => Some(Edns0String),
        (t, "Option") if t.starts_with("dns.EDNS0_") => Some(Edns0Option),
        (t, _) if t.starts_with("dns.EDNS0_") => None,
        (_, "String") => Some(RrString),
        (_, "Header") => Some(RrHeader),
        ("dns.OPT", "UDPSize") => Some(OptUdpSize),
        ("dns.OPT", "Do") => Some(OptDo),
        ("dns.OPT", "Co") => Some(OptCo),
        ("dns.OPT", "Version") => Some(OptVersion),
        ("dns.OPT", "ExtendedRcode") => Some(OptExtendedRcode),
        ("dns.OPT", "Z") => Some(OptZ),
        _ => None,
    }
}

/// Whether `ty` (a value of it, not a pointer) prints with a `String`
/// method.
pub(super) fn is_stringer(ty: &Ty) -> bool {
    match ty {
        Ty::NetIp | Ty::Iface(_) => true,
        Ty::Ptr(_) => find_method(ty, "String").is_some(),
        _ => false,
    }
}

fn u16v(v: u16) -> Value {
    Value::Uint(v.into(), Ty::Uint16)
}

fn u32v(v: u32) -> Value {
    Value::Uint(v.into(), Ty::Uint32)
}

fn rr_value(r: &Rc<Rr>) -> Value {
    Value::Iface(
        Ty::Iface("dns.RR"),
        Some(Rc::new(Value::Ptr(
            Ty::ptr(Ty::named(&r.type_name())),
            Some(Obj::Rr(r.clone())),
        ))),
    )
}

/// A section; empty ones are nil, as miekg unpacks them.
fn rrs(l: &[Rc<Rr>]) -> Value {
    Value::Slice(
        Ty::slice(Ty::Iface("dns.RR")),
        (!l.is_empty()).then(|| SliceV::new(l.iter().map(rr_value).collect())),
    )
}

impl<'d, 'a> Ctx<'d, 'a> {
    pub fn new(data: &'d Data<'a>) -> Self {
        Ctx {
            data,
            msg: OnceCell::new(),
            question: OnceCell::new(),
        }
    }

    /// `.Question`: one pointer, however often it is evaluated.
    fn question(&self) -> Option<Rc<Question>> {
        self.question
            .get_or_init(|| self.data.question.clone().map(Rc::new))
            .clone()
    }

    fn msg(&self) -> Option<Rc<Msg>> {
        self.msg
            .get_or_init(|| self.data.message.map(|m| Rc::new(Msg::from_message(m))))
            .clone()
    }

    /// The fields of a struct in declaration order (for printing).
    pub fn fields(&self, o: &Obj) -> Vec<(&'static str, Value)> {
        let names: Vec<&'static str> = match o {
            Obj::Data => DATA_FIELDS.to_vec(),
            Obj::Msg(_) => MSG_FIELDS.to_vec(),
            Obj::MsgHdr(_) => HDR_FIELDS.to_vec(),
            Obj::Question(_) => vec!["Name", "Qtype", "Qclass"],
            Obj::RrHeader(_) => vec!["Name", "Rrtype", "Class", "Ttl", "Rdlength"],
            Obj::Rr(r) => {
                let mut v = vec!["Hdr"];
                v.extend_from_slice(match &r.body {
                    Body::A(_) => &["A"],
                    Body::Aaaa(_) => &["AAAA"],
                    Body::Name(f, _) => std::slice::from_ref(f),
                    Body::Mx(..) => &["Preference", "Mx"],
                    Body::Txt(_) => &["Txt"],
                    Body::Srv(..) => &["Priority", "Weight", "Port", "Target"],
                    Body::Soa { .. } => &["Ns", "Mbox", "Serial", "Refresh", "Retry", "Expire", "Minttl"],
                    Body::Opt(_) => &["Option"],
                    Body::Other(..) => &[],
                });
                v
            }
            Obj::Edns0(e) => match &**e {
                Edns0::Nsid(_) => vec!["Code", "Nsid"],
                Edns0::Subnet { .. } => vec!["Code", "Family", "SourceNetmask", "SourceScope", "Address"],
                Edns0::Cookie(_) => vec!["Code", "Cookie"],
                Edns0::Padding(_) => vec!["Padding"],
                Edns0::Ede(..) => vec!["InfoCode", "ExtraText"],
                Edns0::Local(..) => vec!["Code", "Data"],
            },
        };
        names
            .into_iter()
            .map(|n| {
                let v = match self.field_value(o, n) {
                    Some(v) => v,
                    None => Value::Invalid,
                };
                (n, v)
            })
            .collect()
    }

    /// `FieldByName`.
    pub fn field(&self, o: &Obj, name: &str) -> Field {
        if matches!(o, Obj::Data) && name == "md" {
            return Field::Unexported;
        }
        match self.field_value(o, name) {
            Some(v) => Field::Found(v),
            None => Field::Missing,
        }
    }

    fn field_value(&self, o: &Obj, name: &str) -> Option<Value> {
        let d = self.data;
        Some(match o {
            Obj::Data => match name {
                "Zone" => Value::str(&d.zone),
                "Name" => Value::str(&d.name),
                "Regex" => Value::str(&d.regex),
                "Match" => Value::strings(&d.matches),
                "Group" => Value::Map(
                    Ty::Map(Rc::new(Ty::String)),
                    Some(Rc::new(
                        d.group.iter().map(|(k, v)| (k.clone(), Value::str(v))).collect(),
                    )),
                ),
                "Class" => Value::str(&d.class),
                "Type" => Value::str(&d.typ),
                "Message" => Value::Ptr(Ty::ptr(Ty::named("dns.Msg")), self.msg().map(Obj::Msg)),
                "Question" => Value::Ptr(Ty::ptr(Ty::named("dns.Question")), self.question().map(Obj::Question)),
                "Remote" => Value::str(&d.remote),
                "Var" => Value::Map(
                    Ty::Map(Rc::new(Ty::Any)),
                    (!d.vars.is_empty()).then(|| {
                        Rc::new(
                            d.vars
                                .iter()
                                .map(|(k, v)| (k.clone(), expr_value(v)))
                                .collect::<BTreeMap<_, _>>(),
                        )
                    }),
                ),
                "md" => Value::Map(
                    Ty::Map(Rc::new(Ty::Func("metadata.Func"))),
                    d.meta.map(|m| {
                        Rc::new(
                            m.keys()
                                .map(|k| (k.clone(), Value::Func(Ty::Func("metadata.Func"), true)))
                                .collect(),
                        )
                    }),
                ),
                _ => return None,
            },
            Obj::Msg(m) => match name {
                "MsgHdr" => Value::Struct(Obj::MsgHdr(m.clone()), true),
                "Compress" => Value::Bool(false),
                "Question" => Value::Slice(
                    Ty::slice(Ty::named("dns.Question")),
                    (!m.question.is_empty()).then(|| {
                        SliceV::new(
                            m.question
                                .iter()
                                .map(|q| Value::Struct(Obj::Question(Rc::new(q.clone())), true))
                                .collect(),
                        )
                    }),
                ),
                "Answer" => rrs(&m.answer),
                "Ns" => rrs(&m.ns),
                "Extra" => rrs(&m.extra),
                n => return self.field_value(&Obj::MsgHdr(m.clone()), n),
            },
            Obj::MsgHdr(m) => {
                let h = &m.hdr;
                match name {
                    "Id" => u16v(h.id),
                    "Response" => Value::Bool(h.response),
                    "Opcode" => Value::int(h.opcode),
                    "Authoritative" => Value::Bool(h.authoritative),
                    "Truncated" => Value::Bool(h.truncated),
                    "RecursionDesired" => Value::Bool(h.recursion_desired),
                    "RecursionAvailable" => Value::Bool(h.recursion_available),
                    "Zero" => Value::Bool(h.zero),
                    "AuthenticatedData" => Value::Bool(h.authenticated_data),
                    "CheckingDisabled" => Value::Bool(h.checking_disabled),
                    "Rcode" => Value::int(h.rcode),
                    _ => return None,
                }
            }
            Obj::Question(q) => match name {
                "Name" => Value::str(&q.name),
                "Qtype" => u16v(q.qtype),
                "Qclass" => u16v(q.qclass),
                _ => return None,
            },
            Obj::RrHeader(r) => match name {
                "Name" => Value::str(&r.name),
                "Rrtype" => u16v(r.rrtype),
                "Class" => u16v(r.class),
                "Ttl" => u32v(r.ttl),
                "Rdlength" => u16v(r.rdlength),
                _ => return None,
            },
            Obj::Rr(r) => {
                if name == "Hdr" {
                    return Some(Value::Struct(Obj::RrHeader(r.clone()), true));
                }
                match (&r.body, name) {
                    (Body::A(ip), "A") | (Body::Aaaa(ip), "AAAA") => Value::bytes(Ty::NetIp, ip),
                    (Body::Name(f, t), n) if *f == n => Value::str(t),
                    (Body::Mx(p, _), "Preference") => u16v(*p),
                    (Body::Mx(_, m), "Mx") => Value::str(m),
                    (Body::Txt(t), "Txt") => Value::strings(t),
                    (Body::Srv(p, ..), "Priority") => u16v(*p),
                    (Body::Srv(_, w, ..), "Weight") => u16v(*w),
                    (Body::Srv(_, _, p, _), "Port") => u16v(*p),
                    (Body::Srv(.., t), "Target") => Value::str(t),
                    (Body::Soa { ns, .. }, "Ns") => Value::str(ns),
                    (Body::Soa { mbox, .. }, "Mbox") => Value::str(mbox),
                    (Body::Soa { serial, .. }, "Serial") => u32v(*serial),
                    (Body::Soa { refresh, .. }, "Refresh") => u32v(*refresh),
                    (Body::Soa { retry, .. }, "Retry") => u32v(*retry),
                    (Body::Soa { expire, .. }, "Expire") => u32v(*expire),
                    (Body::Soa { minttl, .. }, "Minttl") => u32v(*minttl),
                    (Body::Opt(opts), "Option") => Value::Slice(
                        Ty::slice(Ty::Iface("dns.EDNS0")),
                        Some(SliceV::new(
                            opts.iter()
                                .map(|o| {
                                    Value::Iface(
                                        Ty::Iface("dns.EDNS0"),
                                        Some(Rc::new(Value::Ptr(
                                            Ty::ptr(Ty::named(o.type_name())),
                                            Some(Obj::Edns0(o.clone())),
                                        ))),
                                    )
                                })
                                .collect(),
                        )),
                    ),
                    _ => return None,
                }
            }
            Obj::Edns0(e) => match (&**e, name) {
                (Edns0::Ede(..), "InfoCode") => u16v(e.code()),
                (Edns0::Padding(_), "Code") => return None,
                // miekg sets Code only for EDNS0_LOCAL when unpacking
                (Edns0::Local(c, _), "Code") => u16v(*c),
                (_, "Code") => u16v(0),
                (Edns0::Nsid(h), "Nsid") | (Edns0::Cookie(h), "Cookie") => Value::str(h),
                (Edns0::Subnet { family, .. }, "Family") => u16v(*family),
                (Edns0::Subnet { source_netmask, .. }, "SourceNetmask") => {
                    Value::Uint((*source_netmask).into(), Ty::Uint8)
                }
                (Edns0::Subnet { source_scope, .. }, "SourceScope") => Value::Uint((*source_scope).into(), Ty::Uint8),
                (Edns0::Subnet { address, .. }, "Address") => {
                    if address.is_empty() {
                        Value::Slice(Ty::NetIp, None)
                    } else {
                        Value::bytes(Ty::NetIp, address)
                    }
                }
                (Edns0::Padding(b), "Padding") | (Edns0::Local(_, b), "Data") => Value::bytes(Ty::slice(Ty::Uint8), b),
                (Edns0::Ede(_, t), "ExtraText") => Value::str(t),
                _ => return None,
            },
        })
    }

    /// Call a method on a pointer (`recv` may be a nil pointer) or a
    /// `net.IP`. Errors are the panics Go turns into errors.
    pub fn call(&self, m: Method, recv: &Value, args: &[Value]) -> Result<Value, String> {
        use Method::*;
        const NIL: &str = "runtime error: invalid memory address or nil pointer dereference";
        if let Value::Slice(_, s) = recv {
            let ip: Vec<u8> = s
                .iter()
                .flat_map(|s| s.iter())
                .map(|v| match v {
                    Value::Uint(u, _) => *u as u8,
                    _ => 0,
                })
                .collect();
            return Ok(match m {
                IpString => Value::str(&ip_string(&ip)),
                IpTo4 => {
                    let v4 = if ip.len() == 4 {
                        Some(ip.clone())
                    } else if ip.len() == 16 && ip[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] {
                        Some(ip[12..].to_vec())
                    } else {
                        None
                    };
                    match v4 {
                        Some(b) => Value::bytes(Ty::NetIp, &b),
                        None => Value::Slice(Ty::NetIp, None),
                    }
                }
                _ => match ip.len() {
                    16 => Value::bytes(Ty::NetIp, &ip),
                    4 => {
                        let mut v = vec![0u8; 10];
                        v.extend_from_slice(&[0xff, 0xff]);
                        v.extend_from_slice(&ip);
                        Value::bytes(Ty::NetIp, &v)
                    }
                    _ => Value::Slice(Ty::NetIp, None),
                },
            });
        }
        let Value::Ptr(_, obj) = recv else {
            return Err(NIL.into());
        };
        let Some(obj) = obj else {
            return match m {
                MsgString | HdrString if !matches!(recv.ty().elem(), Ty::Struct(ref n) if &**n == "dns.RR_Header") => {
                    Ok(Value::str("<nil> MsgHdr"))
                }
                _ => Err(NIL.into()),
            };
        };
        Ok(match (m, obj) {
            (Meta, _) => {
                let key = match args.first() {
                    Some(Value::Str(s)) => s.to_string(),
                    _ => String::new(),
                };
                Value::str(&self.data.meta.and_then(|md| md.get(&key)).cloned().unwrap_or_default())
            }
            (MsgString, Obj::Msg(m)) => Value::str(&m.go_string()),
            (MsgLen, Obj::Msg(m)) => Value::int(msg_len(m)),
            (MsgIsEdns0, Obj::Msg(m)) => Value::Ptr(Ty::ptr(Ty::named("dns.OPT")), m.is_edns0().map(Obj::Rr)),
            (HdrString, Obj::MsgHdr(m)) => Value::str(&m.hdr.go_string()),
            (HdrString, Obj::RrHeader(r)) => Value::str(&r.header_string()),
            (QuestionString, Obj::Question(q)) => Value::str(&q.go_string()),
            (RrString, Obj::Rr(r)) => Value::str(&r.go_string()),
            (RrHeader, Obj::Rr(r) | Obj::RrHeader(r)) => {
                Value::Ptr(Ty::ptr(Ty::named("dns.RR_Header")), Some(Obj::RrHeader(r.clone())))
            }
            (OptUdpSize, Obj::Rr(r)) => u16v(r.udp_size()),
            (OptDo, Obj::Rr(r)) => Value::Bool(r.do_bit()),
            (OptCo, Obj::Rr(r)) => Value::Bool(r.co_bit()),
            (OptVersion, Obj::Rr(r)) => Value::Uint(r.version().into(), Ty::Uint8),
            (OptExtendedRcode, Obj::Rr(r)) => Value::int(r.extended_rcode()),
            (OptZ, Obj::Rr(r)) => u16v(r.z()),
            (Edns0String, Obj::Edns0(e)) => Value::str(&e.go_string()),
            (Edns0Option, Obj::Edns0(e)) => u16v(e.code()),
            _ => return Err(NIL.into()),
        })
    }

    /// `String()` of a value that has one (see [`is_stringer`]).
    pub fn stringer(&self, v: &Value) -> Option<String> {
        match v {
            Value::Ptr(t, _) | Value::Slice(t @ Ty::NetIp, _) => {
                let m = find_method(t, "String")?;
                Some(match self.call(m, v, &[]) {
                    Ok(Value::Str(s)) => s.to_string(),
                    // fmt prints a nil pointer whose String panics as <nil>
                    _ => "<nil>".into(),
                })
            }
            _ => None,
        }
    }
}

/// `(*dns.Msg).Len()`: the uncompressed wire length.
fn msg_len(m: &Msg) -> i64 {
    let mut l = 12;
    for q in &m.question {
        l += if q.name == "." { 1 } else { q.name.len() as i64 + 1 } + 4;
    }
    for r in m.answer.iter().chain(&m.ns).chain(&m.extra) {
        l += r.go_len();
    }
    l
}
