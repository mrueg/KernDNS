//! expr-lang's type checker (`checker/checker.go`) over CoreDNS's
//! environment; it lowers the checked tree to the evaluator's [`Expr`].

use regex::Regex;

use super::Scope;
use super::eval::{EnvFn, Expr, PredKind};
use super::parse::{BUILTINS, Node, builtin};
use super::types::{Check, Kind, Ty, Type};
use super::value::Value;

type R = Result<(Type, Expr), String>;

struct PredScope {
    collection: Type,
    vars: Vec<(&'static str, Type)>,
}

pub(super) struct Checker<'s> {
    scope: &'s Scope,
    locals: Vec<(String, Type, usize)>,
    preds: Vec<PredScope>,
    pub(super) slots: usize,
    depth: usize,
}

fn env_fn(name: &str) -> Option<EnvFn> {
    Some(match name {
        "type" => EnvFn::Type,
        "name" => EnvFn::Name,
        "class" => EnvFn::Class,
        "proto" => EnvFn::Proto,
        "size" => EnvFn::Size,
        "client_ip" => EnvFn::ClientIp,
        "port" => EnvFn::Port,
        "id" => EnvFn::Id,
        "opcode" => EnvFn::Opcode,
        "do" => EnvFn::Do,
        "bufsize" => EnvFn::Bufsize,
        "server_ip" => EnvFn::ServerIp,
        "server_port" => EnvFn::ServerPort,
        "incidr" => EnvFn::Incidr,
        "metadata" => EnvFn::Metadata,
        _ => return None,
    })
}

/// The Go signature of an environment function: parameters, result.
fn env_sig(f: EnvFn) -> (Vec<Ty>, Ty) {
    match f {
        EnvFn::Type
        | EnvFn::Name
        | EnvFn::Class
        | EnvFn::Proto
        | EnvFn::ClientIp
        | EnvFn::Port
        | EnvFn::ServerIp
        | EnvFn::ServerPort => (vec![], Ty::Str),
        EnvFn::Size | EnvFn::Id | EnvFn::Opcode | EnvFn::Bufsize => (vec![], Ty::Int),
        EnvFn::Do => (vec![], Ty::Bool),
        EnvFn::Incidr => (vec![Ty::Str, Ty::Str], Ty::Bool),
        EnvFn::Metadata => (vec![Ty::Str], Ty::Str),
        EnvFn::Group => (vec![Ty::Any], Ty::Str),
    }
}

/// The methods of the Go types expressions can hold: parameters, result.
pub(super) fn method_sig(recv: &Ty, name: &str) -> Option<(Vec<Ty>, Ty)> {
    use Ty::*;
    Some(match (recv, name) {
        (Time, "Add") => (vec![Duration], Time),
        (Time, "AddDate") => (vec![Int, Int, Int], Time),
        (Time, "After" | "Before" | "Equal") => (vec![Time], Bool),
        (Time, "Compare") => (vec![Time], Int),
        (Time, "Day" | "Hour" | "Minute" | "Second" | "Nanosecond" | "Year" | "YearDay" | "ISOWeek") => (vec![], Int),
        (Time, "Format") => (vec![Str], Str),
        (Time, "In") => (vec![Location], Time),
        (Time, "IsDST" | "IsZero") => (vec![], Bool),
        (Time, "Local" | "UTC") => (vec![], Time),
        (Time, "Location") => (vec![], Location),
        (Time, "Month") => (vec![], Month),
        (Time, "Round" | "Truncate") => (vec![Duration], Time),
        (Time, "String" | "Zone") => (vec![], Str),
        (Time, "Sub") => (vec![Time], Duration),
        (Time, "Unix" | "UnixMicro" | "UnixMilli" | "UnixNano") => (vec![], Int64),
        (Time, "Weekday") => (vec![], Weekday),
        (Duration, "Abs") => (vec![], Duration),
        (Duration, "Hours" | "Minutes" | "Seconds") => (vec![], Float),
        (Duration, "Microseconds" | "Milliseconds" | "Nanoseconds") => (vec![], Int64),
        (Duration, "Round" | "Truncate") => (vec![Duration], Duration),
        (Duration | Month | Weekday | Location, "String") => (vec![], Str),
        _ => return None,
    })
}

/// Whether the Go type has (exported) methods expr-lang would find, so a
/// field-style access to an unknown one is "no method"/"no field".
fn has_methods(t: &Ty) -> bool {
    matches!(t, Ty::Time | Ty::Duration | Ty::Month | Ty::Weekday | Ty::Location)
}

/// Methods of those types KernDNS doesn't implement (rejected rather than
/// reported as missing).
fn unsupported_method(t: &Ty, name: &str) -> bool {
    match t {
        Ty::Time => matches!(
            name,
            "AppendBinary"
                | "AppendFormat"
                | "AppendText"
                | "Clock"
                | "Date"
                | "GoString"
                | "GobEncode"
                | "MarshalBinary"
                | "MarshalJSON"
                | "MarshalText"
                | "ZoneBounds"
        ),
        _ => false,
    }
}

fn unsupported(what: &str) -> String {
    format!("{what} is not supported by KernDNS's expression evaluator")
}

fn mismatch(op: &str, l: &Type, r: &Type) -> String {
    format!("invalid operation: {op} (mismatched types {l} and {r})")
}

impl<'s> Checker<'s> {
    pub(super) fn new(scope: &'s Scope) -> Checker<'s> {
        Checker {
            scope,
            locals: Vec::new(),
            preds: Vec::new(),
            slots: 0,
            depth: 0,
        }
    }

    fn env_has(&self, name: &str) -> bool {
        env_fn(name).is_some()
            || (self.scope.group && name == "group")
            || self.scope.vars.iter().any(|(n, _)| n == name)
    }

    pub(super) fn check(&mut self, n: &Node) -> R {
        // long operator chains nest without nesting in the parser
        self.depth += 1;
        if self.depth > super::parse::MAX_DEPTH {
            return Err(format!(
                "expression nested deeper than {} levels",
                super::parse::MAX_DEPTH
            ));
        }
        let r = super::parse::grow(|| self.check_node(n));
        self.depth -= 1;
        r
    }

    fn check_node(&mut self, n: &Node) -> R {
        Ok(match n {
            Node::Nil => (Type::nil(), Expr::Lit(Value::Nil)),
            Node::Bool(b) => (Type::of(Ty::Bool), Expr::Lit(Value::Bool(*b))),
            Node::Int(i) => (Type::of(Ty::Int), Expr::Lit(Value::Int(*i))),
            Node::Float(f) => (Type::of(Ty::Float), Expr::Lit(Value::Float(*f))),
            Node::Str(s) => (Type::of(Ty::Str), Expr::Lit(Value::Str(s.clone()))),
            Node::Bytes(b) => (
                Type::of(Ty::Slice(Box::new(Ty::Uint8))),
                Expr::Lit(Value::Bytes(b.clone())),
            ),
            Node::Ident(name) => return self.ident(name),
            Node::Unary(op, x) => return self.unary(op, x),
            Node::Binary(op, l, r) => return self.binary(op, l, r),
            Node::Chain(x) => {
                let (t, e) = self.check(x)?;
                (t, Expr::Chain(Box::new(e)))
            }
            Node::Member {
                node, prop, optional, ..
            } => return self.member(node, prop, *optional),
            Node::Slice { node, from, to } => return self.slice(node, from.as_deref(), to.as_deref()),
            Node::Call { callee, args } => return self.call(callee, args),
            Node::Builtin { name, args } => return self.builtin(name, args),
            Node::Predicate(_) => return Err("unexpected predicate".into()),
            Node::Pointer(name) => return self.pointer(name),
            Node::Let { name, value, body } => {
                if self.env_has(name) {
                    return Err(format!("cannot redeclare {name}"));
                }
                if builtin(name).is_some() {
                    return Err(format!("cannot redeclare builtin {name}"));
                }
                if self.locals.iter().any(|(n, _, _)| n == name) {
                    return Err(format!("cannot redeclare variable {name}"));
                }
                let (vt, ve) = self.check(value)?;
                let slot = self.slots;
                self.slots += 1;
                self.locals.push((name.clone(), vt, slot));
                let body = self.check(body);
                self.locals.pop();
                let (bt, be) = body?;
                (bt, Expr::Let(slot, Box::new(ve), Box::new(be)))
            }
            Node::Seq(nodes) => {
                let mut last = Type::unknown();
                let mut es = Vec::with_capacity(nodes.len());
                for n in nodes {
                    let (t, e) = self.check(n)?;
                    last = t;
                    es.push(e);
                }
                (last, Expr::Seq(es))
            }
            Node::Cond { cond, a, b } => {
                let (c, ce) = self.check(cond)?;
                let c = c.deref();
                if !c.is_bool() && !c.is_unknown() {
                    return Err(format!("non-bool expression (type {c}) used as condition"));
                }
                let (t1, ae) = self.check(a)?;
                let (t2, be) = self.check(b)?;
                let e = Expr::Cond(Box::new(ce), Box::new(ae), Box::new(be));
                let t = if t1.nil && !t2.nil {
                    t2
                } else if !t1.nil && t2.nil {
                    t1
                } else if t1.nil && t2.nil {
                    Type::nil()
                } else if t1.assignable_to(&t2) {
                    if t1.is_array() && t2.is_array() {
                        let (e1, e2) = (t1.elem(), t2.elem());
                        if !e1.assignable_to(&e2) || !e2.assignable_to(&e1) {
                            return Ok((Type::of(Ty::any_slice()), e));
                        }
                    }
                    t1
                } else {
                    Type::unknown()
                };
                (t, e)
            }
            Node::Array(nodes) => {
                let mut prev: Option<Type> = None;
                let mut same = true;
                let mut es = Vec::with_capacity(nodes.len());
                for n in nodes {
                    let (t, e) = self.check(n)?;
                    if let Some(p) = &prev
                        && p.kind() != t.kind()
                    {
                        same = false;
                    }
                    prev = Some(t);
                    es.push(e);
                }
                let t = if same {
                    Type::array_of(prev.unwrap_or_default())
                } else {
                    Type::of(Ty::any_slice())
                };
                (t, Expr::Array(es))
            }
            Node::Map(pairs) => {
                let mut es = Vec::with_capacity(pairs.len());
                for (k, v) in pairs {
                    let (_, ke) = self.check(k)?;
                    let (_, ve) = self.check(v)?;
                    es.push((ke, ve));
                }
                (Type::of(Ty::str_any_map()), Expr::Map(es))
            }
        })
    }

    fn ident(&mut self, name: &str) -> R {
        if let Some((_, t, slot)) = self.locals.iter().rev().find(|(n, _, _)| n == name) {
            return Ok((t.clone(), Expr::Local(*slot)));
        }
        if name == "$env" {
            return Err(unsupported("$env"));
        }
        if let Some(i) = self.scope.vars.iter().position(|(n, _)| n == name) {
            return Ok((self.scope.vars[i].1.clone(), Expr::Var(i)));
        }
        if env_fn(name).is_some() || (self.scope.group && name == "group") || BUILTINS.contains(&name) {
            return Err(unsupported(&format!("using the function {name} without calling it")));
        }
        Err(format!("unknown name {name}"))
    }

    fn unary(&mut self, op: &str, x: &Node) -> R {
        let (t, e) = self.check(x)?;
        let t = t.deref();
        match op {
            "!" | "not" => {
                if t.is_bool() || t.is_unknown() {
                    return Ok((Type::of(Ty::Bool), Expr::Not(Box::new(e))));
                }
            }
            _ => {
                if t.is_number() || t.is_unknown() {
                    let t = if t.is_number() { t } else { Type::unknown() };
                    return Ok((t, if op == "-" { Expr::Neg(Box::new(e)) } else { e }));
                }
            }
        }
        Err(format!("invalid operation: {op} (mismatched type {t})"))
    }

    fn binary(&mut self, op: &'static str, ln: &Node, rn: &Node) -> R {
        let (l, le) = self.check(ln)?;
        let (r, re) = self.check(rn)?;
        let (l, r) = (l.deref(), r.deref());
        let bin = |op: &'static str, le: Expr, re: Expr| Expr::Bin(op, Box::new(le), Box::new(re));
        let bool_t = Type::of(Ty::Bool);
        use Check::*;
        let t = match op {
            "==" | "!=" => {
                if l.comparable_to(&r) {
                    let eq = bin("==", le, re);
                    return Ok((bool_t, if op == "!=" { Expr::Not(Box::new(eq)) } else { eq }));
                }
                None
            }
            "or" | "||" | "and" | "&&" => {
                if (l.is_bool() && r.is_bool()) || l.maybe_compatible(&r, &[Bool]) {
                    let e = if op == "or" || op == "||" {
                        Expr::Or(Box::new(le), Box::new(re))
                    } else {
                        Expr::And(Box::new(le), Box::new(re))
                    };
                    return Ok((bool_t, e));
                }
                None
            }
            "<" | ">" | ">=" | "<=" => ((l.is_number() && r.is_number())
                || (l.is_string() && r.is_string())
                || (l.is_time() && r.is_time())
                || (l.is_duration() && r.is_duration())
                || l.maybe_compatible(&r, &[Number, Str, Time, Duration]))
            .then_some(bool_t),
            "-" => {
                if l.is_number() && r.is_number() {
                    Some(l.promote_numeric(&r))
                } else if l.is_time() && r.is_time() {
                    Some(Type::of(Ty::Duration))
                } else if l.is_time() && r.is_duration() {
                    Some(Type::of(Ty::Time))
                } else if l.is_duration() && r.is_duration() {
                    Some(Type::of(Ty::Duration))
                } else if l.maybe_compatible(&r, &[Number, Time, Duration]) {
                    Some(Type::unknown())
                } else {
                    None
                }
            }
            "*" => {
                if l.is_number() && r.is_number() {
                    Some(l.promote_numeric(&r))
                } else if (l.is_number() && r.is_duration())
                    || (l.is_duration() && r.is_number())
                    || (l.is_duration() && r.is_duration())
                {
                    Some(Type::of(Ty::Duration))
                } else if l.maybe_compatible(&r, &[Number, Duration]) {
                    Some(Type::unknown())
                } else {
                    None
                }
            }
            "/" | "**" | "^" => {
                ((l.is_number() && r.is_number()) || l.maybe_compatible(&r, &[Number])).then(|| Type::of(Ty::Float))
            }
            "%" => {
                ((l.is_integer() && r.is_integer()) || l.maybe_compatible(&r, &[Integer])).then(|| Type::of(Ty::Int))
            }
            "+" => {
                if l.is_number() && r.is_number() {
                    Some(l.promote_numeric(&r))
                } else if l.is_string() && r.is_string() {
                    Some(Type::of(Ty::Str))
                } else if (l.is_time() && r.is_duration()) || (l.is_duration() && r.is_time()) {
                    Some(Type::of(Ty::Time))
                } else if l.is_duration() && r.is_duration() {
                    Some(Type::of(Ty::Duration))
                } else if l.maybe_compatible(&r, &[Number, Str, Time, Duration]) {
                    Some(Type::unknown())
                } else {
                    None
                }
            }
            "in" => {
                if (l.is_string() || l.is_unknown()) && r.is_struct() {
                    Some(bool_t)
                } else if r.is_map() {
                    let key = r.key();
                    if !l.is_unknown() && !l.assignable_to(&key) {
                        return Err(format!("cannot use {l} as type {key} in map key"));
                    }
                    Some(bool_t)
                } else if r.is_array() {
                    let elem = r.elem();
                    if !l.comparable_to(&elem) {
                        return Err(format!("cannot use {l} as type {elem} in array"));
                    }
                    Some(bool_t)
                } else if (l.is_unknown() && r.is_any_of(&[Str, Array, Map])) || r.is_unknown() {
                    Some(bool_t)
                } else {
                    None
                }
            }
            "matches" => {
                let rx = match rn {
                    Node::Str(pat) => Some(Regex::new(pat).map_err(|e| regexp_error(&e))?),
                    _ => None,
                };
                if ((l.is_string() || l.is_bytes()) && r.is_string()) || l.maybe_compatible(&r, &[Str]) {
                    return Ok((
                        bool_t,
                        match rx {
                            Some(rx) => Expr::MatchRe(Box::new(le), rx),
                            None => bin("matches", le, re),
                        },
                    ));
                }
                None
            }
            "contains" | "startsWith" | "endsWith" => {
                ((l.is_string() && r.is_string()) || l.maybe_compatible(&r, &[Str])).then_some(bool_t)
            }
            ".." => ((l.is_integer() && r.is_integer()) || l.maybe_compatible(&r, &[Integer]))
                .then(|| Type::array_of(Type::of(Ty::Int))),
            "??" => {
                let t = if l.nil && !r.nil {
                    r
                } else if !l.nil && r.nil {
                    l
                } else if l.nil && r.nil {
                    Type::nil()
                } else if r.assignable_to(&l) {
                    l
                } else {
                    Type::unknown()
                };
                return Ok((t, Expr::Coalesce(Box::new(le), Box::new(re))));
            }
            _ => return Err(format!("unknown operator ({op})")),
        };
        match t {
            Some(t) => {
                let op = if op == "^" { "**" } else { op };
                Ok((t, bin(op, le, re)))
            }
            None => Err(mismatch(op, &l, &r)),
        }
    }

    fn member(&mut self, node: &Node, prop: &Node, optional: bool) -> R {
        if matches!(node, Node::Ident(n) if n == "$env") {
            // `$env.name`: the environment's `name`, without the builtins
            let Node::Str(name) = prop else {
                return Err(unsupported("$env with a computed key"));
            };
            if let Some(i) = self.scope.vars.iter().position(|(n, _)| n == name) {
                return Ok((self.scope.vars[i].1.clone(), Expr::Var(i)));
            }
            if env_fn(name).is_some() || (self.scope.group && name == "group") {
                return Err(unsupported(&format!("using the function {name} without calling it")));
            }
            if optional {
                return Ok((Type::unknown(), Expr::Lit(Value::Nil)));
            }
            return Err(format!("unknown name {name}"));
        }
        let (base, be) = self.check(node)?;
        let (pt, pe) = self.check(prop)?;
        let e = Expr::Fetch {
            base: Box::new(be),
            prop: Box::new(pe),
            optional,
        };
        if base.is_unknown() {
            return Ok((Type::unknown(), e));
        }
        let name = match prop {
            Node::Str(s) => Some(s.as_str()),
            _ => None,
        };
        if let Some(name) = name {
            if base.nil {
                return Err(format!("type nil has no field {name}"));
            }
            if let Some(t) = &base.ty
                && (method_sig(t, name).is_some() || unsupported_method(t, name))
            {
                return Err(unsupported(&format!("the method value {t}.{name} (call it)")));
            }
        }
        let base = base.deref();
        match base.kind() {
            Some(Kind::Map) => {
                let key = base.key();
                let mut p = pt.clone();
                if !p.assignable_to(&key) && p.deref().assignable_to(&key) {
                    p = p.deref();
                }
                if !p.assignable_to(&key) && !p.is_unknown() {
                    return Err(format!("cannot use {pt} to get an element from {base}"));
                }
                return Ok((base.elem(), e));
            }
            Some(Kind::Slice) => {
                let p = pt.deref();
                if !p.is_integer() && !p.is_unknown() {
                    return Err(format!(
                        "array elements can only be selected using an integer (got {p})"
                    ));
                }
                return Ok((base.elem(), e));
            }
            _ => {}
        }
        Err(match name {
            Some(name) => format!("type {base} has no field {name}"),
            None => format!("type {base}[{pt}] is undefined"),
        })
    }

    fn slice(&mut self, node: &Node, from: Option<&Node>, to: Option<&Node>) -> R {
        let (t, e) = self.check(node)?;
        let mut idx = |n: Option<&Node>| -> Result<Option<Box<Expr>>, String> {
            let Some(n) = n else { return Ok(None) };
            let (it, ie) = self.check(n)?;
            let it = it.deref();
            if !t.is_unknown() && !it.is_integer() && !it.is_unknown() {
                return Err(format!("non-integer slice index {it}"));
            }
            Ok(Some(Box::new(ie)))
        };
        if !t.is_unknown() && !matches!(t.kind(), Some(Kind::String | Kind::Slice)) {
            return Err(format!("cannot slice {t}"));
        }
        let from = idx(from)?;
        let to = idx(to)?;
        let rt = if t.is_unknown() { Type::unknown() } else { t };
        Ok((
            rt,
            Expr::Slice {
                base: Box::new(e),
                from,
                to,
            },
        ))
    }

    fn args(&mut self, args: &[Node]) -> Result<(Vec<Type>, Vec<Expr>), String> {
        let mut ts = Vec::with_capacity(args.len());
        let mut es = Vec::with_capacity(args.len());
        for a in args {
            let (t, e) = self.check(a)?;
            ts.push(t);
            es.push(e);
        }
        Ok((ts, es))
    }

    fn call(&mut self, callee: &Node, args: &[Node]) -> R {
        match callee {
            Node::Ident(name) => {
                let named_value = self
                    .locals
                    .iter()
                    .rev()
                    .find(|(n, _, _)| n == name)
                    .map(|(_, t, _)| t.clone())
                    .or_else(|| self.scope.vars.iter().find(|(n, _)| n == name).map(|(_, t)| t.clone()));
                if let Some(t) = named_value {
                    let (callee_t, ce) = self.ident(name)?;
                    let (_, es) = self.args(args)?;
                    if callee_t.is_unknown() {
                        return Ok((Type::unknown(), Expr::CallValue(Box::new(ce), es)));
                    }
                    if t.nil {
                        return Err(format!("{name} is nil; cannot call nil as function"));
                    }
                    return Err(format!("{t} is not callable"));
                }
                if name == "$env" {
                    return Err("map[string]interface {} is not callable".into());
                }
                let f = if self.scope.group && name == "group" {
                    EnvFn::Group
                } else {
                    env_fn(name).ok_or_else(|| format!("unknown name {name}"))?
                };
                let (params, ret) = env_sig(f);
                let (ts, es) = self.args(args)?;
                let t = check_arguments(name, &params, false, &ret, &ts)?;
                Ok((t, Expr::Env(f, es)))
            }
            Node::Member {
                node, prop, optional, ..
            } => {
                let Node::Str(name) = &**prop else {
                    return Err("expected name".into());
                };
                if matches!(&**node, Node::Ident(n) if n == "$env") {
                    if self.env_has(name) {
                        return self.call(&Node::Ident(name.clone()), args);
                    }
                    if *optional {
                        let (_, es) = self.args(args)?;
                        return Ok((Type::unknown(), Expr::CallValue(Box::new(Expr::Lit(Value::Nil)), es)));
                    }
                    return Err(format!("unknown name {name}"));
                }
                let (recv, re) = self.check(node)?;
                let (ts, es) = self.args(args)?;
                let e = Expr::Method {
                    recv: Box::new(re),
                    name: name.clone(),
                    args: es,
                    optional: *optional,
                };
                if recv.is_unknown() {
                    return Ok((Type::unknown(), e));
                }
                if recv.nil {
                    return Err(format!("type nil has no field {name}"));
                }
                if let Some(t) = &recv.ty {
                    if let Some((params, ret)) = method_sig(t, name) {
                        let rt = check_arguments(name, &params, false, &ret, &ts)?;
                        return Ok((rt, e));
                    }
                    if unsupported_method(t, name) {
                        return Err(unsupported(&format!("the method {t}.{name}")));
                    }
                }
                let base = recv.deref();
                match base.kind() {
                    Some(Kind::Map) => {
                        if !Type::of(Ty::Str).assignable_to(&base.key()) {
                            return Err(format!("cannot use string to get an element from {base}"));
                        }
                        // the element is an interface value: calling it
                        // type checks, and fails when run
                        let elem = base.elem();
                        if elem.is_unknown() {
                            return Ok((Type::unknown(), e));
                        }
                        Err(format!("{elem} is not callable"))
                    }
                    Some(Kind::Slice) => {
                        Err("array elements can only be selected using an integer (got string)".into())
                    }
                    _ if base.ty.as_ref().is_some_and(has_methods) || base.is_struct() => {
                        Err(format!("type {base} has no method {name}"))
                    }
                    _ => Err(format!("type {base} has no method {name}")),
                }
            }
            _ => Err("expected a function".into()),
        }
    }

    fn pointer(&mut self, name: &str) -> R {
        let Some(scope) = self.preds.last() else {
            return Err("cannot use pointer accessor outside predicate".into());
        };
        if name.is_empty() {
            if scope.collection.is_unknown() {
                return Ok((Type::unknown(), Expr::Pointer));
            }
            if scope.collection.is_array() {
                return Ok((scope.collection.elem(), Expr::Pointer));
            }
            return Err(format!("cannot use {} as array", scope.collection));
        }
        for (n, t) in &scope.vars {
            if *n == name {
                let e = if name == "index" {
                    Expr::PointerIndex
                } else {
                    Expr::PointerAcc
                };
                return Ok((t.clone(), e));
            }
        }
        Err(format!("unknown pointer #{name}"))
    }

    /// A predicate's body in a scope over `collection`.
    fn predicate(&mut self, n: &Node, collection: &Type, vars: Vec<(&'static str, Type)>) -> R {
        let Node::Predicate(body) = n else {
            return Err("expected a predicate".into());
        };
        self.preds.push(PredScope {
            collection: collection.clone(),
            vars,
        });
        let r = self.check(body);
        self.preds.pop();
        r
    }

    fn builtin(&mut self, name: &'static str, args: &[Node]) -> R {
        if let Some(kind) = PredKind::of(name) {
            return self.predicate_builtin(name, kind, args);
        }
        if name == "get" {
            if args.len() != 2 {
                return Err(format!("invalid number of arguments (expected 2, got {})", args.len()));
            }
            let (base, be) = self.check(&args[0])?;
            let (prop, pe) = self.check(&args[1])?;
            let prop = prop.deref();
            let e = Expr::Builtin("get", vec![be, pe]);
            if base.is_unknown() {
                return Ok((Type::unknown(), e));
            }
            return match base.kind() {
                Some(Kind::Slice) => {
                    if !prop.is_integer() && !prop.is_unknown() {
                        return Err(format!("non-integer slice index {prop}"));
                    }
                    Ok((base.elem(), e))
                }
                Some(Kind::Map) => {
                    if !prop.assignable_to(&base.key()) && !prop.is_unknown() {
                        return Err(format!("cannot use {prop} to get an element from {base}"));
                    }
                    Ok((base.elem(), e))
                }
                _ => Err(format!("type {base} does not support indexing")),
            };
        }
        let (ts, es) = self.args(args)?;
        let t = check_builtin(name, &ts)?;
        Ok((t, Expr::Builtin(name, es)))
    }

    fn predicate_builtin(&mut self, name: &'static str, kind: PredKind, args: &[Node]) -> R {
        let (coll, ce) = self.check(&args[0])?;
        let coll = coll.deref();
        if !coll.is_array() && !coll.is_unknown() {
            return Err(format!("builtin {name} takes only array (got {coll})"));
        }
        let int = Type::of(Ty::Int);
        let vars = match kind {
            PredKind::Map => vec![("index", int.clone())],
            PredKind::Reduce => vec![("index", int.clone()), ("acc", Type::unknown())],
            _ => vec![],
        };
        let mut body: Option<(Type, Expr)> = None;
        if let Some(p) = args.get(1) {
            body = Some(self.predicate(p, &coll, vars)?);
        }
        let mut extra = None;
        if let Some(x) = args.get(2) {
            let (xt, xe) = self.check(x)?;
            if kind == PredKind::SortBy && !xt.is_string() && !xt.is_unknown() {
                return Err(format!("sortBy order argument must be a string (got {xt})"));
            }
            extra = Some(Box::new(xe));
        }
        let bt = body.as_ref().map(|(t, _)| t.clone());
        if bt.as_ref().is_some_and(|t| t.nil) {
            return Err(if kind == PredKind::Reduce {
                "predicate should has two input and one output param".into()
            } else {
                "predicate should has one input and one output param".into()
            });
        }
        let want_bool = |bt: &Option<Type>| -> Result<(), String> {
            match bt {
                Some(t) if !t.is_bool() && !t.is_unknown() => Err(format!("predicate should return boolean (got {t})")),
                _ => Ok(()),
            }
        };
        // the predicate's result as a Go type (`Out(0)`): unknown is `interface {}`
        let out = |t: &Type| -> Type {
            match t.reflect() {
                Some(r) => Type::of(r),
                None => Type::unknown(),
            }
        };
        let t = match kind {
            PredKind::All | PredKind::None | PredKind::Any | PredKind::One => {
                want_bool(&bt)?;
                Type::of(Ty::Bool)
            }
            PredKind::Filter => {
                want_bool(&bt)?;
                if coll.is_unknown() {
                    Type::of(Ty::any_slice())
                } else {
                    Type::array_of(coll.elem())
                }
            }
            PredKind::Map => Type::array_of(bt.clone().unwrap_or_default()),
            PredKind::Count => {
                want_bool(&bt)?;
                int
            }
            PredKind::Sum => match &bt {
                Some(t) => out(t),
                None if coll.is_unknown() => Type::unknown(),
                None => coll.elem(),
            },
            PredKind::Find | PredKind::FindLast => {
                want_bool(&bt)?;
                if coll.is_unknown() {
                    Type::unknown()
                } else {
                    coll.elem()
                }
            }
            PredKind::FindIndex | PredKind::FindLastIndex => {
                want_bool(&bt)?;
                int
            }
            PredKind::GroupBy => Type::of(Ty::Map(Box::new(Ty::Any), Box::new(Ty::any_slice()))),
            PredKind::SortBy => coll.clone(),
            PredKind::Reduce => bt.clone().unwrap_or_default(),
        };
        Ok((
            t,
            Expr::Pred {
                kind,
                coll: Box::new(ce),
                body: body.map(|(_, e)| Box::new(e)),
                extra,
            },
        ))
    }
}

/// `checkArguments` for a function of Go signature `params` → `ret`.
pub(super) fn check_arguments(
    name: &str,
    params: &[Ty],
    variadic: bool,
    ret: &Ty,
    args: &[Type],
) -> Result<Type, String> {
    let n = params.len();
    if variadic {
        if args.len() + 1 < n {
            return Err(format!("not enough arguments to call {name}"));
        }
    } else {
        if args.len() > n {
            return Err(format!("too many arguments to call {name}"));
        }
        if args.len() < n {
            return Err(format!("not enough arguments to call {name}"));
        }
    }
    for (i, arg) in args.iter().enumerate() {
        let inp = if variadic && i + 1 >= n {
            match &params[n - 1] {
                Ty::Slice(e) => (**e).clone(),
                t => t.clone(),
            }
        } else {
            params[i].clone()
        };
        let in_t = Type::of(inp.clone());
        if in_t.is_float() && arg.is_integer() {
            continue;
        }
        if in_t.is_integer() && arg.is_integer() {
            continue;
        }
        if arg.nil {
            if matches!(in_t.kind(), Some(Kind::Ptr | Kind::Interface)) {
                continue;
            }
            return Err(format!("cannot use nil as argument (type {in_t}) to call {name}"));
        }
        let mut ok = arg.assignable_to(&in_t);
        if !ok && arg.kind() == Some(Kind::Ptr) {
            ok = arg.deref().assignable_to(&in_t);
        }
        if !ok && !arg.is_unknown() {
            return Err(format!("cannot use {arg} as argument (type {in_t}) to call {name} "));
        }
    }
    Ok(Type::of(ret.clone()))
}

/// `kind()` of builtin/utils.go: the kind after dereferencing pointers.
fn vkind(t: &Option<Ty>) -> Option<Kind> {
    match t {
        None => None,
        Some(Ty::PtrAny) => Some(Kind::Interface),
        Some(Ty::Location) => Some(Kind::Struct),
        Some(t) => Some(t.kind()),
    }
}

fn is_num_kind(k: Option<Kind>) -> bool {
    matches!(k, Some(Kind::Int | Kind::Int64 | Kind::Uint8 | Kind::Float64))
}

fn tyname(t: &Option<Ty>) -> String {
    match t {
        Some(t) => t.to_string(),
        None => "<nil>".into(),
    }
}

/// The type of a call to a (non-predicate) builtin: its `Validate`
/// function or its overloads (`Types`).
fn check_builtin(name: &str, args: &[Type]) -> Result<Type, String> {
    use Ty::*;
    let rts: Vec<Option<Ty>> = args.iter().map(Type::reflect).collect();
    let n = rts.len();
    let count = |want: usize| -> Result<(), String> {
        if n != want {
            Err(format!("invalid number of arguments (expected {want}, got {n})"))
        } else {
            Ok(())
        }
    };
    let k0 = rts.first().and_then(vkind);
    let iface_or = |kinds: &[Kind]| k0 == Some(Kind::Interface) || k0.is_some_and(|k| kinds.contains(&k));
    let any_slice = Type::of(Ty::any_slice());
    let overloads = |sigs: &[(&[Ty], Ty)]| -> Result<Type, String> {
        let mut last = None;
        for (params, ret) in sigs {
            match check_arguments(name, params, false, ret, args) {
                Ok(t) => return Ok(t),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| format!("no matching overload for {name}")))
    };
    let s = || Slice(Box::new(Str));
    let a = || Slice(Box::new(Any));
    Ok(match name {
        "len" => {
            count(1)?;
            if !iface_or(&[Kind::Slice, Kind::Map, Kind::String]) {
                return Err(format!("invalid argument for len (type {})", tyname(&rts[0])));
            }
            Type::of(Int)
        }
        "abs" => {
            count(1)?;
            if k0 != Some(Kind::Interface) && !is_num_kind(k0) {
                return Err(format!("invalid argument for abs (type {})", tyname(&rts[0])));
            }
            Type::of(rts[0].clone().expect("type"))
        }
        "ceil" | "floor" | "round" => {
            count(1)?;
            if k0 != Some(Kind::Interface) && !is_num_kind(k0) {
                return Err(format!("invalid argument for {name} (type {})", tyname(&rts[0])));
            }
            Type::of(Float)
        }
        "int" | "float" => {
            count(1)?;
            if k0 != Some(Kind::Interface) && !is_num_kind(k0) && k0 != Some(Kind::String) {
                return Err(format!("invalid argument for {name} (type {})", tyname(&rts[0])));
            }
            Type::of(if name == "int" { Int } else { Float })
        }
        "max" | "min" | "mean" | "median" => {
            if n == 0 {
                return Err(format!("not enough arguments to call {name}"));
            }
            for t in &rts {
                match vkind(t) {
                    Some(Kind::Interface | Kind::Slice) => return Ok(Type::of(Any)),
                    k if is_num_kind(k) => {}
                    _ => return Err(format!("invalid argument for {name} (type {})", tyname(t))),
                }
            }
            Type::of(rts[0].clone().expect("type"))
        }
        "now" => {
            if n == 0 || (n == 1 && rts[0] == Some(Location)) {
                Type::of(Time)
            } else {
                return Err(format!("invalid number of arguments (expected 0, got {n})"));
            }
        }
        "date" => {
            if n < 1 {
                return Err(format!("invalid number of arguments (expected at least 1, got {n})"));
            }
            let rest = if rts[0] == Some(Location) { n - 1 } else { n };
            if rest > 3 {
                return Err(format!("invalid number of arguments (expected at most 3, got {rest})"));
            }
            Type::of(Time)
        }
        "first" | "last" => {
            count(1)?;
            match k0 {
                Some(Kind::Interface) => Type::of(Any),
                Some(Kind::Slice) => match &rts[0] {
                    Some(Slice(e)) => Type::of((**e).clone()),
                    _ => Type::of(Any),
                },
                _ => {
                    let what = if name == "first" { "first" } else { "last" };
                    return Err(format!("cannot get {what} element from {}", tyname(&rts[0])));
                }
            }
        }
        "take" => {
            count(2)?;
            if !iface_or(&[Kind::Slice]) {
                return Err(format!("cannot take from {}", tyname(&rts[0])));
            }
            if !matches!(vkind(&rts[1]), Some(Kind::Interface | Kind::Int | Kind::Int64)) {
                return Err(format!("cannot take {} elements", tyname(&rts[1])));
            }
            Type::of(rts[0].clone().expect("type"))
        }
        "keys" | "values" | "toPairs" => {
            count(1)?;
            if !iface_or(&[Kind::Map]) {
                return Err(match name {
                    "keys" => format!("cannot get keys from {}", tyname(&rts[0])),
                    "values" => format!("cannot get values from {}", tyname(&rts[0])),
                    _ => format!("cannot transform {} to pairs", tyname(&rts[0])),
                });
            }
            any_slice
        }
        "fromPairs" => {
            count(1)?;
            if !iface_or(&[Kind::Slice]) {
                return Err(format!("cannot transform {} from pairs", tyname(&rts[0])));
            }
            Type::of(Map(Box::new(Any), Box::new(Any)))
        }
        "reverse" | "uniq" | "flatten" => {
            count(1)?;
            if !iface_or(&[Kind::Slice]) {
                return Err(format!("cannot {name} {}", tyname(&rts[0])));
            }
            any_slice
        }
        "concat" => {
            if n == 0 {
                return Err("invalid number of arguments (expected at least 1, got 0)".into());
            }
            for t in &rts {
                if !matches!(vkind(t), Some(Kind::Interface | Kind::Slice)) {
                    return Err(format!("cannot concat {}", tyname(t)));
                }
            }
            any_slice
        }
        "string" | "toJSON" => overloads(&[(&[Any], Str)])?,
        "trim" => overloads(&[(&[Str], Str), (&[Str, Str], Str)])?,
        "trimPrefix" | "trimSuffix" => overloads(&[(&[Str, Str], Str), (&[Str], Str)])?,
        "upper" | "lower" | "toBase64" | "fromBase64" => overloads(&[(&[Str], Str)])?,
        "split" | "splitAfter" => overloads(&[(&[Str, Str], s()), (&[Str, Str, Int], s())])?,
        "replace" => overloads(&[(&[Str, Str, Str, Int], Str), (&[Str, Str, Str], Str)])?,
        "repeat" => overloads(&[(&[Str, Int], Str)])?,
        "join" => overloads(&[
            (&[s(), Str], Str),
            (&[a(), Str], Str),
            (&[a()], Str),
            (&[s(), Str], Str),
            (&[s()], Str),
        ])?,
        "indexOf" | "lastIndexOf" => overloads(&[(&[Str, Str], Int)])?,
        "hasPrefix" | "hasSuffix" => overloads(&[(&[Str, Str], Bool)])?,
        "fromJSON" => overloads(&[(&[Str], Any)])?,
        "duration" => overloads(&[(&[Str], Duration)])?,
        "timezone" => overloads(&[(&[Str], Location)])?,
        "sort" => {
            let i = || Slice(Box::new(Int));
            let f = || Slice(Box::new(Float));
            overloads(&[
                (&[a(), Str], a()),
                (&[i(), Str], a()),
                (&[f(), Str], a()),
                (&[s(), Str], a()),
                (&[a()], a()),
                (&[f()], a()),
                (&[s()], a()),
                (&[i()], a()),
            ])?
        }
        "bitand" | "bitor" | "bitxor" | "bitnand" | "bitshl" | "bitshr" | "bitushr" => {
            overloads(&[(&[Int, Int], Int)])?
        }
        "bitnot" => overloads(&[(&[Int], Int)])?,
        _ => return Err(format!("unknown builtin {name}")),
    })
}

/// Go's regexp error text (`error parsing regexp: ...`).
pub(super) fn regexp_error(e: &regex::Error) -> String {
    let s = e.to_string();
    let detail = s
        .lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix("error: "))
        .unwrap_or(s.trim());
    format!("error parsing regexp: {detail}")
}
