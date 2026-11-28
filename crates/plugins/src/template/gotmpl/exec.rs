//! Port of `text/template/exec.go`: evaluation with Go's reflection
//! semantics over [`Value`], and Go's execution errors.

use std::fmt;

use super::data::{Ctx, Field, Method, find_method, has_field};
use super::fmt::{Printer, print_action};
use super::funcs;
use super::parse::{Arg, Branch, Command, Node, Number, Pipe, TreeSet, Var};
use super::strconv;
use super::value::{Kind, Obj, Ty, Value, indirect, indirect_interface, is_true};

/// Go's limit is 100000 nested `{{template}}` calls; KernDNS stops
/// earlier so a recursive template can't overflow the stack.
pub(super) const MAX_EXEC_DEPTH: usize = 100;

/// KernDNS also bounds the nesting of `if`, `with`, `range` and
/// `{{template}}` across template calls (Go has no such limit), so the
/// stack stays bounded however the nesting is spread over templates.
pub(super) const MAX_NESTING: usize = 300;

/// The node an error is reported at (`state.node`).
#[derive(Clone, Copy)]
enum Loc<'t> {
    None,
    Node(&'t Node),
    Pipe(&'t Pipe),
    Cmd(&'t Command),
    Arg(&'t Arg),
    Var(&'t Var),
}

impl Loc<'_> {
    fn pos(&self) -> usize {
        match self {
            Loc::None => 0,
            Loc::Node(n) => n.pos(),
            Loc::Pipe(p) => p.pos,
            Loc::Cmd(c) => c.pos,
            Loc::Arg(a) => a.pos(),
            Loc::Var(v) => v.pos,
        }
    }
}

impl fmt::Display for Loc<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Loc::None => Ok(()),
            Loc::Node(n) => write!(f, "{n}"),
            Loc::Pipe(p) => write!(f, "{p}"),
            Loc::Cmd(c) => write!(f, "{c}"),
            Loc::Arg(a) => write!(f, "{a}"),
            Loc::Var(v) => write!(f, "{v}"),
        }
    }
}

/// A parameter type: `reflect.Value` or a Go type.
#[derive(Clone, PartialEq)]
enum Pt {
    /// No type (the base of a chain).
    None,
    Rv,
    T(Ty),
}

impl fmt::Display for Pt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Pt::None => f.write_str("<nil>"),
            Pt::Rv => f.write_str("reflect.Value"),
            Pt::T(t) => write!(f, "{t}"),
        }
    }
}

impl Pt {
    fn can_be_nil(&self) -> bool {
        match self {
            Pt::None | Pt::Rv => true,
            Pt::T(t) => t.can_be_nil(),
        }
    }

    fn zero(&self) -> Value {
        match self {
            Pt::None | Pt::Rv => Value::Invalid,
            Pt::T(t) => t.zero(),
        }
    }
}

/// What to call.
#[derive(Clone, Copy)]
enum Callee<'v> {
    Builtin(&'static str),
    ParseInt,
    Method(Method, &'v Value),
}

/// A function signature: the parameters, the last variadic.
struct Sig {
    params: Vec<Pt>,
    variadic: bool,
}

fn builtin_sig(name: &str) -> Sig {
    let any = || Pt::T(Ty::Any);
    let (params, variadic) = match name {
        "and" | "or" | "call" | "index" | "slice" | "eq" => (vec![Pt::Rv, Pt::Rv], true),
        "html" | "js" | "urlquery" | "print" | "println" => (vec![any()], true),
        "printf" => (vec![Pt::T(Ty::String), any()], true),
        "len" | "not" => (vec![Pt::Rv], false),
        _ => (vec![Pt::Rv, Pt::Rv], false),
    };
    Sig { params, variadic }
}

fn builtin_name(name: &str) -> Option<&'static str> {
    const NAMES: &[&str] = &[
        "and", "call", "html", "index", "slice", "js", "len", "not", "or", "print", "printf", "println", "urlquery",
        "eq", "ge", "gt", "le", "lt", "ne",
    ];
    NAMES.iter().find(|n| **n == name).copied()
}

/// How a walk ended.
#[derive(PartialEq)]
enum Flow {
    Normal,
    Break,
    Continue,
}

/// An execution error: where it happened and the message. The full
/// error text is built once the stack has unwound (its context can be a
/// deeply nested node).
pub(super) struct ExecErr<'t> {
    node: Loc<'t>,
    name: &'t str,
    msg: String,
}

type R<'t, T> = Result<T, ExecErr<'t>>;

pub(super) struct State<'t, 'c, 'd, 'a> {
    text: &'t str,
    parse_name: &'t str,
    trees: &'t TreeSet,
    ctx: &'c Ctx<'d, 'a>,
    /// The template being executed (`s.tmpl.Name()`).
    name: &'t str,
    node: Loc<'t>,
    vars: Vec<(String, Value)>,
    depth: usize,
    nest: usize,
    out: String,
}

impl<'t, 'c, 'd, 'a> State<'t, 'c, 'd, 'a> {
    pub fn new(text: &'t str, name: &'t str, trees: &'t TreeSet, ctx: &'c Ctx<'d, 'a>) -> Self {
        State {
            text,
            parse_name: name,
            trees,
            ctx,
            name,
            node: Loc::None,
            vars: Vec::new(),
            depth: 0,
            nest: 0,
            out: String::new(),
        }
    }

    /// `Template.Execute` with the data as the dot.
    pub fn execute(mut self) -> Result<String, String> {
        let dot = Value::Ptr(Ty::ptr(Ty::named("template.templateData")), Some(Obj::Data));
        self.vars.push(("$".into(), dot.clone()));
        let trees = self.trees;
        let Some(tree) = trees.get(self.name) else {
            return Err(format!(
                "template: {}: {} is an incomplete or empty template",
                self.name,
                strconv::quote(self.name)
            ));
        };
        match self.walk_list(&dot, &tree.root) {
            Ok(_) => Ok(self.out),
            Err(e) => Err(self.format(e)),
        }
    }

    fn at(&mut self, l: Loc<'t>) {
        self.node = l;
    }

    fn errorf(&self, msg: impl fmt::Display) -> ExecErr<'t> {
        ExecErr {
            node: self.node,
            name: self.name,
            msg: msg.to_string(),
        }
    }

    /// `state.errorf`'s text.
    fn format(&self, e: ExecErr<'t>) -> String {
        let ExecErr { node, name, msg } = e;
        if let Loc::None = node {
            return format!("template: {name}: {msg}");
        }
        let pos = node.pos().min(self.text.len());
        let text = &self.text[..pos];
        let (line, col) = match text.rfind('\n') {
            Some(nl) => (1 + text.matches('\n').count(), pos - (nl + 1)),
            None => (1, pos),
        };
        format!(
            "template: {}:{line}:{col}: executing {} at <{node}>: {msg}",
            self.parse_name,
            strconv::quote(name),
        )
    }

    fn sprintf_v(&self, v: &Value) -> String {
        Printer::new(self.ctx).sprintf("%v", std::slice::from_ref(v))
    }

    // ------------------------------------------------------------ variables

    fn mark(&self) -> usize {
        self.vars.len()
    }

    fn pop(&mut self, mark: usize) {
        self.vars.truncate(mark);
    }

    fn set_var(&mut self, name: &str, v: Value) -> R<'t, ()> {
        for (n, val) in self.vars.iter_mut().rev() {
            if n == name {
                *val = v;
                return Ok(());
            }
        }
        Err(self.errorf(format!("undefined variable: {name}")))
    }

    fn set_top_var(&mut self, n: usize, v: Value) {
        let i = self.vars.len() - n;
        self.vars[i].1 = v;
    }

    fn var_value(&self, name: &str) -> R<'t, Value> {
        for (n, val) in self.vars.iter().rev() {
            if n == name {
                return Ok(val.clone());
            }
        }
        Err(self.errorf(format!("undefined variable: {name}")))
    }

    // ----------------------------------------------------------------- walk

    fn walk_list(&mut self, dot: &Value, nodes: &'t [Node]) -> R<'t, Flow> {
        for n in nodes {
            let f = self.walk(dot, n)?;
            if f != Flow::Normal {
                return Ok(f);
            }
        }
        Ok(Flow::Normal)
    }

    fn walk(&mut self, dot: &Value, node: &'t Node) -> R<'t, Flow> {
        self.at(Loc::Node(node));
        if matches!(
            node,
            Node::If(_) | Node::With(_) | Node::Range(_) | Node::Template { .. }
        ) {
            if self.nest == MAX_NESTING {
                return Err(self.errorf(format!("exceeded maximum nesting depth ({MAX_NESTING})")));
            }
            self.nest += 1;
            let res = self.walk_nested(dot, node);
            self.nest -= 1;
            return res;
        }
        self.walk_nested(dot, node)
    }

    fn walk_nested(&mut self, dot: &Value, node: &'t Node) -> R<'t, Flow> {
        match node {
            Node::Action { pipe, .. } => {
                let val = self.eval_pipeline(dot, Some(pipe))?;
                if pipe.decl.is_empty() {
                    self.at(Loc::Node(node));
                    let ty = val.ty();
                    match print_action(self.ctx, val) {
                        Some(s) => self.out.push_str(&s),
                        None => return Err(self.errorf(format!("can't print {node} of type {ty}"))),
                    }
                }
            }
            Node::Break { .. } => return Ok(Flow::Break),
            Node::Continue { .. } => return Ok(Flow::Continue),
            Node::If(b) => return self.walk_if_or_with(false, dot, b),
            Node::With(b) => return self.walk_if_or_with(true, dot, b),
            Node::Range(b) => return self.walk_range(dot, node, b),
            Node::Template { name, pipe, .. } => self.walk_template(dot, node, name, pipe.as_ref())?,
            Node::Text { text, .. } => self.out.push_str(text),
            Node::End { .. } | Node::Else { .. } => return Err(self.errorf(format!("unknown node: {node}"))),
        }
        Ok(Flow::Normal)
    }

    fn walk_if_or_with(&mut self, with: bool, dot: &Value, b: &'t Branch) -> R<'t, Flow> {
        let mark = self.mark();
        let val = self.eval_pipeline(dot, Some(&b.pipe))?;
        let truth = is_true(&indirect_interface(val.clone()));
        let f = if truth {
            if with {
                self.walk_list(&val, &b.list)?
            } else {
                self.walk_list(dot, &b.list)?
            }
        } else if let Some(e) = &b.else_list {
            self.walk_list(dot, e)?
        } else {
            Flow::Normal
        };
        self.pop(mark);
        Ok(f)
    }

    fn walk_range(&mut self, dot: &Value, node: &'t Node, r: &'t Branch) -> R<'t, Flow> {
        self.at(Loc::Node(node));
        let mark0 = self.mark();
        let val = indirect(self.eval_pipeline(dot, Some(&r.pipe))?).0;
        let mark = self.mark();
        let decl = &r.pipe.decl;
        let mut ran = false;
        let mut items: Vec<(Value, Value)> = Vec::new();
        match &val {
            Value::Int(..) | Value::Uint(..) => {
                if decl.len() > 1 {
                    let v = self.sprintf_v(&val);
                    return Err(self.errorf(format!("can't use {v} to iterate over more than one variable")));
                }
                match &val {
                    Value::Int(n, t) => {
                        for i in 0..(*n).max(0) {
                            items.push((Value::Invalid, Value::Int(i, t.clone())));
                        }
                    }
                    Value::Uint(n, t) => {
                        for i in 0..*n {
                            items.push((Value::Invalid, Value::Uint(i, t.clone())));
                        }
                    }
                    _ => {}
                }
            }
            Value::Slice(_, s) => {
                if let Some(s) = s {
                    for (i, e) in s.iter().enumerate() {
                        items.push((Value::int(i as i64), e.clone()));
                    }
                }
            }
            Value::Map(_, m) => {
                if let Some(m) = m {
                    for (k, v) in m.iter() {
                        items.push((Value::str(k), v.clone()));
                    }
                }
            }
            Value::Invalid => {}
            v => {
                let s = self.sprintf_v(v);
                return Err(self.errorf(format!("range can't iterate over {s}")));
            }
        }
        for (index, elem) in items {
            ran = true;
            if !decl.is_empty() {
                if r.pipe.is_assign {
                    if decl.len() > 1 {
                        self.set_var(&decl[0].ident[0], index.clone())?;
                    } else {
                        self.set_var(&decl[0].ident[0], elem.clone())?;
                    }
                } else {
                    self.set_top_var(1, elem.clone());
                }
            }
            if decl.len() > 1 {
                if r.pipe.is_assign {
                    self.set_var(&decl[1].ident[0], elem.clone())?;
                } else {
                    self.set_top_var(2, index);
                }
            }
            let f = self.walk_list(&elem, &r.list)?;
            self.pop(mark);
            if f == Flow::Break {
                break;
            }
        }
        if !ran && let Some(e) = &r.else_list {
            let f = self.walk_list(dot, e)?;
            self.pop(mark0);
            return Ok(f);
        }
        self.pop(mark0);
        Ok(Flow::Normal)
    }

    fn walk_template(&mut self, dot: &Value, node: &'t Node, name: &'t str, pipe: Option<&'t Pipe>) -> R<'t, ()> {
        self.at(Loc::Node(node));
        let trees = self.trees;
        let Some(tree) = trees.get(name) else {
            return Err(self.errorf(format!("template {} not defined", strconv::quote(name))));
        };
        if self.depth == MAX_EXEC_DEPTH {
            return Err(self.errorf(format!("exceeded maximum template depth ({MAX_EXEC_DEPTH})")));
        }
        let dot = self.eval_pipeline(dot, pipe)?;
        let saved_vars = std::mem::replace(&mut self.vars, vec![("$".into(), dot.clone())]);
        let saved_name = std::mem::replace(&mut self.name, name);
        self.depth += 1;
        let res = self.walk_list(&dot, &tree.root);
        self.depth -= 1;
        self.name = saved_name;
        self.vars = saved_vars;
        res.map(|_| ())
    }

    // ------------------------------------------------------------ evaluation

    fn eval_pipeline(&mut self, dot: &Value, pipe: Option<&'t Pipe>) -> R<'t, Value> {
        let Some(pipe) = pipe else {
            return Ok(Value::Invalid);
        };
        self.at(Loc::Pipe(pipe));
        let mut value: Option<Value> = None;
        for cmd in &pipe.cmds {
            let mut v = self.eval_command(dot, cmd, value.take())?;
            if let Value::Iface(Ty::Any, inner) = &v {
                v = inner.as_ref().map_or(Value::Invalid, |i| (**i).clone());
            }
            value = Some(v);
        }
        let value = value.unwrap_or(Value::Invalid);
        for var in &pipe.decl {
            if pipe.is_assign {
                self.set_var(&var.ident[0], value.clone())?;
            } else {
                self.vars.push((var.ident[0].clone(), value.clone()));
            }
        }
        Ok(value)
    }

    fn not_a_function(&self, first: &Arg, has_args: bool, fin: &Option<Value>) -> R<'t, ()> {
        if has_args || fin.is_some() {
            return Err(self.errorf(format!("can't give argument to non-function {first}")));
        }
        Ok(())
    }

    fn eval_command(&mut self, dot: &Value, cmd: &'t Command, fin: Option<Value>) -> R<'t, Value> {
        let first = &cmd.args[0];
        let rest = &cmd.args[1..];
        match first {
            Arg::Field { ident, .. } => return self.eval_field_node(dot, first, ident, rest, fin),
            Arg::Chain { node, field, .. } => return self.eval_chain_node(dot, first, node, field, rest, fin),
            Arg::Identifier { name, .. } => return self.eval_function(dot, first, Loc::Cmd(cmd), name, rest, fin),
            Arg::Pipe(p) => {
                self.not_a_function(first, !rest.is_empty(), &fin)?;
                return self.eval_pipeline(dot, Some(p));
            }
            Arg::Variable(v) => return self.eval_variable_node(dot, v, rest, !rest.is_empty(), fin),
            _ => {}
        }
        self.at(Loc::Arg(first));
        self.not_a_function(first, !rest.is_empty(), &fin)?;
        match first {
            Arg::Bool { val, .. } => Ok(Value::Bool(*val)),
            Arg::Dot { .. } => Ok(dot.clone()),
            Arg::Nil { .. } => Err(self.errorf("nil is not a command")),
            Arg::Number { num, .. } => self.ideal_constant(first, num),
            Arg::String { text, .. } => Ok(Value::str(text)),
            _ => Err(self.errorf(format!("can't evaluate command {}", strconv::quote(&first.to_string())))),
        }
    }

    fn ideal_constant(&mut self, node: &'t Arg, n: &Number) -> R<'t, Value> {
        self.at(Loc::Arg(node));
        let t = &n.text;
        let hex_int =
            t.len() > 2 && t.starts_with('0') && matches!(t.as_bytes()[1], b'x' | b'X') && !t.contains(['p', 'P']);
        let rune_int = t.starts_with('\'');
        if n.is_complex {
            return Ok(Value::Complex(n.complex.0, n.complex.1));
        }
        if n.is_float && !hex_int && !rune_int && t.contains(['.', 'e', 'E', 'p', 'P']) {
            return Ok(Value::Float(n.float));
        }
        if n.is_int {
            return Ok(Value::int(n.int));
        }
        if n.is_uint {
            return Err(self.errorf(format!("{t} overflows int")));
        }
        Ok(Value::Invalid)
    }

    fn eval_field_node(
        &mut self,
        dot: &Value,
        node: &'t Arg,
        ident: &'t [String],
        rest: &'t [Arg],
        fin: Option<Value>,
    ) -> R<'t, Value> {
        self.at(Loc::Arg(node));
        self.eval_field_chain(dot, dot.clone(), Loc::Arg(node), ident, rest, fin)
    }

    fn eval_chain_node(
        &mut self,
        dot: &Value,
        chain: &'t Arg,
        base: &'t Arg,
        field: &'t [String],
        rest: &'t [Arg],
        fin: Option<Value>,
    ) -> R<'t, Value> {
        self.at(Loc::Arg(chain));
        if field.is_empty() {
            return Err(self.errorf("internal error: no fields in evalChainNode"));
        }
        if let Arg::Nil { .. } = base {
            return Err(self.errorf(format!("indirection through explicit nil in {chain}")));
        }
        let pipe = self.eval_arg(dot, &Pt::None, base)?;
        self.eval_field_chain(dot, pipe, Loc::Arg(chain), field, rest, fin)
    }

    fn eval_variable_node(
        &mut self,
        dot: &Value,
        v: &'t Var,
        rest: &'t [Arg],
        has_args: bool,
        fin: Option<Value>,
    ) -> R<'t, Value> {
        self.at(Loc::Var(v));
        let value = self.var_value(&v.ident[0])?;
        if v.ident.len() == 1 {
            if has_args || fin.is_some() {
                return Err(self.errorf(format!("can't give argument to non-function {v}")));
            }
            return Ok(value);
        }
        self.eval_field_chain(dot, value, Loc::Var(v), &v.ident[1..], rest, fin)
    }

    fn eval_field_chain(
        &mut self,
        dot: &Value,
        mut receiver: Value,
        node: Loc<'t>,
        ident: &'t [String],
        rest: &'t [Arg],
        fin: Option<Value>,
    ) -> R<'t, Value> {
        let n = ident.len();
        for name in &ident[..n - 1] {
            receiver = self.eval_field(dot, name, node, &[], None, receiver)?;
        }
        self.eval_field(dot, &ident[n - 1], node, rest, fin, receiver)
    }

    fn eval_function(
        &mut self,
        dot: &Value,
        ident: &'t Arg,
        cmd: Loc<'t>,
        name: &str,
        rest: &'t [Arg],
        fin: Option<Value>,
    ) -> R<'t, Value> {
        self.at(Loc::Arg(ident));
        let callee = match builtin_name(name) {
            Some(b) => Callee::Builtin(b),
            None if name == "parseInt" => Callee::ParseInt,
            None => return Err(self.errorf(format!("{} is not a defined function", strconv::quote(name)))),
        };
        self.eval_call(dot, callee, cmd, name, rest, fin)
    }

    fn eval_field(
        &mut self,
        dot: &Value,
        name: &str,
        node: Loc<'t>,
        rest: &'t [Arg],
        fin: Option<Value>,
        receiver: Value,
    ) -> R<'t, Value> {
        if !receiver.is_valid() {
            return Ok(Value::Invalid);
        }
        let typ = receiver.ty();
        let (receiver, is_nil) = indirect(receiver);
        if receiver.kind() == Kind::Interface && is_nil {
            return Err(self.errorf(format!("nil pointer evaluating {typ}.{name}")));
        }
        let ptr = match &receiver {
            Value::Struct(o, true) => Value::Ptr(Ty::ptr(o.ty()), Some(o.clone())),
            v => v.clone(),
        };
        if let Some(m) = find_method(&ptr.ty(), name) {
            return self.eval_call(dot, Callee::Method(m, &ptr), node, name, rest, fin);
        }
        let has_args = !rest.is_empty() || fin.is_some();
        match &receiver {
            Value::Struct(o, _) => match self.ctx.field(o, name) {
                Field::Found(v) => {
                    if has_args {
                        return Err(self.errorf(format!("{name} has arguments but cannot be invoked as function")));
                    }
                    return Ok(v);
                }
                Field::Unexported => {
                    return Err(self.errorf(format!("{name} is an unexported field of struct type {typ}")));
                }
                Field::Missing => {}
            },
            Value::Map(_, m) => {
                if has_args {
                    return Err(self.errorf(format!("{name} is not a method but has arguments")));
                }
                return Ok(m.as_ref().and_then(|m| m.get(name)).cloned().unwrap_or(Value::Invalid));
            }
            Value::Ptr(t, _) => {
                let ok = match t.elem() {
                    Ty::Struct(n) => has_field(&n, name),
                    _ => true,
                };
                if ok && is_nil {
                    return Err(self.errorf(format!("nil pointer evaluating {typ}.{name}")));
                }
            }
            _ => {}
        }
        Err(self.errorf(format!("can't evaluate field {name} in type {typ}")))
    }

    fn eval_call(
        &mut self,
        dot: &Value,
        callee: Callee<'_>,
        node: Loc<'t>,
        name: &str,
        args: &'t [Arg],
        fin: Option<Value>,
    ) -> R<'t, Value> {
        let sig = match callee {
            Callee::Builtin(b) => builtin_sig(b),
            Callee::ParseInt => Sig {
                params: vec![Pt::T(Ty::String), Pt::T(Ty::Int), Pt::T(Ty::Int)],
                variadic: false,
            },
            Callee::Method(m, _) => Sig {
                params: m.sig().0.into_iter().map(Pt::T).collect(),
                variadic: false,
            },
        };
        let num_in = args.len() + usize::from(fin.is_some());
        let mut num_fixed = args.len();
        if sig.variadic {
            num_fixed = sig.params.len() - 1;
            if num_in < num_fixed {
                return Err(self.errorf(format!(
                    "wrong number of args for {name}: want at least {} got {}",
                    sig.params.len() - 1,
                    args.len()
                )));
            }
        } else if num_in != sig.params.len() {
            return Err(self.errorf(format!(
                "wrong number of args for {name}: want {} got {num_in}",
                sig.params.len()
            )));
        }
        if let Callee::Builtin(b @ ("and" | "or")) = callee {
            let mut v = Value::Invalid;
            for a in args {
                v = self.eval_arg(dot, &Pt::Rv, a)?;
                if funcs::truth(&v) == (b == "or") {
                    return Ok(v);
                }
            }
            if let Some(f) = fin {
                v = self.validate_type(f, &Pt::Rv)?;
            }
            return Ok(v);
        }
        let mut argv = Vec::with_capacity(num_in);
        let mut i = 0;
        while i < num_fixed && i < args.len() {
            argv.push(self.eval_arg(dot, &sig.params[i], &args[i])?);
            i += 1;
        }
        if sig.variadic {
            let elem = sig.params[sig.params.len() - 1].clone();
            while i < args.len() {
                argv.push(self.eval_arg(dot, &elem, &args[i])?);
                i += 1;
            }
        }
        let fin_given = fin.is_some();
        if let Some(f) = fin {
            let last = sig.params.len() - 1;
            let t = if sig.variadic && num_in - 1 < num_fixed {
                sig.params[num_in - 1].clone()
            } else {
                sig.params[last].clone()
            };
            argv.push(self.validate_type(f, &t)?);
        }
        let res = match callee {
            Callee::Builtin(b) => {
                let callee_name = if b == "call" {
                    match args.first() {
                        Some(a) => a.to_string(),
                        None => match argv.first() {
                            Some(Value::Str(s)) if fin_given => s.to_string(),
                            Some(v) => format!("<{} Value>", v.ty()),
                            None => String::new(),
                        },
                    }
                } else {
                    String::new()
                };
                self.call_builtin(b, argv, &callee_name)
            }
            Callee::ParseInt => {
                let s = match &argv[0] {
                    Value::Str(s) => s.to_string(),
                    _ => String::new(),
                };
                let n = |v: &Value| match v {
                    Value::Int(i, _) => *i,
                    _ => 0,
                };
                funcs::parse_int(&s, n(&argv[1]), n(&argv[2]))
            }
            Callee::Method(m, recv) => self.ctx.call(m, recv, &argv),
        };
        res.map_err(|e| {
            self.at(node);
            self.errorf(format!("error calling {name}: {e}"))
        })
    }

    fn call_builtin(&mut self, name: &str, argv: Vec<Value>, callee_name: &str) -> Result<Value, String> {
        let p = || Printer::new(self.ctx);
        Ok(match name {
            "index" => funcs::index(argv[0].clone(), &argv[1..])?,
            "slice" => funcs::slice(argv[0].clone(), &argv[1..])?,
            "len" => funcs::length(argv[0].clone())?,
            "not" => Value::Bool(!funcs::truth(&argv[0])),
            "eq" => Value::Bool(funcs::eq(self.ctx, &argv[0], &argv[1..])?),
            "ne" => Value::Bool(!funcs::eq(self.ctx, &argv[0], &argv[1..])?),
            "lt" => Value::Bool(funcs::lt(&argv[0], &argv[1])?),
            "le" => Value::Bool(funcs::lt(&argv[0], &argv[1])? || funcs::eq(self.ctx, &argv[0], &argv[1..])?),
            "gt" => Value::Bool(!(funcs::lt(&argv[0], &argv[1])? || funcs::eq(self.ctx, &argv[0], &argv[1..])?)),
            "ge" => Value::Bool(!funcs::lt(&argv[0], &argv[1])?),
            "print" => Value::str(&p().sprint(&argv)),
            "println" => Value::str(&p().sprintln(&argv)),
            "printf" => {
                let f = match &argv[0] {
                    Value::Str(s) => s.to_string(),
                    _ => String::new(),
                };
                Value::str(&p().sprintf(&f, &argv[1..]))
            }
            "html" => Value::str(&funcs::html_escape(&funcs::eval_args(self.ctx, &argv))),
            "js" => Value::str(&funcs::js_escape(&funcs::eval_args(self.ctx, &argv))),
            "urlquery" => Value::str(&funcs::query_escape(&funcs::eval_args(self.ctx, &argv))),
            "call" => {
                let f = indirect_interface(argv[0].clone());
                if !f.is_valid() {
                    return Err("call of nil".into());
                }
                return Err(format!("non-function {callee_name} of type {}", f.ty()));
            }
            _ => return Err(format!("function {} not defined", strconv::quote(name))),
        })
    }

    fn validate_type(&self, value: Value, typ: &Pt) -> R<'t, Value> {
        if !value.is_valid() {
            if *typ == Pt::None {
                return Ok(Value::Invalid);
            }
            if typ.can_be_nil() {
                return Ok(typ.zero());
            }
            return Err(self.errorf(format!("invalid value; expected {typ}")));
        }
        let Pt::T(t) = typ else {
            return Ok(value);
        };
        let vt = value.ty();
        if vt.assignable_to(t) {
            return Ok(value);
        }
        if value.kind() == Kind::Interface && !value.is_nil() {
            let e = value.elem();
            if e.ty().assignable_to(t) {
                return Ok(e);
            }
        }
        match &value {
            Value::Ptr(pt, o) if pt.elem().assignable_to(t) => {
                if o.is_none() {
                    return Err(self.errorf(format!("dereference of nil pointer of type {typ}")));
                }
                Ok(value.elem())
            }
            Value::Struct(o, true) if Ty::ptr(o.ty()).assignable_to(t) => {
                Ok(Value::Ptr(Ty::ptr(o.ty()), Some(o.clone())))
            }
            _ => Err(self.errorf(format!("wrong type for value; expected {typ}; got {vt}"))),
        }
    }

    fn eval_arg(&mut self, dot: &Value, typ: &Pt, n: &'t Arg) -> R<'t, Value> {
        self.at(Loc::Arg(n));
        match n {
            Arg::Dot { .. } => return self.validate_type(dot.clone(), typ),
            Arg::Nil { .. } => {
                if typ.can_be_nil() {
                    return Ok(typ.zero());
                }
                return Err(self.errorf(format!("cannot assign nil to {typ}")));
            }
            Arg::Field { ident, .. } => {
                let v = self.eval_field_node(dot, n, ident, &[], None)?;
                return self.validate_type(v, typ);
            }
            Arg::Variable(var) => {
                let v = self.eval_variable_node(dot, var, &[], false, None)?;
                return self.validate_type(v, typ);
            }
            Arg::Pipe(p) => {
                let v = self.eval_pipeline(dot, Some(p))?;
                return self.validate_type(v, typ);
            }
            Arg::Identifier { name, .. } => {
                let v = self.eval_function(dot, n, Loc::Arg(n), name, &[], None)?;
                return self.validate_type(v, typ);
            }
            Arg::Chain { node, field, .. } => {
                let v = self.eval_chain_node(dot, n, node, field, &[], None)?;
                return self.validate_type(v, typ);
            }
            _ => {}
        }
        let kind = match typ {
            Pt::None => Kind::Invalid,
            Pt::Rv => Kind::Interface,
            Pt::T(t) => t.kind(),
        };
        let num = match n {
            Arg::Number { num, .. } => Some(num),
            _ => None,
        };
        match kind {
            Kind::Bool => match n {
                Arg::Bool { val, .. } => Ok(Value::Bool(*val)),
                _ => Err(self.errorf(format!("expected bool; found {n}"))),
            },
            Kind::Complex => match num {
                Some(x) if x.is_complex => Ok(Value::Complex(x.complex.0, x.complex.1)),
                _ => Err(self.errorf(format!("expected complex; found {n}"))),
            },
            Kind::Float => match num {
                Some(x) if x.is_float => Ok(Value::Float(x.float)),
                _ => Err(self.errorf(format!("expected float; found {n}"))),
            },
            Kind::Int => match num {
                Some(x) if x.is_int => Ok(Value::Int(x.int, Ty::Int)),
                _ => Err(self.errorf(format!("expected integer; found {n}"))),
            },
            Kind::Uint => match (num, typ) {
                (Some(x), Pt::T(t)) if x.is_uint => Ok(Value::Uint(x.uint, t.clone())),
                _ => Err(self.errorf(format!("expected unsigned integer; found {n}"))),
            },
            Kind::String => match n {
                Arg::String { text, .. } => Ok(Value::str(text)),
                _ => Err(self.errorf(format!("expected string; found {n}"))),
            },
            Kind::Interface if matches!(typ, Pt::Rv | Pt::T(Ty::Any)) => self.eval_empty_interface(n),
            _ => Err(self.errorf(format!("can't handle {n} for arg of type {typ}"))),
        }
    }

    fn eval_empty_interface(&mut self, n: &'t Arg) -> R<'t, Value> {
        self.at(Loc::Arg(n));
        match n {
            Arg::Bool { val, .. } => Ok(Value::Bool(*val)),
            Arg::Number { num, .. } => self.ideal_constant(n, num),
            Arg::String { text, .. } => Ok(Value::str(text)),
            _ => Err(self.errorf(format!("can't handle assignment of {n} to empty interface argument"))),
        }
    }
}
