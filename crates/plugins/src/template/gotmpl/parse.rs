//! Port of `text/template/parse` (`parse.go`, `node.go`): the parse tree,
//! its `String` forms and the parser with Go's three-token lookahead, so
//! errors report the same lines and texts.

use std::collections::HashMap;
use std::fmt;

use super::lex::{Item, Lexer, T};
use super::strconv::{self, NumErr};

/// Go allows 10000 nested parentheses and doesn't limit control
/// structures; KernDNS allows 100 of both together, so parsing,
/// evaluating and printing a template can't overflow the stack.
const MAX_STACK_DEPTH: usize = 100;

#[derive(Debug, Clone)]
pub(super) enum Node {
    Text {
        pos: usize,
        text: String,
    },
    Action {
        pos: usize,
        pipe: Pipe,
    },
    If(Branch),
    Range(Branch),
    With(Branch),
    Template {
        pos: usize,
        name: String,
        pipe: Option<Pipe>,
    },
    Break {
        pos: usize,
    },
    Continue {
        pos: usize,
    },
    /// Parser-internal: `{{end}}` and `{{else}}`.
    End {
        pos: usize,
    },
    Else {
        pos: usize,
    },
}

#[derive(Debug, Clone)]
pub(super) struct Branch {
    pub pos: usize,
    pub pipe: Pipe,
    pub list: Vec<Node>,
    pub else_list: Option<Vec<Node>>,
}

#[derive(Debug, Clone)]
pub(super) struct Pipe {
    pub pos: usize,
    pub is_assign: bool,
    pub decl: Vec<Var>,
    pub cmds: Vec<Command>,
}

#[derive(Debug, Clone)]
pub(super) struct Var {
    pub pos: usize,
    pub ident: Vec<String>,
}

#[derive(Debug, Clone)]
pub(super) struct Command {
    pub pos: usize,
    pub args: Vec<Arg>,
}

#[derive(Debug, Clone)]
pub(super) struct Number {
    pub is_int: bool,
    pub is_uint: bool,
    pub is_float: bool,
    pub is_complex: bool,
    pub int: i64,
    pub uint: u64,
    pub float: f64,
    pub complex: (f64, f64),
    pub text: String,
}

#[derive(Debug, Clone)]
pub(super) enum Arg {
    Identifier {
        pos: usize,
        name: String,
    },
    Variable(Var),
    Dot {
        pos: usize,
    },
    Nil {
        pos: usize,
    },
    Field {
        pos: usize,
        ident: Vec<String>,
    },
    Chain {
        pos: usize,
        node: Box<Arg>,
        field: Vec<String>,
    },
    Bool {
        pos: usize,
        val: bool,
    },
    Number {
        pos: usize,
        num: Box<Number>,
    },
    String {
        pos: usize,
        quoted: String,
        text: String,
    },
    Pipe(Box<Pipe>),
}

impl Arg {
    pub fn pos(&self) -> usize {
        match self {
            Arg::Identifier { pos, .. }
            | Arg::Dot { pos }
            | Arg::Nil { pos }
            | Arg::Field { pos, .. }
            | Arg::Chain { pos, .. }
            | Arg::Bool { pos, .. }
            | Arg::Number { pos, .. }
            | Arg::String { pos, .. } => *pos,
            Arg::Variable(v) => v.pos,
            Arg::Pipe(p) => p.pos,
        }
    }
}

impl Node {
    pub fn pos(&self) -> usize {
        match self {
            Node::Text { pos, .. }
            | Node::Action { pos, .. }
            | Node::Template { pos, .. }
            | Node::Break { pos }
            | Node::Continue { pos }
            | Node::End { pos }
            | Node::Else { pos } => *pos,
            Node::If(b) | Node::Range(b) | Node::With(b) => b.pos,
        }
    }
}

// ------------------------------------------------------------------ String()

impl fmt::Display for Var {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.ident.join("."))
    }
}

impl fmt::Display for Arg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Arg::Identifier { name, .. } => f.write_str(name),
            Arg::Variable(v) => write!(f, "{v}"),
            Arg::Dot { .. } => f.write_str("."),
            Arg::Nil { .. } => f.write_str("nil"),
            Arg::Field { ident, .. } => {
                for i in ident {
                    write!(f, ".{i}")?;
                }
                Ok(())
            }
            Arg::Chain { node, field, .. } => {
                if let Arg::Pipe(p) = &**node {
                    write!(f, "({p})")?;
                } else {
                    write!(f, "{node}")?;
                }
                for i in field {
                    write!(f, ".{i}")?;
                }
                Ok(())
            }
            Arg::Bool { val, .. } => write!(f, "{val}"),
            Arg::Number { num, .. } => f.write_str(&num.text),
            Arg::String { quoted, .. } => f.write_str(quoted),
            Arg::Pipe(p) => write!(f, "{p}"),
        }
    }
}

impl fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, a) in self.args.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            if let Arg::Pipe(p) = a {
                write!(f, "({p})")?;
            } else {
                write!(f, "{a}")?;
            }
        }
        Ok(())
    }
}

impl fmt::Display for Pipe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.decl.is_empty() {
            for (i, v) in self.decl.iter().enumerate() {
                if i > 0 {
                    f.write_str(", ")?;
                }
                write!(f, "{v}")?;
            }
            f.write_str(if self.is_assign { " = " } else { " := " })?;
        }
        for (i, c) in self.cmds.iter().enumerate() {
            if i > 0 {
                f.write_str(" | ")?;
            }
            write!(f, "{c}")?;
        }
        Ok(())
    }
}

pub(super) fn write_list(f: &mut fmt::Formatter<'_>, nodes: &[Node]) -> fmt::Result {
    for n in nodes {
        write!(f, "{n}")?;
    }
    Ok(())
}

impl fmt::Display for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let branch = |f: &mut fmt::Formatter<'_>, name: &str, b: &Branch| -> fmt::Result {
            write!(f, "{{{{{name} {}}}}}", b.pipe)?;
            write_list(f, &b.list)?;
            if let Some(e) = &b.else_list {
                f.write_str("{{else}}")?;
                write_list(f, e)?;
            }
            f.write_str("{{end}}")
        };
        match self {
            Node::Text { text, .. } => f.write_str(text),
            Node::Action { pipe, .. } => write!(f, "{{{{{pipe}}}}}"),
            Node::If(b) => branch(f, "if", b),
            Node::Range(b) => branch(f, "range", b),
            Node::With(b) => branch(f, "with", b),
            Node::Template { name, pipe, .. } => {
                write!(f, "{{{{template {}", strconv::quote(name))?;
                if let Some(p) = pipe {
                    write!(f, " {p}")?;
                }
                f.write_str("}}")
            }
            Node::Break { .. } => f.write_str("{{break}}"),
            Node::Continue { .. } => f.write_str("{{continue}}"),
            Node::End { .. } => f.write_str("{{end}}"),
            Node::Else { .. } => f.write_str("{{else}}"),
        }
    }
}

// -------------------------------------------------------------------- numbers

fn new_number(text: &str, typ: T) -> Result<Number, String> {
    let mut n = Number {
        is_int: false,
        is_uint: false,
        is_float: false,
        is_complex: false,
        int: 0,
        uint: 0,
        float: 0.0,
        complex: (0.0, 0.0),
        text: text.to_string(),
    };
    match typ {
        T::CharConstant => {
            let q = text.chars().next().unwrap_or('\'');
            let (r, _, tail) = strconv::unquote_char(&text[q.len_utf8()..], q).map_err(|_| "invalid syntax")?;
            if tail != "'" {
                return Err(format!("malformed character constant: {text}"));
            }
            n.int = r.into();
            n.is_int = true;
            n.uint = r.into();
            n.is_uint = true;
            n.float = r.into();
            n.is_float = true;
            return Ok(n);
        }
        T::Complex => {
            let c = parse_complex(text).ok_or_else(|| format!("expected integer or float: {text}"))?;
            n.is_complex = true;
            n.complex = c;
            simplify_complex(&mut n);
            return Ok(n);
        }
        _ => {}
    }
    if let Some(im) = text.strip_suffix('i')
        && let Ok(f) = strconv::parse_float(im)
    {
        n.is_complex = true;
        n.complex = (0.0, f);
        simplify_complex(&mut n);
        return Ok(n);
    }
    let u = strconv::parse_uint(text, 0, 64);
    if let Ok(u) = u {
        n.is_uint = true;
        n.uint = u;
    }
    if let Ok(i) = strconv::parse_int0(text) {
        n.is_int = true;
        n.int = i;
        if i == 0 {
            n.is_uint = true;
            n.uint = u.unwrap_or(0);
        }
    }
    if n.is_int {
        n.is_float = true;
        n.float = n.int as f64;
    } else if n.is_uint {
        n.is_float = true;
        n.float = n.uint as f64;
    } else if let Ok(f) = strconv::parse_float(text) {
        if !text.contains(['.', 'e', 'E', 'p', 'P']) {
            return Err(format!("integer overflow: {}", strconv::quote(text)));
        }
        n.is_float = true;
        n.float = f;
        if !n.is_int && (f as i64) as f64 == f {
            n.is_int = true;
            n.int = f as i64;
        }
        if !n.is_uint && (f as u64) as f64 == f {
            n.is_uint = true;
            n.uint = f as u64;
        }
    } else if let Err(NumErr::Range) = strconv::parse_float(text) {
        return Err(format!(
            "strconv.ParseFloat: parsing {}: value out of range",
            strconv::quote(text)
        ));
    }
    if !n.is_int && !n.is_uint && !n.is_float {
        return Err(format!("illegal number syntax: {}", strconv::quote(text)));
    }
    Ok(n)
}

/// `fmt.Sscan` of a complex literal such as `1+2i`.
fn parse_complex(text: &str) -> Option<(f64, f64)> {
    let body = text.strip_suffix('i')?;
    let b = body.as_bytes();
    let split = (1..b.len())
        .rev()
        .find(|&i| matches!(b[i], b'+' | b'-') && !matches!(b[i - 1], b'e' | b'E' | b'p' | b'P'))?;
    let re = strconv::parse_float(&body[..split]).ok()?;
    let im = strconv::parse_float(&body[split..]).ok()?;
    Some((re, im))
}

fn simplify_complex(n: &mut Number) {
    n.is_float = n.complex.1 == 0.0;
    if n.is_float {
        n.float = n.complex.0;
        n.is_int = (n.float as i64) as f64 == n.float;
        if n.is_int {
            n.int = n.float as i64;
        }
        n.is_uint = (n.float as u64) as f64 == n.float;
        if n.is_uint {
            n.uint = n.float as u64;
        }
    }
}

// --------------------------------------------------------------------- parser

/// A parsed template body (`parse.Tree`).
#[derive(Debug, Clone)]
pub(super) struct Tree {
    pub root: Vec<Node>,
}

pub(super) type TreeSet = HashMap<String, Tree>;

/// `parse.IsEmptyTree` of a list.
fn is_empty(nodes: &[Node]) -> bool {
    nodes.iter().all(|n| match n {
        Node::Text { text, .. } => text.trim().is_empty(),
        _ => false,
    })
}

/// Functions known at parse time: the builtins and `parseInt`.
pub(super) fn has_function(name: &str) -> bool {
    matches!(
        name,
        "and"
            | "call"
            | "html"
            | "index"
            | "slice"
            | "js"
            | "len"
            | "not"
            | "or"
            | "print"
            | "printf"
            | "println"
            | "urlquery"
            | "eq"
            | "ge"
            | "gt"
            | "le"
            | "lt"
            | "ne"
            | "parseInt"
    )
}

pub(super) struct Parser<'l, 'a> {
    name: String,
    parse_name: &'a str,
    lex: &'l mut Lexer<'a>,
    set: &'l mut TreeSet,
    token: [Item; 3],
    peek_count: usize,
    vars: Vec<String>,
    action_line: usize,
    range_depth: usize,
    stack_depth: usize,
    /// KernDNS: nesting of control structures, limited like parentheses.
    nest_depth: usize,
}

type R<T> = Result<T, String>;

fn eof_item() -> Item {
    Item {
        typ: T::Eof,
        pos: 0,
        val: String::new(),
        line: 0,
    }
}

impl<'l, 'a> Parser<'l, 'a> {
    /// `parse.Parse(name, text, ...)`: the template and its definitions.
    pub fn parse(name: &str, text: &'a str) -> R<TreeSet> {
        let mut lex = Lexer::new(text);
        let mut set = TreeSet::new();
        let mut p = Parser::new(name.to_string(), name, &mut lex, &mut set);
        let root = p.parse_top()?;
        p.add(root)?;
        Ok(set)
    }

    fn new(name: String, parse_name: &'a str, lex: &'l mut Lexer<'a>, set: &'l mut TreeSet) -> Self {
        Parser {
            name,
            parse_name,
            lex,
            set,
            token: [eof_item(), eof_item(), eof_item()],
            peek_count: 0,
            vars: vec!["$".into()],
            action_line: 0,
            range_depth: 0,
            stack_depth: 0,
            nest_depth: 0,
        }
    }

    fn errorf(&self, msg: impl fmt::Display) -> String {
        format!("template: {}:{}: {msg}", self.parse_name, self.token[0].line)
    }

    fn next(&mut self) -> Item {
        if self.peek_count > 0 {
            self.peek_count -= 1;
        } else {
            self.token[0] = self.lex.next_item();
        }
        self.token[self.peek_count].clone()
    }

    fn backup(&mut self) {
        self.peek_count += 1;
    }

    fn backup2(&mut self, t1: Item) {
        self.token[1] = t1;
        self.peek_count = 2;
    }

    fn backup3(&mut self, t2: Item, t1: Item) {
        self.token[1] = t1;
        self.token[2] = t2;
        self.peek_count = 3;
    }

    fn peek(&mut self) -> Item {
        if self.peek_count > 0 {
            return self.token[self.peek_count - 1].clone();
        }
        self.peek_count = 1;
        self.token[0] = self.lex.next_item();
        self.token[0].clone()
    }

    fn next_non_space(&mut self) -> Item {
        loop {
            let t = self.next();
            if t.typ != T::Space {
                return t;
            }
        }
    }

    fn peek_non_space(&mut self) -> Item {
        let t = self.next_non_space();
        self.backup();
        t
    }

    fn expect(&mut self, expected: T, context: &str) -> R<Item> {
        let t = self.next_non_space();
        if t.typ != expected {
            return Err(self.unexpected(&t, context));
        }
        Ok(t)
    }

    fn unexpected(&self, token: &Item, context: &str) -> String {
        if token.typ == T::Error {
            let mut extra = String::new();
            if self.action_line != 0 && self.action_line != token.line {
                extra = format!(" in action started at {}:{}", self.parse_name, self.action_line);
                if token.val.ends_with(" action") {
                    extra = extra[" in action".len()..].to_string();
                }
            }
            return self.errorf(format!("{token}{extra}"));
        }
        self.errorf(format!("unexpected {token} in {context}"))
    }

    fn add(&mut self, root: Vec<Node>) -> R<()> {
        match self.set.get(&self.name) {
            Some(t) if !is_empty(&t.root) => {
                if !is_empty(&root) {
                    return Err(self.errorf(format!(
                        "template: multiple definition of template {}",
                        strconv::quote(&self.name)
                    )));
                }
            }
            _ => {
                self.set.insert(self.name.clone(), Tree { root });
            }
        }
        Ok(())
    }

    fn parse_top(&mut self) -> R<Vec<Node>> {
        let mut root = Vec::new();
        while self.peek().typ != T::Eof {
            if self.peek().typ == T::LeftDelim {
                let delim = self.next();
                if self.next_non_space().typ == T::Define {
                    let mut def = Parser::new("definition".into(), self.parse_name, self.lex, self.set);
                    def.parse_definition()?;
                    continue;
                }
                self.backup2(delim);
            }
            let n = self.text_or_action()?;
            match n {
                Node::End { .. } | Node::Else { .. } => return Err(self.errorf(format!("unexpected {n}"))),
                n => root.push(n),
            }
        }
        Ok(root)
    }

    fn parse_definition(&mut self) -> R<()> {
        const CONTEXT: &str = "define clause";
        let name = self.next_non_space();
        if name.typ != T::String && name.typ != T::RawString {
            return Err(self.unexpected(&name, CONTEXT));
        }
        self.name = strconv::unquote(&name.val).map_err(|_| self.errorf("invalid syntax"))?;
        self.expect(T::RightDelim, CONTEXT)?;
        let (root, end) = self.item_list()?;
        if !matches!(end, Node::End { .. }) {
            return Err(self.errorf(format!("unexpected {end} in {CONTEXT}")));
        }
        self.add(root)
    }

    fn item_list(&mut self) -> R<(Vec<Node>, Node)> {
        let mut list = Vec::new();
        while self.peek_non_space().typ != T::Eof {
            let n = self.text_or_action()?;
            if matches!(n, Node::End { .. } | Node::Else { .. }) {
                return Ok((list, n));
            }
            list.push(n);
        }
        Err(self.errorf("unexpected EOF"))
    }

    fn text_or_action(&mut self) -> R<Node> {
        let token = self.next_non_space();
        match token.typ {
            T::Text => Ok(Node::Text {
                pos: token.pos,
                text: token.val,
            }),
            T::LeftDelim => {
                self.action_line = token.line;
                let n = self.action();
                self.action_line = 0;
                n
            }
            _ => Err(self.unexpected(&token, "input")),
        }
    }

    fn action(&mut self) -> R<Node> {
        let token = self.next_non_space();
        match token.typ {
            T::Block => return self.block_control(),
            T::Break | T::Continue => return self.break_control(token),
            T::Else => return self.else_control(),
            T::End => {
                let t = self.expect(T::RightDelim, "end")?;
                return Ok(Node::End { pos: t.pos });
            }
            T::If => return self.if_control(),
            T::Range => return Ok(Node::Range(self.parse_control("range")?)),
            T::Template => return self.template_control(),
            T::With => return self.with_control(),
            _ => {}
        }
        self.backup();
        let token = self.peek();
        Ok(Node::Action {
            pos: token.pos,
            pipe: self.pipeline("command", T::RightDelim)?,
        })
    }

    fn if_control(&mut self) -> R<Node> {
        Ok(Node::If(self.parse_control("if")?))
    }

    fn with_control(&mut self) -> R<Node> {
        Ok(Node::With(self.parse_control("with")?))
    }

    fn break_control(&mut self, kw: Item) -> R<Node> {
        let what = if kw.typ == T::Break { "break" } else { "continue" };
        let t = self.next_non_space();
        if t.typ != T::RightDelim {
            return Err(self.unexpected(&t, &format!("{{{{{what}}}}}")));
        }
        if self.range_depth == 0 {
            return Err(self.errorf(format!("{{{{{what}}}}} outside {{{{range}}}}")));
        }
        Ok(if kw.typ == T::Break {
            Node::Break { pos: kw.pos }
        } else {
            Node::Continue { pos: kw.pos }
        })
    }

    fn else_control(&mut self) -> R<Node> {
        let peek = self.peek_non_space();
        if peek.typ == T::If || peek.typ == T::With {
            return Ok(Node::Else { pos: peek.pos });
        }
        let t = self.expect(T::RightDelim, "else")?;
        Ok(Node::Else { pos: t.pos })
    }

    fn parse_control(&mut self, context: &str) -> R<Branch> {
        let nvars = self.vars.len();
        if self.stack_depth + self.nest_depth >= MAX_STACK_DEPTH {
            return Err(self.errorf("max nesting depth exceeded"));
        }
        self.nest_depth += 1;
        let pipe = self.pipeline(context, T::RightDelim)?;
        if context == "range" {
            self.range_depth += 1;
        }
        let (list, next) = self.item_list()?;
        if context == "range" {
            self.range_depth -= 1;
        }
        let mut else_list = None;
        if let Node::Else { .. } = next {
            if context == "if" && self.peek().typ == T::If {
                self.next();
                else_list = Some(vec![self.if_control()?]);
            } else if context == "with" && self.peek().typ == T::With {
                self.next();
                else_list = Some(vec![self.with_control()?]);
            } else {
                let (l, next) = self.item_list()?;
                if !matches!(next, Node::End { .. }) {
                    return Err(self.errorf(format!("expected end; found {next}")));
                }
                else_list = Some(l);
            }
        }
        self.vars.truncate(nvars);
        self.nest_depth -= 1;
        Ok(Branch {
            pos: pipe.pos,
            pipe,
            list,
            else_list,
        })
    }

    fn template_name(&self, token: &Item, context: &str) -> R<String> {
        match token.typ {
            T::String | T::RawString => strconv::unquote(&token.val).map_err(|_| self.errorf("invalid syntax")),
            _ => Err(self.unexpected(token, context)),
        }
    }

    fn block_control(&mut self) -> R<Node> {
        const CONTEXT: &str = "block clause";
        let token = self.next_non_space();
        let name = self.template_name(&token, CONTEXT)?;
        let pipe = self.pipeline(CONTEXT, T::RightDelim)?;
        let mut block = Parser::new(name.clone(), self.parse_name, self.lex, self.set);
        let (root, end) = block.item_list()?;
        if !matches!(end, Node::End { .. }) {
            // Go reports this with the enclosing tree's line
            return Err(self.errorf(format!("unexpected {end} in {CONTEXT}")));
        }
        block.add(root)?;
        Ok(Node::Template {
            pos: token.pos,
            name,
            pipe: Some(pipe),
        })
    }

    fn template_control(&mut self) -> R<Node> {
        const CONTEXT: &str = "template clause";
        let token = self.next_non_space();
        let name = self.template_name(&token, CONTEXT)?;
        let mut pipe = None;
        if self.next_non_space().typ != T::RightDelim {
            self.backup();
            pipe = Some(self.pipeline(CONTEXT, T::RightDelim)?);
        }
        Ok(Node::Template {
            pos: token.pos,
            name,
            pipe,
        })
    }

    fn pipeline(&mut self, context: &str, end: T) -> R<Pipe> {
        let token = self.peek_non_space();
        let mut pipe = Pipe {
            pos: token.pos,
            is_assign: false,
            decl: Vec::new(),
            cmds: Vec::new(),
        };
        loop {
            // decls:
            let v = self.peek_non_space();
            if v.typ != T::Variable {
                break;
            }
            self.next();
            let after = self.peek();
            let next = self.peek_non_space();
            if next.typ == T::Assign || next.typ == T::Declare {
                pipe.is_assign = next.typ == T::Assign;
                self.next_non_space();
                pipe.decl.push(new_var(v.pos, &v.val));
                self.vars.push(v.val.clone());
            } else if next.typ == T::Char && next.val == "," {
                self.next_non_space();
                pipe.decl.push(new_var(v.pos, &v.val));
                self.vars.push(v.val.clone());
                if context == "range" && pipe.decl.len() < 2 {
                    match self.peek_non_space().typ {
                        T::Variable | T::RightDelim | T::RightParen => continue,
                        _ => return Err(self.errorf("range can only initialize variables")),
                    }
                }
                return Err(self.errorf(format!("too many declarations in {context}")));
            } else if after.typ == T::Space {
                self.backup3(v, after);
            } else {
                self.backup2(v);
            }
            break;
        }
        loop {
            let token = self.next_non_space();
            match token.typ {
                t if t == end => {
                    self.check_pipeline(&pipe, context)?;
                    return Ok(pipe);
                }
                T::Bool
                | T::CharConstant
                | T::Complex
                | T::Dot
                | T::Field
                | T::Identifier
                | T::Number
                | T::Nil
                | T::RawString
                | T::String
                | T::Variable
                | T::LeftParen => {
                    self.backup();
                    let c = self.command()?;
                    pipe.cmds.push(c);
                }
                _ => return Err(self.unexpected(&token, context)),
            }
        }
    }

    fn check_pipeline(&self, pipe: &Pipe, context: &str) -> R<()> {
        if pipe.cmds.is_empty() {
            return Err(self.errorf(format!("missing value for {context}")));
        }
        for (i, c) in pipe.cmds.iter().enumerate().skip(1) {
            if matches!(
                c.args[0],
                Arg::Bool { .. } | Arg::Dot { .. } | Arg::Nil { .. } | Arg::Number { .. } | Arg::String { .. }
            ) {
                return Err(self.errorf(format!("non executable command in pipeline stage {}", i + 1)));
            }
        }
        Ok(())
    }

    fn command(&mut self) -> R<Command> {
        let pos = self.peek_non_space().pos;
        let mut cmd = Command { pos, args: Vec::new() };
        loop {
            self.peek_non_space();
            if let Some(op) = self.operand()? {
                cmd.args.push(op);
            }
            let token = self.next();
            match token.typ {
                T::Space => continue,
                T::RightDelim | T::RightParen => self.backup(),
                T::Pipe => {}
                _ => return Err(self.unexpected(&token, "operand")),
            }
            break;
        }
        if cmd.args.is_empty() {
            return Err(self.errorf("empty command"));
        }
        Ok(cmd)
    }

    fn operand(&mut self) -> R<Option<Arg>> {
        let Some(node) = self.term()? else {
            return Ok(None);
        };
        if self.peek().typ != T::Field {
            return Ok(Some(node));
        }
        let pos = self.peek().pos;
        let mut field = Vec::new();
        while self.peek().typ == T::Field {
            let f = self.next().val;
            field.push(f[1..].to_string());
        }
        Ok(Some(match node {
            Arg::Field { ident, .. } => Arg::Field {
                pos,
                ident: ident.into_iter().chain(field).collect(),
            },
            Arg::Variable(v) => Arg::Variable(Var {
                pos,
                ident: v.ident.into_iter().chain(field).collect(),
            }),
            Arg::Bool { .. } | Arg::String { .. } | Arg::Number { .. } | Arg::Nil { .. } | Arg::Dot { .. } => {
                return Err(self.errorf(format!("unexpected . after term {}", strconv::quote(&node.to_string()))));
            }
            node => Arg::Chain {
                pos,
                node: Box::new(node),
                field,
            },
        }))
    }

    fn term(&mut self) -> R<Option<Arg>> {
        let token = self.next_non_space();
        let pos = token.pos;
        Ok(Some(match token.typ {
            T::Identifier => {
                if !has_function(&token.val) {
                    return Err(self.errorf(format!("function {} not defined", strconv::quote(&token.val))));
                }
                Arg::Identifier { pos, name: token.val }
            }
            T::Dot => Arg::Dot { pos },
            T::Nil => Arg::Nil { pos },
            T::Variable => {
                let v = new_var(pos, &token.val);
                if !self.vars.contains(&v.ident[0]) {
                    return Err(self.errorf(format!("undefined variable {}", strconv::quote(&v.ident[0]))));
                }
                Arg::Variable(v)
            }
            T::Field => Arg::Field {
                pos,
                ident: token.val[1..].split('.').map(str::to_string).collect(),
            },
            T::Bool => Arg::Bool {
                pos,
                val: token.val == "true",
            },
            T::CharConstant | T::Complex | T::Number => {
                let num = new_number(&token.val, token.typ).map_err(|e| self.errorf(e))?;
                Arg::Number {
                    pos,
                    num: Box::new(num),
                }
            }
            T::LeftParen => {
                if self.stack_depth + self.nest_depth >= MAX_STACK_DEPTH {
                    return Err(self.errorf("max expression depth exceeded"));
                }
                self.stack_depth += 1;
                let p = self.pipeline("parenthesized pipeline", T::RightParen);
                self.stack_depth -= 1;
                Arg::Pipe(Box::new(p?))
            }
            T::String | T::RawString => {
                let text = strconv::unquote(&token.val).map_err(|_| self.errorf("invalid syntax"))?;
                Arg::String {
                    pos,
                    quoted: token.val,
                    text,
                }
            }
            _ => {
                self.backup();
                return Ok(None);
            }
        }))
    }
}

fn new_var(pos: usize, name: &str) -> Var {
    Var {
        pos,
        ident: name.split('.').map(str::to_string).collect(),
    }
}
