//! expr-lang's parser (`parser/parser.go`): the same grammar, precedences
//! and AST shapes (optional chains, comparison chains, pipes).

use super::lex::{Tok, is_alnum, lex};

#[derive(Debug, Clone)]
pub(super) enum Node {
    Nil,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    Ident(String),
    Unary(&'static str, Box<Node>),
    Binary(&'static str, Box<Node>, Box<Node>),
    Chain(Box<Node>),
    Member {
        node: Box<Node>,
        prop: Box<Node>,
        optional: bool,
    },
    Slice {
        node: Box<Node>,
        from: Option<Box<Node>>,
        to: Option<Box<Node>>,
    },
    Call {
        callee: Box<Node>,
        args: Vec<Node>,
    },
    Builtin {
        name: &'static str,
        args: Vec<Node>,
    },
    Predicate(Box<Node>),
    Pointer(String),
    Let {
        name: String,
        value: Box<Node>,
        body: Box<Node>,
    },
    Seq(Vec<Node>),
    Cond {
        cond: Box<Node>,
        a: Box<Node>,
        b: Box<Node>,
    },
    Array(Vec<Node>),
    Map(Vec<(Node, Node)>),
}

/// Binary operators: precedence, left associative.
fn binary(op: &str) -> Option<(u16, bool)> {
    Some(match op {
        "|" => (0, true),
        "or" | "||" => (10, true),
        "and" | "&&" => (15, true),
        "==" | "!=" | "<" | ">" | ">=" | "<=" | "in" | "matches" | "contains" | "startsWith" | "endsWith" => (20, true),
        ".." => (25, true),
        "+" | "-" => (30, true),
        "*" | "/" | "%" => (60, true),
        "**" | "^" => (100, false),
        "??" => (500, true),
        _ => return None,
    })
}

fn unary(op: &str) -> Option<(&'static str, u16)> {
    Some(match op {
        "not" => ("not", 50),
        "!" => ("!", 50),
        "-" => ("-", 90),
        "+" => ("+", 90),
        _ => return None,
    })
}

/// The operator's name as a `&'static str`.
fn intern(op: &str) -> &'static str {
    const OPS: [&str; 25] = [
        "|",
        "or",
        "||",
        "and",
        "&&",
        "==",
        "!=",
        "<",
        ">",
        ">=",
        "<=",
        "in",
        "matches",
        "contains",
        "startsWith",
        "endsWith",
        "..",
        "+",
        "-",
        "*",
        "/",
        "%",
        "**",
        "^",
        "??",
    ];
    OPS.iter().find(|o| **o == op).copied().unwrap_or("??")
}

fn is_comparison(op: &str) -> bool {
    matches!(op, "<" | ">" | ">=" | "<=")
}

fn negatable(op: &str) -> bool {
    matches!(op, "contains" | "matches" | "startsWith" | "endsWith" | "in")
}

/// Argument kinds of the predicate builtins.
#[derive(Clone, Copy, PartialEq)]
enum Arg {
    Expr,
    Pred,
    OptPred,
    OptExpr,
}

fn predicate_args(name: &str) -> Option<&'static [Arg]> {
    use Arg::*;
    Some(match name {
        "all" | "none" | "any" | "one" | "filter" | "map" | "find" | "findIndex" | "findLast" | "findLastIndex"
        | "groupBy" => &[Expr, Pred],
        "count" | "sum" => &[Expr, OptPred],
        "sortBy" | "reduce" => &[Expr, Pred, OptExpr],
        _ => return None,
    })
}

/// expr-lang's builtins (`builtin.Builtins`), in its order.
pub(super) const BUILTINS: &[&str] = &[
    "all",
    "none",
    "any",
    "one",
    "filter",
    "map",
    "find",
    "findIndex",
    "findLast",
    "findLastIndex",
    "count",
    "sum",
    "groupBy",
    "sortBy",
    "reduce",
    "len",
    "type",
    "abs",
    "ceil",
    "floor",
    "round",
    "int",
    "float",
    "string",
    "trim",
    "trimPrefix",
    "trimSuffix",
    "upper",
    "lower",
    "split",
    "splitAfter",
    "replace",
    "repeat",
    "join",
    "indexOf",
    "lastIndexOf",
    "hasPrefix",
    "hasSuffix",
    "max",
    "min",
    "mean",
    "median",
    "toJSON",
    "fromJSON",
    "toBase64",
    "fromBase64",
    "now",
    "duration",
    "date",
    "timezone",
    "first",
    "last",
    "get",
    "take",
    "keys",
    "values",
    "toPairs",
    "fromPairs",
    "reverse",
    "uniq",
    "concat",
    "flatten",
    "sort",
    "bitand",
    "bitor",
    "bitxor",
    "bitnand",
    "bitshl",
    "bitshr",
    "bitushr",
    "bitnot",
];

/// A builtin CoreDNS's programs can call: all but `type`
/// (`expr.DisableBuiltin("type")`, the environment's `type()` wins).
pub(super) fn builtin(name: &str) -> Option<&'static str> {
    BUILTINS.iter().find(|b| **b == name && name != "type").copied()
}

/// `conf.DefaultMaxNodes`.
const MAX_NODES: usize = 10_000;
/// Nesting limit (KernDNS's: the passes over the tree recurse, on a stack
/// [`grow`] extends).
pub(super) const MAX_DEPTH: usize = 1000;

/// Run `f` with at least 128 KiB of stack left (deep trees recurse).
pub(super) fn grow<T>(f: impl FnOnce() -> T) -> T {
    stacker::maybe_grow(128 * 1024, 2 * 1024 * 1024, f)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    /// Predicate nesting (where `#` and `.field` are pointers).
    depth: usize,
    nesting: usize,
    nodes: usize,
}

pub(super) fn parse(src: &str) -> Result<Node, String> {
    let mut p = Parser {
        toks: lex(src)?,
        pos: 0,
        depth: 0,
        nesting: 0,
        nodes: 0,
    };
    let n = p.sequence()?;
    if *p.cur() != Tok::Eof {
        return Err(format!("unexpected token {}", p.cur()));
    }
    Ok(n)
}

type R = Result<Node, String>;

impl Parser {
    fn cur(&self) -> &Tok {
        &self.toks[self.pos.min(self.toks.len() - 1)]
    }

    fn next(&mut self) -> Result<(), String> {
        if *self.cur() == Tok::Eof {
            return Err("unexpected end of expression".into());
        }
        self.pos += 1;
        Ok(())
    }

    fn unexpected(&self) -> String {
        format!("unexpected token {}", self.cur())
    }

    fn expect_op(&mut self, op: &str) -> Result<(), String> {
        if self.cur().is_op(op) {
            self.next()
        } else {
            Err(self.unexpected())
        }
    }

    fn expect_bracket(&mut self, c: char) -> Result<(), String> {
        if self.cur().is_bracket(c) {
            self.next()
        } else {
            Err(self.unexpected())
        }
    }

    fn node(&mut self, n: Node) -> R {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err("compilation failed: expression exceeds maximum allowed nodes".into());
        }
        Ok(n)
    }

    fn enter(&mut self) -> Result<(), String> {
        self.nesting += 1;
        if self.nesting > MAX_DEPTH {
            return Err(format!("expression nested deeper than {MAX_DEPTH} levels"));
        }
        Ok(())
    }

    fn sequence(&mut self) -> R {
        let mut nodes = vec![self.expression(0)?];
        while self.cur().is_op(";") {
            self.next()?;
            if *self.cur() == Tok::Eof {
                break;
            }
            nodes.push(self.expression(0)?);
        }
        if nodes.len() == 1 {
            return Ok(nodes.pop().expect("node"));
        }
        self.node(Node::Seq(nodes))
    }

    fn expression(&mut self, prec: u16) -> R {
        self.enter()?;
        let n = grow(|| self.expression_inner(prec));
        self.nesting -= 1;
        n
    }

    fn expression_inner(&mut self, prec: u16) -> R {
        if prec == 0 && self.cur().is_op("let") {
            return self.variable_declaration();
        }
        if prec == 0 && self.cur().is_op("if") {
            return self.conditional_if();
        }
        let mut left = self.primary()?;
        let mut prev = "";
        while let Tok::Op(mut op) = self.cur().clone() {
            let mut negate = false;
            if op == "not" {
                match self.toks.get(self.pos + 1).cloned() {
                    Some(Tok::Op(n)) if negatable(&n) => {
                        if binary(&n).is_some_and(|(p, _)| p >= prec) {
                            negate = true;
                            self.next()?;
                            op = n;
                        } else {
                            break;
                        }
                    }
                    Some(t) => return Err(format!("unexpected token {t}")),
                    None => return Err("unexpected end of expression".into()),
                }
            }
            let Some((p, left_assoc)) = binary(&op) else { break };
            if p < prec {
                break;
            }
            self.next()?;
            let op = intern(&op);
            if op == "|" {
                let Tok::Ident(name) = self.cur().clone() else {
                    return Err(self.unexpected());
                };
                self.next()?;
                left = self.call(&name, vec![left], true)?;
                prev = op;
                continue;
            }
            if prev == "??" && op != "??" {
                return Err(format!(
                    "Operator ({op}) and coalesce expressions (??) cannot be mixed. Wrap either by parentheses."
                ));
            }
            if is_comparison(op) {
                left = self.comparison(left, op, p)?;
                prev = op;
                continue;
            }
            let right = self.expression(if left_assoc { p + 1 } else { p })?;
            left = self.node(Node::Binary(op, Box::new(left), Box::new(right)))?;
            if negate {
                left = self.node(Node::Unary("not", Box::new(left)))?;
            }
            prev = op;
        }
        if prec == 0 {
            left = self.conditional(left)?;
        }
        Ok(left)
    }

    fn variable_declaration(&mut self) -> R {
        self.expect_op("let")?;
        let Tok::Ident(name) = self.cur().clone() else {
            return Err(self.unexpected());
        };
        self.next()?;
        self.expect_op("=")?;
        let value = self.expression(0)?;
        self.expect_op(";")?;
        let body = self.sequence()?;
        self.node(Node::Let {
            name,
            value: Box::new(value),
            body: Box::new(body),
        })
    }

    fn conditional_if(&mut self) -> R {
        self.next()?;
        let cond = self.expression(0)?;
        self.expect_bracket('{')?;
        let a = self.sequence()?;
        self.expect_bracket('}')?;
        self.expect_op("else")?;
        let b = if self.cur().is_op("if") {
            self.enter()?;
            let b = self.conditional_if()?;
            self.nesting -= 1;
            b
        } else {
            self.expect_bracket('{')?;
            let b = self.sequence()?;
            self.expect_bracket('}')?;
            b
        };
        Ok(Node::Cond {
            cond: Box::new(cond),
            a: Box::new(a),
            b: Box::new(b),
        })
    }

    fn conditional(&mut self, mut node: Node) -> R {
        while self.cur().is_op("?") {
            self.next()?;
            let (a, b) = if !self.cur().is_op(":") {
                let a = self.expression(0)?;
                self.expect_op(":")?;
                (a, self.expression(0)?)
            } else {
                self.next()?;
                (node.clone(), self.expression(0)?)
            };
            node = self.node(Node::Cond {
                cond: Box::new(node),
                a: Box::new(a),
                b: Box::new(b),
            })?;
        }
        Ok(node)
    }

    fn comparison(&mut self, mut left: Node, mut op: &'static str, prec: u16) -> R {
        let mut root: Option<Node> = None;
        loop {
            let right = self.expression(prec + 1)?;
            let cmp = self.node(Node::Binary(op, Box::new(left), Box::new(right.clone())))?;
            root = Some(match root {
                None => cmp,
                Some(r) => self.node(Node::Binary("&&", Box::new(r), Box::new(cmp)))?,
            });
            left = right;
            match self.cur() {
                Tok::Op(o) if is_comparison(o) => {
                    op = intern(o);
                    self.next()?;
                }
                _ => break,
            }
        }
        Ok(root.expect("comparison"))
    }

    fn primary(&mut self) -> R {
        let tok = self.cur().clone();
        if let Tok::Op(o) = &tok
            && let Some((op, p)) = unary(o)
        {
            self.next()?;
            let e = self.expression(p)?;
            let n = self.node(Node::Unary(op, Box::new(e)))?;
            return self.postfix(n);
        }
        if tok.is_bracket('(') {
            self.next()?;
            let e = self.sequence()?;
            self.expect_bracket(')')?;
            return self.postfix(e);
        }
        if self.depth > 0 && (tok.is_op("#") || tok.is_op(".")) {
            let mut name = String::new();
            if tok.is_op("#") {
                self.next()?;
                if let Tok::Ident(id) = self.cur().clone() {
                    name = id;
                    self.next()?;
                }
            }
            let n = self.node(Node::Pointer(name))?;
            return self.postfix(n);
        }
        if tok.is_op("::") {
            self.next()?;
            let Tok::Ident(name) = self.cur().clone() else {
                return Err(self.unexpected());
            };
            self.next()?;
            let n = self.call(&name, Vec::new(), false)?;
            return self.postfix(n);
        }
        self.secondary()
    }

    fn secondary(&mut self) -> R {
        let tok = self.cur().clone();
        let node = match tok {
            Tok::Ident(id) => {
                self.next()?;
                match id.as_str() {
                    "true" => return self.node(Node::Bool(true)),
                    "false" => return self.node(Node::Bool(false)),
                    "nil" => return self.node(Node::Nil),
                    _ => {}
                }
                if self.cur().is_bracket('(') {
                    self.call(&id, Vec::new(), true)?
                } else {
                    self.node(Node::Ident(id))?
                }
            }
            Tok::Number(raw) => {
                self.next()?;
                let n = number(&raw)?;
                return self.node(n);
            }
            Tok::Str(s) => {
                self.next()?;
                self.node(Node::Str(s))?
            }
            Tok::Bytes(b) => {
                self.next()?;
                self.node(Node::Bytes(b))?
            }
            Tok::Bracket('[') => self.array()?,
            Tok::Bracket('{') => self.map()?,
            _ => return Err(self.unexpected()),
        };
        self.postfix(node)
    }

    fn call(&mut self, name: &str, args: Vec<Node>, _check_overrides: bool) -> R {
        // Only `type` is both an environment name and a builtin, and it is
        // disabled, so overrides never change the choice here.
        if let Some(spec) = predicate_args(name) {
            let name = builtin(name).expect("predicate");
            self.expect_bracket('(')?;
            let mut args = args;
            let rest = &spec[args.len()..];
            for (i, arg) in rest.iter().enumerate() {
                let optional = matches!(arg, Arg::OptPred | Arg::OptExpr);
                if self.cur().is_bracket(')') {
                    if optional {
                        break;
                    }
                    return Err(format!("expected at least {} arguments", rest.len()));
                }
                if i > 0 {
                    self.expect_op(",")?;
                }
                let n = match arg {
                    Arg::Expr | Arg::OptExpr => self.expression(0)?,
                    Arg::Pred | Arg::OptPred => self.predicate()?,
                };
                args.push(n);
            }
            if self.cur().is_op(",") {
                self.next()?;
            }
            self.expect_bracket(')')?;
            return self.node(Node::Builtin { name, args });
        }
        if let Some(name) = builtin(name) {
            let args = self.arguments(args)?;
            return self.node(Node::Builtin { name, args });
        }
        let callee = self.node(Node::Ident(name.to_string()))?;
        let args = self.arguments(args)?;
        self.node(Node::Call {
            callee: Box::new(callee),
            args,
        })
    }

    fn arguments(&mut self, mut args: Vec<Node>) -> Result<Vec<Node>, String> {
        let offset = args.len();
        self.expect_bracket('(')?;
        while !self.cur().is_bracket(')') {
            if args.len() > offset {
                self.expect_op(",")?;
            }
            if self.cur().is_bracket(')') {
                break;
            }
            args.push(self.expression(0)?);
        }
        self.expect_bracket(')')?;
        Ok(args)
    }

    fn predicate(&mut self) -> R {
        let braces = self.cur().is_bracket('{');
        if braces {
            self.next()?;
        }
        self.depth += 1;
        let node = if braces {
            self.sequence()
        } else {
            let n = self.expression(0);
            if n.is_ok() && self.cur().is_op(";") {
                Err("wrap predicate with brackets { and }".to_string())
            } else {
                n
            }
        };
        self.depth -= 1;
        let node = node?;
        if braces {
            self.expect_bracket('}')?;
        }
        self.node(Node::Predicate(Box::new(node)))
    }

    fn array(&mut self) -> R {
        self.expect_bracket('[')?;
        let mut nodes = Vec::new();
        while !self.cur().is_bracket(']') {
            if !nodes.is_empty() {
                self.expect_op(",")?;
                if self.cur().is_bracket(']') {
                    break;
                }
            }
            nodes.push(self.expression(0)?);
        }
        self.expect_bracket(']')?;
        self.node(Node::Array(nodes))
    }

    fn map(&mut self) -> R {
        self.expect_bracket('{')?;
        let mut pairs = Vec::new();
        while !self.cur().is_bracket('}') {
            if !pairs.is_empty() {
                self.expect_op(",")?;
                if self.cur().is_bracket('}') {
                    break;
                }
                if self.cur().is_op(",") {
                    return Err(self.unexpected());
                }
            }
            let key = match self.cur().clone() {
                Tok::Number(s) | Tok::Str(s) | Tok::Ident(s) => {
                    self.next()?;
                    self.node(Node::Str(s))?
                }
                Tok::Bracket('(') => self.expression(0)?,
                t => {
                    return Err(format!(
                        "a map key must be a quoted string, a number, a identifier, or an expression enclosed in parentheses (unexpected token {t})"
                    ));
                }
            };
            self.expect_op(":")?;
            let value = self.expression(0)?;
            self.nodes += 1;
            pairs.push((key, value));
        }
        self.expect_bracket('}')?;
        self.node(Node::Map(pairs))
    }

    fn postfix(&mut self, mut node: Node) -> R {
        loop {
            let tok = self.cur().clone();
            let optional = tok.is_op("?.");
            let index = if tok.is_op(".") || optional {
                self.next()?;
                if optional && self.cur().is_bracket('[') {
                    true
                } else {
                    let prop = self.cur().clone();
                    self.next()?;
                    let name = match prop {
                        Tok::Ident(s) => s,
                        Tok::Op(s) if valid_identifier(&s) => s,
                        _ => return Err("expected name".into()),
                    };
                    let prop = self.node(Node::Str(name))?;
                    let chain = matches!(node, Node::Chain(_));
                    if let Node::Chain(inner) = node {
                        node = *inner;
                    }
                    let member = Node::Member {
                        node: Box::new(node),
                        prop: Box::new(prop),
                        optional,
                    };
                    self.nodes += 1;
                    node = if self.cur().is_bracket('(') {
                        let args = self.arguments(Vec::new())?;
                        self.node(Node::Call {
                            callee: Box::new(member),
                            args,
                        })?
                    } else {
                        member
                    };
                    if chain || optional {
                        node = self.node(Node::Chain(Box::new(node)))?;
                    }
                    false
                }
            } else {
                tok.is_bracket('[')
            };
            if !index {
                if tok.is_op(".") || optional {
                    continue;
                }
                break;
            }
            // `[`, possibly after `?.`
            self.next()?;
            if self.cur().is_op(":") {
                self.next()?;
                let to = if self.cur().is_bracket(']') {
                    None
                } else {
                    Some(Box::new(self.expression(0)?))
                };
                node = self.node(Node::Slice {
                    node: Box::new(node),
                    from: None,
                    to,
                })?;
                self.expect_bracket(']')?;
                continue;
            }
            let from = self.expression(0)?;
            if self.cur().is_op(":") {
                self.next()?;
                let to = if self.cur().is_bracket(']') {
                    None
                } else {
                    Some(Box::new(self.expression(0)?))
                };
                node = self.node(Node::Slice {
                    node: Box::new(node),
                    from: Some(Box::new(from)),
                    to,
                })?;
                self.expect_bracket(']')?;
                continue;
            }
            node = self.node(Node::Member {
                node: Box::new(node),
                prop: Box::new(from),
                optional,
            })?;
            if optional {
                node = self.node(Node::Chain(Box::new(node)))?;
            }
            self.expect_bracket(']')?;
        }
        Ok(node)
    }
}

fn valid_identifier(s: &str) -> bool {
    let mut cs = s.chars();
    cs.next().is_some_and(|c| c == '_' || c == '$' || c.is_alphabetic()) && cs.all(is_alnum)
}

/// A number literal, the way the parser converts it.
fn number(raw: &str) -> Result<Node, String> {
    let v = raw.replace('_', "");
    let lower = v.to_ascii_lowercase();
    let int = |digits: &str, radix: u32, what: &str| -> Result<Node, String> {
        i64::from_str_radix(digits, radix)
            .map(Node::Int)
            .map_err(|_| format!("invalid {what} literal: strconv.ParseInt: parsing {v:?}: invalid syntax"))
    };
    if lower.starts_with("0x") {
        return int(&v[2..], 16, "hex");
    }
    if lower.contains(['.', 'e']) {
        return match v.parse::<f64>() {
            Ok(f) if f.is_finite() => Ok(Node::Float(f)),
            _ => Err(format!(
                "invalid float literal: strconv.ParseFloat: parsing {v:?}: invalid syntax"
            )),
        };
    }
    if lower.starts_with("0b") {
        return int(&v[2..], 2, "binary");
    }
    if lower.starts_with("0o") {
        return int(&v[2..], 8, "octal");
    }
    int(&v, 10, "integer")
}
