//! expr-lang (github.com/expr-lang/expr v1.17.8, the version CoreDNS
//! v1.15.0 pins) for CoreDNS's `view` expressions and `template`'s
//! `var`/`expr` options, over the environment of
//! `plugin/pkg/expression.DefaultEnv` (`type()`, `name()`, `class()`,
//! `proto()`, `size()`, `client_ip()`, `port()`, `id()`, `opcode()`,
//! `do()`, `bufsize()`, `server_ip()`, `server_port()`, `incidr(ip, cidr)`,
//! `metadata(label)`) and, with a [`Scope`], `template`'s variables and
//! `group()`.
//!
//! The whole language: literals (numbers in every base, strings with
//! escapes, raw strings, `b'bytes'`, arrays, maps), every operator with
//! expr-lang's precedences (`in`, `matches`, `contains`, `startsWith`,
//! `endsWith` and their `not` forms, `..`, `??`, `?:`, `|` pipes,
//! comparison chains, `**`), member access and optional chaining (`?.`),
//! indexing and slices, `let`, `if`/`else`, sequences (`;`), closures with
//! `#`, `#index`, `#acc` and `.field`, and every builtin but `type`
//! (CoreDNS disables it: the environment's `type()` wins), including the
//! date/time ones and the methods of the values they return.
//!
//! Like expr-lang, programs are type checked against the environment when
//! they are compiled (`'x' + 1`, unknown names, wrong arguments are
//! compile errors) and the optimizer's constant folding applies (`1 % 0`
//! is a compile error, `x and false` never evaluates `x`); runtime errors
//! are `Err` from `run`. Values print like Go's `fmt` (`string(1e6)` is
//! `1e+06`, maps print as `map[a:1]`).
//!
//! Not supported (compile errors): `$env`, function or method values
//! (`len` or `t.Year` without calling them), and nesting deeper than
//! [`parse::MAX_DEPTH`] levels.

mod check;
mod eval;
mod fold;
mod gotime;
mod json;
mod lex;
mod parse;
mod types;
mod value;

#[cfg(test)]
mod tests;

use std::collections::HashMap;

use kerndns_core::{Context, Request};

pub use types::Type;
pub use value::{Map, MapKind, Value, format_float, format_value};

/// Names a program may use besides the environment: `template`'s
/// variables (in declaration order, with the type CoreDNS gives each, see
/// [`Program::result_type`]) and its `group()` function.
#[derive(Debug, Default, Clone)]
pub struct Scope {
    pub vars: Vec<(String, Type)>,
    pub group: bool,
}

impl Scope {
    /// Whether `name` can't be a variable: an environment function, a
    /// builtin, not an identifier to expr-lang (a keyword), `group`, or a
    /// variable already declared.
    pub fn reserved(&self, name: &str) -> bool {
        const ENV: [&str; 15] = [
            "type",
            "name",
            "class",
            "proto",
            "size",
            "client_ip",
            "port",
            "id",
            "opcode",
            "do",
            "bufsize",
            "server_ip",
            "server_port",
            "incidr",
            "metadata",
        ];
        ENV.contains(&name)
            || parse::BUILTINS.contains(&name)
            || !matches!(parse::parse(name), Ok(parse::Node::Ident(n)) if n == name)
            || (self.group && name == "group")
            || self.vars.iter().any(|(n, _)| n == name)
    }
}

/// A compiled expression.
#[derive(Debug)]
pub struct Program {
    expr: eval::Expr,
    ty: Type,
    slots: usize,
}

/// Values for a program's [`Scope`] at run time.
#[derive(Default)]
pub struct Env<'a> {
    /// Variable values, in the scope's order (later ones may be missing
    /// while they are computed).
    pub vars: &'a [Value],
    /// The capture groups for `group()`, by index (`"0"`, `"1"`, ...) and name.
    pub groups: Option<&'a HashMap<String, String>>,
}

impl Program {
    /// Compile with the environment functions only (`view`).
    pub fn compile(src: &str) -> Result<Program, String> {
        Program::compile_in(src, &Scope::default())
    }

    /// Compile with the variables and functions of `scope` (`template`).
    pub fn compile_in(src: &str, scope: &Scope) -> Result<Program, String> {
        let tree = parse::parse(src)?;
        let mut c = check::Checker::new(scope);
        let (ty, expr) = c.check(&tree)?;
        let expr = fold::optimize(expr)?;
        Ok(Program {
            expr,
            ty,
            slots: c.slots,
        })
    }

    /// The type a `template` variable holding the result has: the
    /// result's static type when it is a concrete one, `*interface {}`
    /// (CoreDNS's `new(any)`) when it is not known.
    pub fn result_type(&self) -> Type {
        self.ty.for_variable()
    }

    /// The result's static type as Go prints it (`reflect.Type.String()`,
    /// `<nil>` when unknown).
    pub fn type_name(&self) -> String {
        self.ty.go_name()
    }

    /// Evaluate; runtime errors are `Err`.
    pub fn run(&self, ctx: &Context, req: &Request) -> Result<Value, String> {
        self.run_in(ctx, req, &Env::default())
    }

    /// Evaluate with the values of the program's scope.
    pub fn run_in(&self, ctx: &Context, req: &Request, env: &Env<'_>) -> Result<Value, String> {
        eval::run(&self.expr, self.slots, ctx, req, env)
    }
}
