//! Go's `text/template`, for the `template` plugin: a port of Go's
//! `text/template` and `text/template/parse` (go1.27) and the parts of
//! `fmt` and `strconv` they use, evaluated over the data CoreDNS gives
//! its templates.
//!
//! The whole language is supported: text and actions with `{{-` / `-}}`
//! trimming and comments, pipelines and parenthesized pipelines,
//! variables (`$x := ...`, `$x = ...`), `if` / `else if`, `range` (with
//! `$i, $v :=`, `else`, `break`, `continue`, over slices, maps and
//! integers), `with` / `else with`, `define`, `template` and `block`, and
//! all builtin functions (`and`, `or`, `not`, `len`, `index`, `slice`,
//! `print`, `printf`, `println`, `html`, `js`, `urlquery`, `eq`, `ne`,
//! `lt`, `le`, `gt`, `ge`, `call`) plus CoreDNS's `parseInt`
//! (`strconv.ParseUint`). Parse and execution errors have Go's texts and
//! positions.
//!
//! The data is CoreDNS's `*templateData`: `.Zone`, `.Name`, `.Regex`,
//! `.Match`, `.Group`, `.Class`, `.Type`, `.Remote`, `.Var`, the method
//! `.Meta`, `.Question` (a `*dns.Question`) and `.Message`, the request
//! as miekg/dns's `*dns.Msg`: its header fields (`.Id`, `.Opcode`,
//! `.RecursionDesired`, ...), `.Question`, `.Answer`, `.Ns` and `.Extra`
//! with the records' `Hdr`, type-specific fields (A, AAAA, CNAME, NS,
//! PTR, DNAME, MX, TXT, SRV, SOA, OPT and its EDNS0 options) and the
//! methods `String`, `Len`, `IsEdns0`, `Header`, `UDPSize`, `Do`, ... .
//! Values print as Go's `fmt` prints them (`String` methods, structs,
//! maps, `%v` of floats).
//!
//! Differences from Go: records of other types only have `Hdr` (their
//! `String` is KernDNS's presentation format); EDNS0 options miekg has
//! other types for (`EXPIRE`, `TCP_KEEPALIVE`, ...) are `EDNS0_LOCAL`;
//! pointers print as a fixed address; `\x` escapes and `slice` results
//! that aren't UTF-8 become U+FFFD; and so that a template can't overflow
//! the stack, a template allows 100 nested parentheses and control
//! structures together (Go: 10000 parentheses, no limit on control
//! structures), execution 100 nested `{{template}}` calls (Go: 100000)
//! and 300 nested control structures and calls across templates.
//!
//! `go/gotmplcases` runs the test cases through Go's `text/template` with
//! CoreDNS's data (`testdata/gotmpl.json`).

mod data;
mod dns;
mod exec;
mod fmt;
mod funcs;
mod lex;
mod parse;
mod strconv;
mod value;

use std::collections::HashMap;

use kerndns_core::proto::op::Message;
use kerndns_core::proto::rr::{DNSClass, RecordType};

pub use dns::Question;

/// A parsed template, with the templates it defines.
#[derive(Debug, Clone)]
pub struct Template {
    name: String,
    text: String,
    trees: parse::TreeSet,
}

/// The data a template is executed with, like `templateData`.
pub struct Data<'a> {
    pub zone: String,
    pub name: String,
    pub regex: String,
    pub matches: Vec<String>,
    pub group: HashMap<String, String>,
    pub class: String,
    pub typ: String,
    /// The request (`.Message`).
    pub message: Option<&'a Message>,
    pub question: Option<Question>,
    pub remote: String,
    pub meta: Option<&'a HashMap<String, String>>,
    /// The values of the template's `var` options (`.Var`).
    pub vars: Vec<(String, crate::expr::Value)>,
}

impl Template {
    /// Parse `text`, like `template.New(name).Funcs(...).Parse(text)`.
    pub fn parse(name: &str, text: &str) -> Result<Template, String> {
        let trees = parse::Parser::parse(name, text)?;
        Ok(Template {
            name: name.to_string(),
            text: text.to_string(),
            trees,
        })
    }

    /// Run the template, like `Template.Execute`.
    pub fn execute(&self, data: &Data<'_>) -> Result<String, String> {
        let ctx = data::Ctx::new(data);
        exec::State::new(&self.text, &self.name, &self.trees, &ctx).execute()
    }
}

impl std::fmt::Display for Template {
    /// The template as Go's `Tree.Root.String()` prints it: actions
    /// normalized, trim markers and comments dropped.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.trees.get(&self.name) {
            Some(t) => parse::write_list(f, &t.root),
            None => Ok(()),
        }
    }
}

/// Go's `dns.ClassToString` for the query class, empty if unknown.
pub fn class_name(c: DNSClass) -> String {
    match u16::from(c) {
        1 => "IN".into(),
        2 => "CS".into(),
        3 => "CH".into(),
        4 => "HS".into(),
        254 => "NONE".into(),
        255 => "ANY".into(),
        _ => String::new(),
    }
}

/// Go's `dns.TypeToString`, empty if unknown.
pub fn type_name(t: RecordType) -> String {
    match t {
        RecordType::Unknown(_) => String::new(),
        t => t.to_string(),
    }
}
