use std::sync::Arc;

use super::gotime::TEST_LOCAL;
use super::*;
use crate::testutil::query;
use kerndns_core::proto::op::Message;
use kerndns_core::proto::rr::RecordType;
use kerndns_core::request::Protocol;
use serde_json::{Value as J, json};

fn utc() {
    TEST_LOCAL.with(|t| *t.borrow_mut() = Some(("UTC".into(), jiff::tz::TimeZone::UTC)));
}

fn run(src: &str) -> Result<Value, String> {
    utc();
    let mut ctx = Context::new(".", "dns://:53");
    ctx.metadata.insert("view/name".into(), "v1".into());
    let req = query("one.example.split-name.", RecordType::AAAA, "10.0.0.7:4242");
    Program::compile(src)?.run(&ctx, &req)
}

fn s(x: &str) -> Value {
    Value::Str(x.into())
}

#[test]
fn evaluates_view_expressions() {
    let t = Value::Bool(true);
    let f = Value::Bool(false);
    assert_eq!(run("type() == 'AAAA'"), Ok(t.clone()));
    assert_eq!(run("type() in ['A', 'AAAA']"), Ok(t.clone()));
    assert_eq!(run("type() not in ['A', 'AAAA']"), Ok(f.clone()));
    assert_eq!(run(r"name() matches '^one\\..*\\.split-name\\.$'"), Ok(t.clone()));
    assert_eq!(run("incidr(client_ip(), '10.0.0.0/24')"), Ok(t.clone()));
    assert_eq!(run("incidr(client_ip(), '2001:db8::/32')"), Ok(f.clone()));
    assert_eq!(run("metadata('view/name') == 'v1' && !do()"), Ok(t.clone()));
    assert_eq!(run("port() == '4242' and bufsize() >= 512"), Ok(t.clone()));
    assert_eq!(
        run("name() endsWith 'split-name.' or 1 % 0 == 1"),
        Err("integer divide by zero".into())
    );
    assert_eq!(run("client_ip() | incidr('10.0.0.0/8')"), Ok(t));
    assert!(run("type() == 1 + ").is_err());
}

#[test]
fn rejects_at_compile_time() {
    for bad in [
        "invalid expression",
        "nope()",
        "name",
        "incidr('a')",
        "1 + 'x'",
        "name() == 1",
        "!1",
        "name() matches '('",
        "#",
        "'abc'[0]",
        "{a: 1}[1]",
        "len(1)",
        "incidr(1, 2)",
        "'' ?: 'y'",
        "type(1)",
        "1 % 0",
        "1 ?? 2 + 3",
        "let len = 1; len",
        "date('2024-01-02').Month() == 1",
        "duration('1h') + 1",
        "map([1], #acc)",
    ] {
        assert!(Program::compile(bad).is_err(), "{bad}");
    }
}

#[test]
fn language() {
    let l = |v: Vec<Value>| Value::List(v);
    let i = Value::Int;
    let cases: &[(&str, Value)] = &[
        ("1 + 2 * 3", i(7)),
        ("7 / 2", Value::Float(3.5)),
        ("2 ** 3 ** 2", Value::Float(512.0)),
        ("-2 ** 2", Value::Float(-4.0)),
        ("1 < 2 < 3", Value::Bool(true)),
        ("1..3", l(vec![i(1), i(2), i(3)])),
        ("[1, 2, 3][1:]", l(vec![i(2), i(3)])),
        ("'hello'[1:3]", s("el")),
        ("{a: {b: 2}}.a.b", i(2)),
        ("{a: nil}.a?.b ?? 'd'", s("d")),
        ("let x = 2; x * x", i(4)),
        ("if false { 1 } else if true { 2 } else { 3 }", i(2)),
        ("name() | upper() | trimSuffix('.')", s("ONE.EXAMPLE.SPLIT-NAME")),
        ("map([{n: 2}, {n: 1}], .n)", l(vec![i(2), i(1)])),
        ("reduce(1..4, #acc * #)", i(24)),
        ("sortBy(['bb', 'a', 'ccc'], len(#))", l(vec![s("a"), s("bb"), s("ccc")])),
        ("string(groupBy([1, 2, 3], # % 2))", s("map[0:[2] 1:[1 3]]")),
        ("string({b: [1.5, nil], a: 1e6})", s("map[a:1e+06 b:[1.5 <nil>]]")),
        (
            "toJSON({a: [1, 'x<']})",
            s("{\n  \"a\": [\n    1,\n    \"x\\u003c\"\n  ]\n}"),
        ),
        ("fromJSON('{\"a\": [1]}').a[0]", Value::Float(1.0)),
        ("fromBase64(toBase64('hi'))", s("hi")),
        ("string(duration('1h1m1.5s'))", s("1h1m1.5s")),
        (
            "date('2024-01-02T15:04:05+02:00').Format('Mon Jan 2 15:04 -0700')",
            s("Tue Jan 2 15:04 +0200"),
        ),
        (
            "string(date('2024-01-02') + duration('36h'))",
            s("2024-01-03 12:00:00 +0000 UTC"),
        ),
        ("date('2024-01-02').Weekday().String()", s("Tuesday")),
        ("bitshr(-16, 2)", i(-4)),
        ("incidr('bad', '1.0.0.0/8') and false", Value::Bool(false)),
        ("true and fromJSON('1')", Value::Float(1.0)),
    ];
    for (src, want) in cases {
        assert_eq!(run(src).as_ref(), Ok(want), "{src}");
    }
}

#[test]
fn runtime_errors() {
    for bad in [
        "incidr('notanip', '10.0.0.0/8')",
        "incidr(client_ip(), '10.0.0.0/33')",
        "int('x')",
        "[1][5]",
        "repeat('a', -1)",
        "fromJSON('{')",
        "{a: nil}.a.b",
        "reduce([], # + #acc)",
        "1..1000000",
        "date('bad')",
    ] {
        assert!(run(bad).is_err(), "{bad}");
    }
}

#[test]
fn scope_variables_and_groups() {
    let mut scope = Scope {
        vars: Vec::new(),
        group: true,
    };
    let a = Program::compile_in("1", &scope).unwrap();
    assert_eq!(a.type_name(), "int");
    scope.vars.push(("a".into(), a.result_type()));
    let b = Program::compile_in("a + 1", &scope).unwrap();
    scope.vars.push(("b".into(), b.result_type()));
    assert!(Program::compile_in("'x' + b", &scope).is_err());
    assert!(Program::compile_in("undefined", &scope).is_err());
    // an unknown type is CoreDNS's new(any): no member access, no function arguments
    let u = Program::compile_in("true ? 1 : 'a'", &scope).unwrap();
    scope.vars.push(("u".into(), u.result_type()));
    assert!(Program::compile_in("u.x", &scope).is_err());
    assert!(Program::compile_in("upper(u)", &scope).is_err());
    assert!(Program::compile_in("u + 1", &scope).is_ok());
    let g = Program::compile_in("group('n') + group(0) + group(9)", &scope).unwrap();
    assert!(scope.reserved("a") && scope.reserved("group") && scope.reserved("len"));
    assert!(scope.reserved("name") && scope.reserved("true") && scope.reserved("let"));
    assert!(!scope.reserved("c"));

    let ctx = Context::new(".", "dns://:53");
    let req = query("2.example.", RecordType::A, "10.0.0.7:4242");
    let groups: HashMap<String, String> = [("0", "2.example."), ("1", "2"), ("n", "2")]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let vals = [Value::Int(1)];
    let env = Env {
        vars: &vals,
        groups: Some(&groups),
    };
    assert_eq!(b.run_in(&ctx, &req, &env), Ok(Value::Int(2)));
    assert_eq!(g.run_in(&ctx, &req, &env), Ok(s("22.example.")));
}

#[test]
fn deep_nesting_is_an_error() {
    let chain = |n| vec!["id()"; n].join(" + ");
    assert!(Program::compile(&chain(5000)).is_err());
    assert_eq!(run(&chain(900)), Ok(Value::Int(900)));
    assert_eq!(run(&vec!["1"; 900].join(" + ")), Ok(Value::Int(900)));
    let parens = |n| format!("{}1{}", "(".repeat(n), ")".repeat(n));
    assert!(Program::compile(&parens(5000)).is_err());
    assert_eq!(run(&parens(900)), Ok(Value::Int(1)));
    assert!(Program::compile(&"-".repeat(5000)).is_err());
    let lists = format!("{}1{}", "[".repeat(900), "]".repeat(900));
    assert!(run(&lists).is_ok());
}

#[test]
fn go_float_format() {
    for (f, want) in [
        (1.0, "1"),
        (2.5, "2.5"),
        (1e21, "1e+21"),
        (1e20, "1e+20"),
        (123456.0, "123456"),
        (1e6, "1e+06"),
        (0.0001, "0.0001"),
        (0.00001, "1e-05"),
    ] {
        assert_eq!(format_float(f), want);
    }
}

/// expr-lang's own results for the same programs, from go/exprcases.
#[test]
fn matches_expr_lang() {
    utc();
    let doc: J = serde_json::from_str(include_str!("testdata/exprcases.json")).unwrap();
    let wire = data_encoding::HEXLOWER
        .decode(doc["request"].as_str().unwrap().as_bytes())
        .unwrap();
    let msg = Message::from_vec(&wire).unwrap();
    let mut req = Request::new(
        msg,
        doc["local"].as_str().unwrap().parse().unwrap(),
        doc["remote"].as_str().unwrap().parse().unwrap(),
        Protocol::Udp,
    );
    req.wire = Some(Arc::from(wire.as_slice()));
    let mut ctx = Context::new(".", "dns://:53");
    ctx.metadata.insert("view/name".into(), "v1".into());
    ctx.metadata.insert("test/label".into(), "10.0.0.1".into());
    let re = regex::Regex::new(doc["regex"].as_str().unwrap()).unwrap();
    let name = req.name();
    let caps = re.captures(&name).unwrap();
    let mut groups = HashMap::new();
    for (i, m) in caps.iter().enumerate() {
        groups.insert(i.to_string(), m.map_or("", |m| m.as_str()).to_string());
    }
    for n in re.capture_names().flatten() {
        groups.insert(n.to_string(), caps[n].to_string());
    }

    // what KernDNS deliberately rejects (see the module docs)
    const REJECTED: [&str; 4] = ["type", "name", "$env", "date('2024-01-02').Year"];
    // where KernDNS's values are less typed than Go's: lists are
    // []interface {} only, so DeepEqual doesn't tell []string apart
    const DIFFERENT: [&str; 1] = ["{a: split('a', '.')} == {a: ['a']}"];
    let mut failed = Vec::new();
    let cases = doc["cases"].as_array().unwrap();
    for c in cases {
        let src = c["expr"].as_str().unwrap();
        if REJECTED.contains(&src) {
            assert!(Program::compile(src).is_err(), "{src}");
            continue;
        }
        if DIFFERENT.contains(&src) {
            continue;
        }
        let template = c["template"].as_bool().unwrap_or(false);
        let mut scope = Scope {
            vars: Vec::new(),
            group: template,
        };
        let mut progs = Vec::new();
        let mut err = None;
        for v in c["vars"].as_array().into_iter().flatten() {
            let (n, e) = (v[0].as_str().unwrap(), v[1].as_str().unwrap());
            if scope.reserved(n) {
                err = Some(format!("variable name {n:?} is reserved"));
                break;
            }
            match Program::compile_in(e, &scope) {
                Ok(p) => {
                    scope.vars.push((n.to_string(), p.result_type()));
                    progs.push(p);
                }
                Err(e) => {
                    err = Some(format!("var {n}: {e}"));
                    break;
                }
            }
        }
        let prog = match err {
            Some(e) => Err(e),
            None => Program::compile_in(src, &scope),
        };
        let want_err = c["compile_err"].as_str();
        let label = match c["vars"].as_array() {
            Some(v) if !v.is_empty() => format!("{v:?} {src:?}"),
            _ => format!("{src:?}"),
        };
        let prog = match (prog, want_err) {
            (Err(_), Some(_)) => continue,
            (Ok(_), Some(e)) => {
                failed.push(format!("{label}: compiles, Go: {e}"));
                continue;
            }
            (Err(e), None) => {
                failed.push(format!("{label}: compile error {e:?}, Go compiles it"));
                continue;
            }
            (Ok(p), None) => p,
        };
        if prog.type_name() != c["type"].as_str().unwrap() {
            failed.push(format!("{label}: type {}, Go: {}", prog.type_name(), c["type"]));
        }
        let mut vals = Vec::new();
        let mut run_err = None;
        for p in &progs {
            let env = Env {
                vars: &vals,
                groups: Some(&groups),
            };
            match p.run_in(&ctx, &req, &env) {
                Ok(v) => vals.push(v),
                Err(e) => {
                    run_err = Some(e);
                    break;
                }
            }
        }
        let got = match run_err {
            Some(e) => Err(e),
            None => prog.run_in(
                &ctx,
                &req,
                &Env {
                    vars: &vals,
                    groups: Some(&groups),
                },
            ),
        };
        match (got, c["run_err"].as_str()) {
            (Err(_), Some(_)) => {}
            (Ok(v), Some(e)) => failed.push(format!("{label}: {v:?}, Go: error {e}")),
            (Err(e), None) => failed.push(format!("{label}: error {e:?}, Go: {}", c["str"])),
            (Ok(v), None) => {
                if c["nondet"].as_bool().unwrap_or(false) {
                    continue;
                }
                let want = c.get("value").cloned().unwrap_or(J::Null);
                if canon(&v) != want {
                    failed.push(format!("{label}: {}, Go: {want}", canon(&v)));
                }
                let want_str = c["str"].as_str().unwrap_or("");
                if format_value(&v) != want_str {
                    failed.push(format!("{label}: prints {:?}, Go: {want_str:?}", format_value(&v)));
                }
            }
        }
    }
    assert!(
        failed.is_empty(),
        "{} of {} cases differ:\n{}",
        failed.len(),
        cases.len(),
        failed.join("\n")
    );
}

/// The form go/exprcases writes values in.
fn canon(v: &Value) -> J {
    match v {
        Value::Nil => J::Null,
        Value::Bool(b) => json!({ "bool": b }),
        Value::Str(x) => json!({ "str": x }),
        Value::Int(i) => json!({ "int": i.to_string() }),
        Value::Float(f) => json!({ "float": format_float(*f) }),
        Value::Bytes(b) => json!({ "bytes": data_encoding::BASE64.encode(b) }),
        Value::Time(t) => json!({ "time": t.format(gotime::RFC3339_NANO), "loc": t.loc.name() }),
        Value::Duration(d) => json!({ "dur": d.to_string() }),
        Value::Month(m) => json!({ "month": m.to_string() }),
        Value::Weekday(d) => json!({ "weekday": d.to_string() }),
        Value::Location(l) => json!({ "location": l.name() }),
        Value::List(l) => json!({ "list": l.iter().map(canon).collect::<Vec<_>>() }),
        Value::Map(m) => {
            let mut entries: Vec<(String, J)> = m
                .entries
                .iter()
                .map(|(k, v)| (format_value(k), json!([canon(k), canon(v)])))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            json!({ "map": entries.into_iter().map(|(_, e)| e).collect::<Vec<_>>(), "type": value::type_name(v) })
        }
    }
}
