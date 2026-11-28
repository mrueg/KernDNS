use std::collections::HashMap;

use kerndns_core::CaptureWriter;
use kerndns_core::proto::op::{Message, MessageType, OpCode};
use kerndns_core::proto::rr::Name;
use kerndns_core::upstream::Upstream;

use super::*;
use crate::testutil::*;

// ------------------------------------------------------------ template engine

/// The request of `go/gotmplcases` (`full`: with records, EDNS0 options,
/// metadata and vars; else plain), and the data CoreDNS's template sees.
fn go_data<'a>(msg: &'a Message, meta: Option<&'a HashMap<String, String>>, full: bool) -> Data<'a> {
    use crate::expr::Value as E;
    let matches: Vec<String> = ["ip-10-95-12-8.example.", "", "95", "12", "8"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mut group: HashMap<String, String> = matches
        .iter()
        .enumerate()
        .map(|(i, m)| (i.to_string(), m.clone()))
        .collect();
    group.insert("b".into(), "95".into());
    group.insert("c".into(), "12".into());
    group.insert("d".into(), "8".into());
    let vars = if full {
        vec![
            ("ttl".to_string(), E::Int(60)),
            ("f".to_string(), E::Float(3.5)),
            ("b".to_string(), E::Bool(true)),
            ("l".to_string(), E::List(vec![E::Str("x".into()), E::Str("y".into())])),
            ("n".to_string(), E::Nil),
            ("s".to_string(), E::Str("str".into())),
        ]
    } else {
        Vec::new()
    };
    Data {
        zone: "example.".into(),
        name: "ip-10-95-12-8.example.".into(),
        regex: "(^|[.])ip-10-(?P<b>[0-9]*)-(?P<c>[0-9]*)-(?P<d>[0-9]*)[.]example[.]$".into(),
        matches,
        group,
        class: "IN".into(),
        typ: "A".into(),
        message: Some(msg),
        question: Some(Question {
            name: "Ip-10-95-12-8.example.".into(),
            qtype: 1,
            qclass: 1,
        }),
        remote: "10.240.0.1".into(),
        meta,
        vars,
    }
}

fn go_message(hex: &str) -> Message {
    let wire: Vec<u8> = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    Message::from_vec(&wire).unwrap()
}

/// Templates run through Go's `text/template` with CoreDNS's FuncMap and
/// data by `go/gotmplcases` (go1.27): parse errors, execution errors,
/// output and the parse tree's `String()` (a metric label) must match.
#[test]
fn engine_matches_go() {
    let cases: serde_json::Value = serde_json::from_str(include_str!("testdata/gotmpl.json")).unwrap();
    let full = go_message(cases["full"].as_str().unwrap());
    let plain = go_message(cases["plain"].as_str().unwrap());
    let meta: HashMap<String, String> = [("foo", "myfoo"), ("bar", "mybar")]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let full_data = go_data(&full, Some(&meta), true);
    let plain_data = go_data(&plain, None, false);
    let mut failed = Vec::new();
    let all = cases["cases"].as_array().unwrap();
    for c in all {
        let text = c["t"].as_str().unwrap();
        let data = if c["plain"].as_bool().unwrap_or(false) {
            &plain_data
        } else {
            &full_data
        };
        let parsed = Template::parse("answer", text);
        if let (Ok(t), Some(tree)) = (&parsed, c["tree"].as_str())
            && t.to_string() != tree
        {
            failed.push(format!("{text:?}\n   tree: {t}\n  want: {tree}"));
        }
        let got = parsed.and_then(|t| t.execute(data));
        let want = match c["out"].as_str() {
            Some(o) => Ok(o.to_string()),
            None => Err(c["err"].as_str().unwrap().to_string()),
        };
        if got != want {
            failed.push(format!("{text:?}\n   got: {got:?}\n  want: {want:?}"));
        }
    }
    assert!(
        failed.is_empty(),
        "{} of {} mismatches:\n{}",
        failed.len(),
        all.len(),
        failed.join("\n")
    );
}

#[test]
fn engine_string_form() {
    // Go's Tree.Root.String(), used as the "template" metric label.
    let t = Template::parse(
        "answer",
        r#"{{ .Name }} 60 IN A {{- if eq .Type "A" }} {{ index .Match 1 | printf "%s" }}{{ else if .Zone }}x{{ else }}y{{ end }}{{/* c */}}"#,
    )
    .unwrap();
    assert_eq!(
        t.to_string(),
        r#"{{.Name}} 60 IN A{{if eq .Type "A"}} {{index .Match 1 | printf "%s"}}{{else}}{{if .Zone}}x{{else}}y{{end}}{{end}}"#
    );
}

/// Where KernDNS deliberately differs from Go: recursion and nesting stop
/// earlier (Go: 100000 template calls, 10000 parentheses, no limit on
/// control structures) so a template can't overflow the stack, and a byte
/// slice of a multi-byte character becomes U+FFFD (Go keeps the byte).
#[test]
fn engine_limits() {
    let cases: serde_json::Value = serde_json::from_str(include_str!("testdata/gotmpl.json")).unwrap();
    let msg = go_message(cases["plain"].as_str().unwrap());
    let data = go_data(&msg, None, false);
    let run = |text: &str| Template::parse("answer", text).and_then(|t| t.execute(&data));

    assert_eq!(
        run(r#"{{ define "loop" }}{{ template "loop" . }}{{ end }}{{ template "loop" . }}"#).unwrap_err(),
        r#"template: answer:1:31: executing "loop" at <{{template "loop" .}}>: exceeded maximum template depth (100)"#
    );
    let parens = |n: usize| format!("{{{{ {}1{} }}}}", "(".repeat(n), ")".repeat(n));
    assert_eq!(run(&parens(100)).unwrap(), "1");
    assert_eq!(
        run(&parens(101)).unwrap_err(),
        "template: answer:1: max expression depth exceeded"
    );
    let ifs = |n: usize, inner: &str| format!("{}{inner}{}", "{{ if 1 }}".repeat(n), "{{ end }}".repeat(n));
    assert_eq!(run(&ifs(100, "x")).unwrap(), "x");
    assert_eq!(
        run(&ifs(101, "x")).unwrap_err(),
        "template: answer:1: max nesting depth exceeded"
    );
    assert_eq!(
        run(&ifs(50, &parens(51))).unwrap_err(),
        "template: answer:1: max expression depth exceeded"
    );
    assert_eq!(run(r#"{{ slice "é" 0 1 }}"#).unwrap(), "\u{fffd}");

    // nesting spread over template calls is limited too: an error, not a
    // stack overflow (this runs unoptimized on a test thread's 2 MiB stack)
    let recurse = |n: usize, levels: usize| {
        format!(
            "{{{{ define \"p\" }}}}{}{{{{ end }}}}{{{{ define \"r\" }}}}{}{{{{ end }}}}{{{{ template \"r\" \"\" }}}}",
            parens(100),
            ifs(
                n,
                &format!(
                    "{{{{ if lt (len .) {levels} }}}}{{{{ template \"r\" (printf \"%sx\" .) }}}}{{{{ else }}}}{{{{ template \"p\" }}}}{{{{ end }}}}"
                )
            )
        )
    };
    assert_eq!(run(&recurse(97, 2)).unwrap(), "1");
    let e = run(&recurse(98, 99)).unwrap_err();
    assert!(e.ends_with("exceeded maximum nesting depth (300)"), "{e}");
}

// -------------------------------------------------------------------- setup

fn parse_with_keys(directive: &str, keys: &str) -> Result<(Vec<String>, Vec<Tmpl>), String> {
    use kerndns_core::corefile::{Dispenser, parse};
    use kerndns_core::{BlockConfig, Hooks, ZoneAddr};
    let blocks = parse(&format!("{keys} {{\n{directive}\n}}"), "Corefile").expect("parses");
    let mut cfg = BlockConfig::new(
        keys.split_whitespace()
            .flat_map(|k| ZoneAddr::parse(k, "53").unwrap())
            .collect(),
    );
    let mut hooks = Hooks::default();
    let mut c = Controller::new(
        "template",
        Dispenser::new(blocks[0].tokens_for("template")),
        &mut cfg,
        &mut hooks,
        ".".into(),
    );
    template_parse(&mut c).map_err(|e| e.to_string())
}

#[test]
fn setup() {
    assert!(setup_err(&Setup, "template ANY ANY {\n rcode\n}").contains("Wrong argument count"));
    assert!(setup_ok(&Setup, "template ANY ANY {\n rcode NXDOMAIN\n}"));
}

#[test]
fn setup_parse() {
    let keys = "domain.com.:8053 dynamic.domain.com.:8053";
    let cases: &[(&str, bool)] = &[
        ("template", true),
        ("template X", true),
        ("template ANY", true),
        ("template ANY X", true),
        ("template ANY ANY .* {\n notavailable\n}", true),
        ("template ANY ANY {\n answer\n}", true),
        ("template ANY ANY {\n additional\n}", true),
        ("template ANY ANY {\n rcode\n}", true),
        ("template ANY ANY {\n rcode UNDEFINED\n}", true),
        ("template ANY ANY {\n answer \"{{\"\n}", true),
        ("template ANY ANY {\n additional \"{{\"\n}", true),
        ("template ANY ANY {\n authority \"{{\"\n}", true),
        ("template ANY ANY {\n answer \"{{ notAFunction }}\"\n}", true),
        (
            "template ANY ANY {\n answer \"{{ parseInt }}\"\n additional \"{{ parseInt }}\"\n authority \"{{ parseInt }}\"\n}",
            false,
        ),
        ("template ANY ANY (?P<x>", false),
        ("template ANY ANY {\n\n}", false),
        (
            "template ANY A example.com {\n match ip-(?P<a>[0-9]*)-(?P<b>[0-9]*)-(?P<c>[0-9]*)-(?P<d>[0-9]*)[.]example[.]com\n answer \"{{ .Name }} A {{ .Group.a }}.{{ .Group.b }}.{{ .Group.c }}.{{ .Grup.d }}.\"\n fallthrough\n}",
            false,
        ),
        (
            "template ANY AAAA example.com {\n match ip-(?P<a>[0-9]*)-(?P<b>[0-9]*)-(?P<c>[0-9]*)-(?P<d>[0-9]*)[.]example[.]com\n authority \"example.com 60 IN SOA ns.example.com hostmaster.example.com (1 60 60 60 60)\"\n fallthrough\n}",
            false,
        ),
        (
            "template IN ANY example.com {\n match \"[.](example[.]com[.]dc1[.]example[.]com[.])$\"\n rcode NXDOMAIN\n authority \"{{ index .Match 1 }} 60 IN SOA ns.{{ index .Match 1 }} hostmaster.example.com (1 60 60 60 60)\"\n fallthrough example.com\n}",
            false,
        ),
        (
            "template IN A example {\n match ^ip-10-(?P<b>[0-9]*)-(?P<c>[0-9]*)-(?P<d>[0-9]*)[.]example[.]$\n answer \"{{ .Name }} 60 IN A 10.{{ .Group.b }}.{{ .Group.c }}.{{ .Group.d }}\"\n}\ntemplate IN MX example. {\n match ^ip-10-(?P<b>[0-9]*)-(?P<c>[0-9]*)-(?P<d>[0-9]*)[.]example[.]$\n answer \"{{ .Name }} 60 IN MX 10 {{ .Name }}\"\n additional \"{{ .Name }} 60 IN A 10.{{ .Group.b }}.{{ .Group.c }}.{{ .Group.d }}\"\n}",
            false,
        ),
        (
            "template IN A example {\n match ^ip0a(?P<b>[a-f0-9]{2})(?P<c>[a-f0-9]{2})(?P<d>[a-f0-9]{2})[.]example[.]$\n answer \"{{ .Name }} 3600 IN A 10.{{ parseInt .Group.b 16 8 }}.{{ parseInt .Group.c 16 8 }}.{{ parseInt .Group.d 16 8 }}\"\n}",
            false,
        ),
        (
            "template ANY ANY invalid {\n rcode NXDOMAIN\n authority \"invalid. 60 {{ .Class }} SOA ns.invalid. hostmaster.invalid. (1 60 60 60 60)\"\n ederror 21 \"Blocked according to RFC2606\"\n}",
            false,
        ),
        (
            "template ANY ANY invalid {\n rcode NXDOMAIN\n ederror invalid \"Blocked according to RFC2606\"\n}",
            true,
        ),
        ("template ANY ANY invalid {\n ederror too many arguments\n}", true),
        ("template ANY ANY invalid {\n ederror 65536\n}", true),
        ("template ANY ANY {\n match (\n}", true),
        ("template ANY ANY {\n upstream\n}", false),
        ("template ANY ANY {\n upstream 8.8.8.8\n}", false),
        // `TestSetupParseVar` and `TestSetupParseExpr`
        ("template ANY ANY example. {\n var a 1\n}", false),
        (
            "template ANY ANY example. {\n var a 1\n var b a + 1\n var c 'x' + name()\n}",
            false,
        ),
        (
            "template ANY ANY example. {\n match ^(?P<a>[a-z]+)[.]example[.]$\n var a group(\"a\") + group(1) + group(0)\n}",
            false,
        ),
        ("template ANY ANY example. {\n var\n}", true),
        ("template ANY ANY example. {\n var a\n}", true),
        ("template ANY ANY example. {\n var 1a 1\n}", true),
        ("template ANY ANY example. {\n var a-b 1\n}", true),
        ("template ANY ANY example. {\n var name 1\n}", true),
        ("template ANY ANY example. {\n var group 1\n}", true),
        ("template ANY ANY example. {\n var len 1\n}", true),
        ("template ANY ANY example. {\n var true 1\n}", true),
        ("template ANY ANY example. {\n var let 1\n}", true),
        ("template ANY ANY example. {\n var a 1 +\n}", true),
        ("template ANY ANY example. {\n var a invalid expression\n}", true),
        ("template ANY ANY example. {\n var a b + 1\n var b 1\n}", true),
        ("template ANY ANY example. {\n var a undefined\n}", true),
        ("template ANY ANY example. {\n var a 1\n var a 2\n}", true),
        (
            "template ANY ANY example. {\n var a 1\n var b a + 1\n var c 'x' + b\n}",
            true,
        ),
        ("template ANY ANY example. {\n expr name() == 'a.example.'\n}", false),
        (
            "template ANY ANY example. {\n expr name() == 'a.example.'\n expr incidr(client_ip(), '10.0.0.0/8')\n}",
            false,
        ),
        ("template ANY ANY example. {\n var a 1\n expr a == 1\n}", false),
        ("template ANY ANY example. {\n expr 1\n}", false),
        ("template ANY ANY example. {\n expr\n}", true),
        ("template ANY ANY example. {\n expr name() ==\n}", true),
        ("template ANY ANY example. {\n expr undefined == 1\n}", true),
        ("template ANY ANY example. {\n var a 1\n expr a + 'x'\n}", true),
    ];
    for (i, (input, should_err)) in cases.iter().enumerate() {
        let res = parse_with_keys(input, keys);
        assert_eq!(res.is_err(), *should_err, "case {i}: {input}\n{:?}", res.err());
    }

    let (zones, ts) = parse_with_keys("template IN A {\n}\ntemplate CH TXT coredns.invalid {\n}", keys).unwrap();
    assert_eq!(zones, ["domain.com.", "dynamic.domain.com.", "coredns.invalid."]);
    assert_eq!(ts.len(), 2);
    assert_eq!(ts[0].regex[0].as_str(), ".*");
    assert_eq!(ts[1].qclass, DNSClass::CH);
    assert_eq!(ts[1].qtype, RecordType::TXT);

    let err = parse_with_keys("template ANY ANY {\n var len 1\n}", keys).unwrap_err();
    assert!(err.contains("variable name \"len\" is reserved"), "{err}");
    let err = parse_with_keys("template ANY ANY {\n var 1a 1\n}", keys).unwrap_err();
    assert!(err.contains("invalid variable name \"1a\""), "{err}");
    let err = parse_with_keys("template ANY ANY {\n var a 'x' + 1\n}", keys).unwrap_err();
    assert!(err.contains("could not compile expression: a, "), "{err}");
    let err = parse_with_keys("template ANY ANY {\n answer \"{{ range .Match }}\"\n}", keys).unwrap_err();
    assert!(
        err.contains("could not compile template: {{ range .Match }}, template: answer:1: unexpected EOF"),
        "{err}"
    );
    let err = parse_with_keys("template ANY ANY {\n rcode UNDEFINED\n}", keys).unwrap_err();
    assert!(err.contains("unknown rcode UNDEFINED"), "{err}");
    let err = parse_with_keys("template FOO ANY", keys).unwrap_err();
    assert!(err.contains("invalid query class FOO"), "{err}");
    let err = parse_with_keys("template IN FOO", keys).unwrap_err();
    assert!(err.contains("invalid RR class FOO"), "{err}");
}

#[test]
fn setup_parse_large_regex() {
    let re = "a".repeat(MAX_REGEXP_LEN + 1);
    let err = parse_with_keys(&format!("template ANY A example.com {{\n match {re}\n}}"), ".:53").unwrap_err();
    assert!(err.contains("too long"), "{err}");
}

// ------------------------------------------------------------------ handler

const RCODE_FALLTHROUGH: u16 = 3841;

struct NextHandler;

#[async_trait]
impl Handler for NextHandler {
    fn name(&self) -> &'static str {
        "next"
    }
    async fn serve_dns(&self, _: &mut Context, _: &mut dyn ResponseWriter, _: &Request) -> HandlerResult {
        Ok(ResponseCode::Unknown(RCODE_FALLTHROUGH))
    }
}

fn base(re: &str) -> Tmpl {
    let mut fall = Fall::default();
    fall.set_zones_from_args(&[]);
    Tmpl {
        zones: vec![".".into()],
        rcode: ResponseCode::NoError,
        regex: vec![Regex::new(re).unwrap()],
        answer: Vec::new(),
        additional: Vec::new(),
        authority: Vec::new(),
        qclass: DNSClass::ANY,
        qtype: RecordType::ANY,
        ederror: None,
        fall,
        vars: Vec::new(),
        exprs: Vec::new(),
    }
}

fn tpls(section: &str, texts: &[&str]) -> Vec<Template> {
    texts.iter().map(|t| Template::parse(section, t).unwrap()).collect()
}

fn handler(templates: Vec<Tmpl>) -> TemplateHandler {
    TemplateHandler {
        zones: Arc::new(vec![".".into()]),
        templates: Arc::new(templates),
        next: Some(Arc::new(NextHandler)),
    }
}

async fn run(h: &TemplateHandler, ctx: &mut Context, name: &str, qtype: RecordType) -> (HandlerResult, CaptureWriter) {
    let req = query(name, qtype, "10.240.0.1:40212");
    let mut w = CaptureWriter::new();
    let rc = h.serve_dns(ctx, &mut w, &req).await;
    (rc, w)
}

async fn serve_one(t: Tmpl, name: &str, qtype: RecordType) -> (HandlerResult, CaptureWriter) {
    let mut ctx = Context::new(".", "dns://:53");
    run(&handler(vec![t]), &mut ctx, name, qtype).await
}

const IP_RE: &str = "(^|[.])ip-10-(?P<b>[0-9]*)-(?P<c>[0-9]*)-(?P<d>[0-9]*)[.]example[.]$";
const IP_A: &str = "{{ .Name }} 60 IN A 10.{{ .Group.b }}.{{ .Group.c }}.{{ .Group.d }}";

fn rdata_str(r: &Record) -> String {
    r.data.to_string()
}

#[tokio::test]
async fn rcode_servfail() {
    let mut t = base(".*");
    t.rcode = ResponseCode::ServFail;
    let (rc, w) = serve_one(t, "test.invalid.", RecordType::A).await;
    assert_eq!(rc.unwrap(), ResponseCode::ServFail);
    assert!(w.msg().is_none());
}

#[tokio::test]
async fn name_mismatch_falls_through() {
    let mut t = base(IP_RE);
    t.answer = tpls("answer", &[IP_A]);
    let (rc, _) = serve_one(t, "test.invalid.", RecordType::A).await;
    assert_eq!(rc.unwrap(), ResponseCode::Unknown(RCODE_FALLTHROUGH));
}

#[tokio::test]
async fn broken_templates() {
    let mut t = base("[.]example[.]$");
    t.answer = tpls("answer", &["{{ .Name }} 60 IN TXT \"{{ index .Match 2 }}\""]);
    let err = serve_one(t, "test.example.", RecordType::ANY).await.0.unwrap_err();
    assert_eq!(err.rcode, ResponseCode::ServFail);
    assert_eq!(
        err.msg,
        r#"template: answer:1:26: executing "answer" at <index .Match 2>: error calling index: index out of range: 2"#
    );

    let mut t = base("[.]example[.]$");
    t.answer = tpls("answer", &["{{ .Name }} 60 IN TXT \"{{ parseInt \"gg\" 16 8 }}\""]);
    let err = serve_one(t, "test.example.", RecordType::ANY).await.0.unwrap_err();
    assert_eq!(
        err.msg,
        r#"template: answer:1:26: executing "answer" at <parseInt "gg" 16 8>: error calling parseInt: strconv.ParseUint: parsing "gg": invalid syntax"#
    );

    for section in ["answer", "additional", "authority"] {
        let mut t = base("[.]example[.]$");
        let tp = tpls(section, &["{{ .Name }}"]);
        match section {
            "answer" => t.answer = tp,
            "additional" => t.additional = tp,
            _ => t.authority = tp,
        }
        let (rc, w) = serve_one(t, "test.example.", RecordType::ANY).await;
        assert!(rc.unwrap_err().msg.starts_with("dns: "), "{section}");
        assert!(w.msg().is_none());
    }
}

#[tokio::test]
async fn answers() {
    // .Remote
    let mut t = base(".*");
    t.qclass = DNSClass::IN;
    t.qtype = RecordType::A;
    t.answer = tpls("answer", &["{{ .Name }} 60 IN A {{ .Remote }}"]);
    let (rc, w) = serve_one(t, "test.example.", RecordType::A).await;
    assert_eq!(rc.unwrap(), ResponseCode::NoError);
    let m = w.msg().unwrap();
    assert!(m.metadata.authoritative);
    assert_eq!(m.answers.len(), 1);
    assert_eq!(rdata_str(&m.answers[0]), "10.240.0.1");

    // named groups
    let mut t = base(IP_RE);
    t.answer = tpls("answer", &[IP_A]);
    let (_, w) = serve_one(t, "ip-10-95-12-8.example.", RecordType::A).await;
    let m = w.msg().unwrap();
    assert_eq!(m.answers[0].name.to_ascii(), "ip-10-95-12-8.example.");
    assert_eq!(m.answers[0].ttl, 60);
    assert_eq!(rdata_str(&m.answers[0]), "10.95.12.8");

    // parseInt
    let mut t = base("^ip0a(?P<b>[a-f0-9]{2})(?P<c>[a-f0-9]{2})(?P<d>[a-f0-9]{2})[.]example[.]$");
    t.answer = tpls(
        "answer",
        &[
            "{{ .Name }} 60 IN A 10.{{ parseInt .Group.b 16 8 }}.{{ parseInt .Group.c 16 8 }}.{{ parseInt .Group.d 16 8 }}",
        ],
    );
    let (_, w) = serve_one(t, "ip0a5f0c09.example.", RecordType::A).await;
    assert_eq!(rdata_str(&w.msg().unwrap().answers[0]), "10.95.12.9");

    // MX with additional
    let mut t = base(IP_RE);
    t.answer = tpls("answer", &["{{ .Name }} 60 MX 10 {{ .Name }}"]);
    t.additional = tpls("additional", &[IP_A]);
    let (_, w) = serve_one(t, "ip-10-95-12-8.example.", RecordType::MX).await;
    let m = w.msg().unwrap();
    assert_eq!(m.answers[0].record_type(), RecordType::MX);
    assert_eq!(m.additionals.len(), 1);
    assert_eq!(m.additionals[0].record_type(), RecordType::A);

    // additional and authority without TTL (NewRR's default 3600)
    let mut t = base(IP_RE);
    t.answer = tpls("answer", &[IP_A]);
    t.additional = tpls("additional", &["ns0.example. IN A 203.0.113.8"]);
    t.authority = tpls("authority", &["example. IN NS ns0.example.com."]);
    let (_, w) = serve_one(t, "ip-10-95-12-8.example.", RecordType::A).await;
    let m = w.msg().unwrap();
    assert_eq!(m.answers.len(), 1);
    assert_eq!(m.additionals.len(), 1);
    assert_eq!(m.authorities.len(), 1);
    assert_eq!(m.authorities[0].record_type(), RecordType::NS);
    assert_eq!(m.authorities[0].ttl, 3600);

    // NXDOMAIN with an SOA in the answer
    let mut t = base("[.]invalid[.]$");
    t.rcode = ResponseCode::NXDomain;
    t.answer = tpls(
        "answer",
        &["invalid. 60 {{ .Class }} SOA a.invalid. b.invalid. (1 60 60 60 60)"],
    );
    let (rc, w) = serve_one(t, "test.invalid.", RecordType::MX).await;
    assert_eq!(rc.unwrap(), ResponseCode::NXDomain);
    let m = w.msg().unwrap();
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(m.answers[0].record_type(), RecordType::SOA);

    // a CNAME without an upstream server: just the CNAME
    let mut t = base("example[.]net[.]");
    t.answer = tpls("answer", &["example.net 60 IN CNAME target.example.com"]);
    let (rc, w) = serve_one(t, "example.net.", RecordType::A).await;
    assert_eq!(rc.unwrap(), ResponseCode::NoError);
    let m = w.msg().unwrap();
    assert_eq!(m.answers.len(), 1);
    assert_eq!(rdata_str(&m.answers[0]), "target.example.com.");
}

#[tokio::test]
async fn metadata() {
    let mut t = base(IP_RE);
    t.answer = tpls(
        "answer",
        &[r#"{{ .Meta "foo" }}-{{ .Name }} 60 IN A 10.{{ .Group.b }}.{{ .Group.c }}.{{ .Group.d }}"#],
    );
    t.additional = tpls("additional", &[r#"{{ .Meta "bar" }}.example. IN A 203.0.113.8"#]);
    t.authority = tpls("authority", &[r#"example. IN NS {{ .Meta "bar" }}.example.com."#]);
    let mut ctx = Context::new(".", "dns://:53");
    for (k, v) in [("foo", "myfoo"), ("bar", "mybar"), ("foobar", "myfoobar")] {
        ctx.metadata.insert(k.into(), v.into());
    }
    let (_, w) = run(&handler(vec![t]), &mut ctx, "ip-10-95-12-8.example.", RecordType::A).await;
    let m = w.msg().unwrap();
    assert_eq!(m.answers[0].name.to_ascii(), "myfoo-ip-10-95-12-8.example.");
    assert_eq!(m.additionals[0].name.to_ascii(), "mybar.example.");
    assert_eq!(rdata_str(&m.authorities[0]), "mybar.example.com.");

    let mut t = base(IP_RE);
    t.answer = tpls(
        "answer",
        &[r#"{{ .Meta "foofoo" }}{{ .Name }} 60 IN A 10.{{ .Group.b }}.{{ .Group.c }}.{{ .Group.d }}"#],
    );
    let mut ctx = Context::new(".", "dns://:53");
    ctx.metadata.insert("foo".into(), "myfoo".into());
    let (_, w) = run(&handler(vec![t]), &mut ctx, "ip-10-95-12-8.example.", RecordType::A).await;
    assert_eq!(w.msg().unwrap().answers[0].name.to_ascii(), "ip-10-95-12-8.example.");
}

#[tokio::test]
async fn extended_error() {
    let mut t = base(".*");
    t.rcode = ResponseCode::NXDomain;
    t.authority = tpls(
        "authority",
        &["invalid. 60 {{ .Class }} SOA ns.invalid. hostmaster.invalid. (1 60 60 60 60)"],
    );
    t.ederror = Some((21, "Blocked due to RFC2606".into()));
    let (rc, w) = serve_one(t, "test.invalid.", RecordType::A).await;
    assert_eq!(rc.unwrap(), ResponseCode::NXDomain);
    let m = w.msg().unwrap();
    let edns = m.edns.as_ref().expect("EDNS enabled");
    assert_eq!(edns.max_payload(), 4096);
    assert!(edns.flags().dnssec_ok);
    let mut want = 21u16.to_be_bytes().to_vec();
    want.extend_from_slice(b"Blocked due to RFC2606");
    assert_eq!(
        edns.option(kerndns_core::proto::rr::rdata::opt::EdnsCode::Unknown(EDNS0_EDE)),
        Some(&EdnsOption::Unknown(EDNS0_EDE, want))
    );
}

struct Upstub;

#[async_trait]
impl Upstream for Upstub {
    async fn lookup(
        &self,
        _: &Context,
        _: &Request,
        name: &Name,
        _: RecordType,
    ) -> Result<Option<Message>, PluginError> {
        assert_eq!(name.to_ascii(), "test.up.");
        let mut m = Message::new(0, MessageType::Response, OpCode::Query);
        m.metadata.truncation = true;
        m.answers.push(new_rr("test.up. 600 IN A 1.2.3.4").unwrap().unwrap());
        Ok(Some(m))
    }
}

#[tokio::test]
async fn truncated_cname() {
    let mut t = base(r"^cname\.test\.$");
    t.zones = vec!["test.".into()];
    t.qclass = DNSClass::IN;
    t.qtype = RecordType::A;
    t.answer = tpls("answer", &["cname.test. 600 IN CNAME test.up."]);
    let mut ctx = Context::new(".", "dns://:53");
    ctx.upstream = Some(Arc::new(Upstub));
    let (rc, w) = run(&handler(vec![t]), &mut ctx, "cname.test.", RecordType::A).await;
    assert_eq!(rc.unwrap(), ResponseCode::NoError);
    let m = w.msg().unwrap();
    assert!(m.metadata.truncation, "reply marked truncated");
    assert_eq!(m.answers.len(), 2);
    assert_eq!(m.answers[0].record_type(), RecordType::CNAME);
    assert_eq!(rdata_str(&m.answers[1]), "1.2.3.4");
}

#[tokio::test]
async fn multi_section() {
    let config = r#"
        template IN A {
            rcode REFUSED
        }
        template IN TXT {
            match "$^"
            rcode SERVFAIL
            fallthrough
        }
        template CH TXT coredns.invalid {
            answer "{{ .Name }} 60 CH TXT \"test\""
        }
        template IN A example {
            match ^ip-10-(?P<b>[0-9]*)-(?P<c>[0-9]*)-(?P<d>[0-9]*)[.]example[.]$
            answer "{{ .Name }} 60 IN A 10.{{ .Group.b }}.{{ .Group.c }}.{{ .Group.d }}"
            fallthrough
        }
        template IN MX example {
            match ^ip-10-(?P<b>[0-9]*)-(?P<c>[0-9]*)-(?P<d>[0-9]*)[.]example[.]$
            answer "{{ .Name }} 60 IN MX 10 {{ .Name }}"
            additional "{{ .Name }} 60 IN A 10.{{ .Group.b }}.{{ .Group.c }}.{{ .Group.d }}"
        }"#;
    let (zones, templates) = parse_with_keys(config, "test.:8053").unwrap();
    let h = TemplateHandler {
        zones: Arc::new(zones),
        templates: Arc::new(templates),
        next: Some(Arc::new(NextHandler)),
    };
    let mut ctx = Context::new(".", "dns://:53");
    let fall = ResponseCode::Unknown(RCODE_FALLTHROUGH);

    let (rc, _) = run(&h, &mut ctx, "some.test.", RecordType::A).await;
    assert_eq!(rc.unwrap(), ResponseCode::Refused);
    let (rc, _) = run(&h, &mut ctx, "some.test.", RecordType::TXT).await;
    assert_eq!(rc.unwrap(), fall);

    let mut req = query("coredns.invalid.", RecordType::TXT, "10.240.0.1:40212");
    req.msg.queries[0].set_query_class(DNSClass::CH);
    let mut w = CaptureWriter::new();
    let rc = h.serve_dns(&mut ctx, &mut w, &req).await;
    assert_eq!(rc.unwrap(), ResponseCode::NoError);
    let m = w.msg().unwrap();
    assert_eq!(m.answers.len(), 1);
    assert_eq!(rdata_str(&m.answers[0]), "test");
    assert_eq!(m.answers[0].dns_class, DNSClass::CH);

    let (rc, w) = run(&h, &mut ctx, "ip-10-11-12-13.example.", RecordType::A).await;
    assert_eq!(rc.unwrap(), ResponseCode::NoError);
    assert_eq!(w.msg().unwrap().answers[0].record_type(), RecordType::A);
    let (rc, w) = run(&h, &mut ctx, "ip-10-11-12-13.example.", RecordType::MX).await;
    assert_eq!(rc.unwrap(), ResponseCode::NoError);
    assert_eq!(w.msg().unwrap().answers[0].record_type(), RecordType::MX);

    let (rc, _) = run(&h, &mut ctx, "something.example.", RecordType::A).await;
    assert_eq!(rc.unwrap(), fall);
    let (rc, _) = run(&h, &mut ctx, "something.example.", RecordType::MX).await;
    assert_eq!(rc.unwrap(), ResponseCode::ServFail);
}

#[tokio::test]
async fn metrics() {
    let mut t = base(IP_RE);
    t.answer = tpls("answer", &["{{ .Name }} 60 IN A {{ .Group.zz }}"]);
    let mut ctx = Context::new(".", "dns://:5300");
    let res = run(&handler(vec![t]), &mut ctx, "ip-10-1-2-3.example.", RecordType::A)
        .await
        .0;
    assert!(res.is_err());
    let matched = pm::TEMPLATE_MATCHES
        .with_label_values(&["dns://:5300", ".", "", "IN", "A"])
        .get();
    assert!(matched >= 1.0);
    let rr_fail = pm::TEMPLATE_RR_FAILURES
        .with_label_values(&[
            "dns://:5300",
            ".",
            "",
            "IN",
            "A",
            "answer",
            "{{.Name}} 60 IN A {{.Group.zz}}",
        ])
        .get();
    assert!(rr_fail >= 1.0);
}

/// `var` and `expr` with metadata (`TestVar` "Metadata", `TestExpr`
/// "Metadata"/"MetadataMismatch"), the README's device example, and
/// values of every type in `.Var`.
#[tokio::test]
async fn var_and_expr() {
    let answer = |directive: &str, region: Option<&str>, qname: &str| {
        let (_, ts) = parse_with_keys(directive, "example.").unwrap();
        let h = handler(ts);
        let qname = qname.to_string();
        let region = region.map(str::to_string);
        async move {
            let mut ctx = Context::new(".", "dns://:53");
            if let Some(r) = region {
                ctx.metadata.insert("test/region".into(), r);
            }
            let (rc, w) = run(&h, &mut ctx, &qname, RecordType::A).await;
            (
                rc.unwrap(),
                w.msg()
                    .map(|m| m.answers.iter().map(|r| r.to_string()).collect::<Vec<_>>()),
            )
        }
    };
    let var = "template IN A example. {\n var region metadata('test/region')\n answer \"{{ .Var.region }}.{{ .Name }} 60 IN A 10.0.0.1\"\n}";
    let (rc, ans) = answer(var, Some("eu"), "a.example.").await;
    assert_eq!(rc, ResponseCode::NoError);
    assert_eq!(ans.unwrap(), ["eu.a.example. 60 IN A 10.0.0.1"]);

    let expr = "template IN A example. {\n expr metadata('test/region') == 'eu'\n answer \"{{ .Name }} 60 IN A 10.0.0.1\"\n fallthrough\n}";
    let (_, ans) = answer(expr, Some("eu"), "a.example.").await;
    assert_eq!(ans.unwrap(), ["a.example. 60 IN A 10.0.0.1"]);
    let (_, ans) = answer(expr, Some("us"), "a.example.").await;
    assert!(ans.is_none(), "falls through");

    // the README's "Resolve device addresses for HTTPS on LAN"
    let device = "template IN A example.com {\n match ^(?P<ip>[0-9]{1,3}(-[0-9]{1,3}){3})[.](?P<id>[a-z2-7]{26})[.]example[.]com[.]$\n var ip replace(group('ip'), '-', '.')\n expr \"any(['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16'], incidr(ip, #))\"\n answer \"{{ .Name }} 60 IN A {{ .Var.ip }}\"\n fallthrough\n}";
    let id = "abcdefghijklmnopqrstuvwxyz";
    let (_, ans) = answer(device, None, &format!("192-168-1-20.{id}.example.com.")).await;
    assert_eq!(
        ans.unwrap(),
        [format!("192-168-1-20.{id}.example.com. 60 IN A 192.168.1.20")]
    );
    let (_, ans) = answer(device, None, &format!("8-8-8-8.{id}.example.com.")).await;
    assert!(ans.is_none(), "a public address falls through");

    let types = "template IN TXT example. {\n var i 7 / 2\n var b !false\n var l split('x.y', '.')\n var n nil\n answer \"{{ .Name }} 60 IN TXT \\\"{{ .Var.i }} {{ .Var.b }} {{ .Var.l }} {{ .Var.n }} {{ len .Var }}\\\"\"\n}";
    let (_, ts) = parse_with_keys(types, "example.").unwrap();
    let mut ctx = Context::new(".", "dns://:53");
    let (_, w) = run(&handler(ts), &mut ctx, "a.example.", RecordType::TXT).await;
    assert_eq!(
        w.msg().unwrap().answers[0].to_string(),
        // a nil interface in .Var prints as <no value> (go/gotmplcases)
        "a.example. 60 IN TXT 3.5 true [x y] <no value> 4"
    );
}

/// Go template features through the plugin: Corefile quoting, the
/// request's fields, variables, `define`, `range` and `with`.
#[tokio::test]
async fn text_template_features() {
    let directive = r#"template IN TXT example. {
 match ^(?P<a>[0-9]+)-(?P<b>[0-9]+)[.]example[.]$
 answer "{{ define \"pair\" }}{{ .a }}+{{ .b }}{{ end }}{{ $n := .Name }}{{ $n }} 60 IN TXT \"{{ template \"pair\" .Group }}\" \"{{ range $i, $m := slice .Match 1 }}{{ if $i }},{{ end }}{{ $m }}{{ end }}\" \"{{ with .Message.IsEdns0 }}{{ .UDPSize }}{{ else }}no edns{{ end }}\" \"{{ .Message.Id }}\""
}"#;
    let (_, ts) = parse_with_keys(directive, "example.").unwrap();
    let mut ctx = Context::new(".", "dns://:53");
    let (rc, w) = run(&handler(ts), &mut ctx, "1-2.example.", RecordType::TXT).await;
    assert_eq!(rc.unwrap(), ResponseCode::NoError);
    let rr = &w.msg().unwrap().answers[0];
    assert_eq!(rr.name.to_string(), "1-2.example.");
    let RData::TXT(txt) = &rr.data else {
        panic!("not a TXT record: {rr}");
    };
    let strings: Vec<&[u8]> = txt.txt_data.iter().map(|s| &s[..]).collect();
    assert_eq!(strings, [&b"1+2"[..], b"1,2", b"no edns", b"1"]);
}
