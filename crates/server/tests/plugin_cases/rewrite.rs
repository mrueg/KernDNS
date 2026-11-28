//! plugin/rewrite: rule parsing tables and the name rewriting tables.
//!
//! The Go tests build `Rewrite{Rules, RevertPolicy: NoRevertPolicy()}` and
//! read the rewritten question from the response that `msgPrinter` (the
//! next handler) echoes. Through a Corefile the reverter always restores
//! the question, so the stand-in next plugin records the question it got:
//! the same value, observed where the Go test's next handler sees it.
//!
//! The EDNS0 tables compare the OPT record of what `msgPrinter` (an echo of
//! the rewritten request) wrote, after the reverter, like `rec.Msg`. Their
//! Go revert policy is either `NoRevertPolicy()` with rules that have no
//! `revert`, which then make no response rules, or the default policy, so
//! a Corefile builds the same plugin. `NewRevertPolicy(true, ...)` with
//! rules that do make response rules has no Corefile form: those rows of
//! the reverter tables are skipped.

use std::sync::{Arc, Mutex};

use kerndns_core::Protocol;
use kerndns_core::proto::op::{Message, ResponseCode};
use kerndns_core::proto::rr::rdata::A;
use kerndns_core::proto::rr::rdata::opt::{ClientSubnet, EdnsOption, NSIDPayload};
use kerndns_core::proto::rr::{Name, RData, Record, RecordType};
use kerndns_plugins::file::zonefile::dname_target;
use serde_json::Value;

use crate::harness::*;

/// `msgPrinter`: echo the request with an A record for its name; returns
/// the questions seen.
fn printer(tag: &str) -> Arc<Mutex<Vec<(String, u16, u16)>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    set_reply(tag, move |req| {
        let q = &req.msg.queries[0];
        s.lock().unwrap().push((
            q.name().to_string(),
            u16::from(q.query_type()),
            u16::from(q.query_class()),
        ));
        let mut m = req.msg.clone();
        m.metadata.message_type = kerndns_core::proto::op::MessageType::Response;
        if m.answers.is_empty() {
            m.answers = vec![Record::from_rdata(q.name().clone(), 5, RData::A(A::new(10, 0, 0, 1)))];
        }
        (Some(m), ResponseCode::NoError)
    });
    seen
}

fn args(v: &serde_json::Value) -> String {
    v.as_array()
        .into_iter()
        .flatten()
        .map(str_of)
        .collect::<Vec<_>>()
        .join(" ")
}

pub async fn drive(r: &mut Run) {
    // rule parsing: newRule(args...), newNameRule(next, args...), ...
    let o = SetupOpts {
        args_of: Some("rewrite"),
        ..Default::default()
    };
    setup_rows_with(r, "TestNewRule/tests", "args", "shouldError", None, &o);
    for (id, kind) in [
        ("TestNewNameRule/tests", "name"),
        ("TestNewTTLRule/tests", "ttl"),
        ("TestNewRCodeRule/tests", "rcode"),
    ] {
        for (row, v) in r.rows(id) {
            let text = format!("rewrite {} {kind} {}", str_of(&v["next"]), args(&v["args"]));
            let res = setup(&text);
            let want_fail = v["expectedFail"].as_bool().unwrap_or(false);
            let out = match (res, want_fail) {
                (Ok(()), false) | (Err(_), true) => Ok(()),
                (Ok(()), true) => Err(format!("expected {text:?} to fail")),
                (Err(e), false) => Err(format!("{text:?}: {e}")),
            };
            r.check(id, &row, out);
        }
    }

    // name rewriting: the question the next plugin gets, and for the
    // `answer` variants the owner name in the response
    for id in [
        "TestRewriteNamePrefixSuffix/tests",
        "TestRewriteNameNoRewrite/tests",
        "TestRewriteNamePrefixSuffixNoAutoAnswer/tests",
        "TestRewriteNamePrefixSuffixAutoAnswer/tests",
        "TestRewriteNameExactAnswer/tests",
        "TestRewriteNameRegexAnswer/tests",
    ] {
        for (row, v) in r.rows(id) {
            let tag = format!("rewrite-{id}-{row}");
            let seen = printer(&tag);
            let s = Server::new(&format!(
                ".:53 {{\n rewrite {} name {}\n nomad {tag} reply\n}}",
                str_of(&v["next"]),
                args(&v["args"])
            ))
            .await;
            let served = s.serve(question(str_of(&v["question"]), 1)).await;
            let res = (|| {
                let m = served.written().ok_or("no response")?;
                let got = seen.lock().unwrap().first().map(|q| q.0.clone()).unwrap_or_default();
                // with a `rewrite` field the question is the rewrite and
                // `expected` the answer's owner; without, `expected` is the
                // rewritten question
                let (want_q, want_answer) = match v.get("rewrite") {
                    Some(rw) => (str_of(rw), Some(str_of(&v["expected"]))),
                    None => (str_of(&v["expected"]), None),
                };
                if got != want_q {
                    return Err(format!("Expected rewrite to {want_q}, got {got}"));
                }
                if let Some(w) = want_answer {
                    let a = m.answers.first().map(|a| a.name.to_string()).unwrap_or_default();
                    if a != w {
                        return Err(format!("Expected answer rewrite to {w}, got {a}"));
                    }
                }
                Ok(())
            })();
            r.check(id, &row, res);
        }
    }

    edns0(r).await;
    reverter(r).await;

    // TestRewrite: the rules are built in the test; here as a Corefile
    let id = "TestRewrite/tests";
    let tag = "rewrite-rules";
    let seen = printer(tag);
    let s = Server::new(&format!(
        r".:53 {{
 rewrite stop name from.nl. to.nl.
 rewrite stop name regex (core)\.(dns)\.(rocks)\.(nl) {{2}}.{{1}}.{{3}}.{{4}} answer name (dns)\.(core)\.(rocks)\.(nl) {{2}}.{{1}}.{{3}}.{{4}}
 rewrite stop name exact from.exact.nl. to.nl.
 rewrite stop name prefix prefix to
 rewrite stop name suffix .suffix. .nl.
 rewrite stop name substring from.substring to
 rewrite stop name regex (f.*m)\.regex\.(nl) to.{{2}}
 rewrite continue name regex consul\.(rocks) core.dns.{{1}}
 rewrite stop name core.dns.rocks to.nl.
 rewrite continue class HS CH
 rewrite stop class CH IN
 rewrite stop type ANY HINFO
 chaos
 nomad {tag} reply
}}"
    ))
    .await;
    for (row, v) in r.rows(id) {
        seen.lock().unwrap().clear();
        let mut m = question(str_of(&v["from"]), u16_of(&v["fromT"]));
        m.queries[0].set_query_class(kerndns_core::proto::rr::DNSClass::from(u16_of(&v["fromC"])));
        s.serve(m).await;
        let got = seen.lock().unwrap().first().cloned();
        let want = (str_of(&v["to"]).to_string(), u16_of(&v["toT"]), u16_of(&v["toC"]));
        let res = match got {
            Some(g) if g == want => Ok(()),
            g => Err(format!("next got {g:?}, expected {want:?}")),
        };
        r.check(id, &row, res);
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// A `dns.EDNS0` of a table: EDNS0_LOCAL, EDNS0_NSID or EDNS0_SUBNET.
fn opt_from(v: &Value) -> EdnsOption {
    if let Some(n) = v.get("Nsid") {
        EdnsOption::NSID(NSIDPayload::new(hex(str_of(n))).unwrap())
    } else if v.get("Family").is_some() {
        let addr = str_of(&v["Address"]).parse().unwrap();
        EdnsOption::Subnet(ClientSubnet::new(
            addr,
            u16_of(&v["SourceNetmask"]) as u8,
            u16_of(&v["SourceScope"]) as u8,
        ))
    } else {
        EdnsOption::Unknown(u16_of(&v["Code"]), hex(str_of(&v["Data"]["bytes"])))
    }
}

/// An option as `optsEqual` compares it: the type, then code and data,
/// the NSID, or the subnet's family, netmask, scope and address.
fn opt_key(o: &EdnsOption) -> String {
    let hex = |d: &[u8]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
    match o {
        EdnsOption::Unknown(3, d) => format!("nsid {}", hex(d)),
        EdnsOption::NSID(p) => format!("nsid {}", hex(p.as_ref())),
        EdnsOption::Unknown(c, d) => format!("local {c} {}", hex(d)),
        EdnsOption::Subnet(s) => format!(
            "subnet {} {} {} {}",
            if s.addr().is_ipv4() { 1 } else { 2 },
            s.source_prefix(),
            s.scope_prefix(),
            s.addr()
        ),
        #[allow(unreachable_patterns)]
        o => format!("{o:?}"),
    }
}

fn opts_of(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .map(|o| opt_key(&opt_from(o)))
        .collect()
}

/// `m.SetEdns0(4096, true)` with `opts` appended, if `opts` isn't nil.
fn with_opts(m: &mut Message, opts: &Value) {
    if let Some(a) = opts.as_array() {
        set_edns(m, 4096, true);
        let e = m.edns.as_mut().unwrap().options_mut();
        for o in a {
            e.insert(opt_from(o));
        }
    }
}

/// The options of the response's OPT record, `None` without one.
fn resp_opts(m: &Message) -> Option<Vec<String>> {
    m.edns
        .as_ref()
        .map(|e| e.options().options.iter().map(|(_, o)| opt_key(o)).collect())
}

/// `rewrite` with `rules` (one per line) and `msgPrinter` behind it.
async fn printer_server(tag: &str, rules: &[String]) -> Server {
    printer(tag);
    let rules: String = rules.iter().map(|r| format!(" rewrite {r}\n")).collect();
    Server::new(&format!(".:53 {{\n{rules} nomad {tag} reply\n}}")).await
}

/// TestRewriteEDNS0Local, TestRewriteEDNS0LocalVariable,
/// TestRewriteEDNS0Revert, TestRewriteEDNS0Unset and TestEdns0MultiRule:
/// `newEdns0Rule("stop", args...)` on `example.com. A`, the options of the
/// response's OPT record compared with `optsEqual`. The Go tests set the
/// DO bit they check on the response just before checking it, so it isn't
/// compared.
async fn edns0(r: &mut Run) {
    for id in [
        "TestRewriteEDNS0Local/tests",
        "TestRewriteEDNS0LocalVariable/tests",
        "TestRewriteEDNS0Revert/tests",
        "TestRewriteEDNS0Unset/tests",
        "TestEdns0MultiRule/tests",
    ] {
        for (row, v) in r.rows(id) {
            let tag = format!("rewrite-{id}-{row}");
            let multi = id.starts_with("TestEdns0MultiRule");
            let rules: Vec<String> = if multi {
                v["rules"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|a| {
                        let a: Vec<&str> = a.as_array().unwrap().iter().map(str_of).collect();
                        format!("{} edns0 {}", a[0], a[1..].join(" "))
                    })
                    .collect()
            } else {
                vec![format!("stop edns0 {}", args(&v["args"]))]
            };
            let mut s = printer_server(&tag, &rules).await;
            // test.ResponseWriter is UDP ({protocol})
            s.proto = Protocol::Udp;
            let mut m = question("example.com.", 1);
            // the request's options: MultiRule and Unset; Revert appends
            // its `fromOpts` to the response instead
            if multi || id.starts_with("TestRewriteEDNS0Unset") {
                with_opts(&mut m, &v["fromOpts"]);
            }
            let served = s.serve(m).await;
            let res = (|| {
                let resp = served.written().ok_or("no response")?;
                let Some(mut got) = resp_opts(resp) else {
                    // LocalVariable: no OPT when the rule didn't apply
                    if v["toOpts"].is_null() {
                        return Ok(());
                    }
                    return Err("EDNS0 options not set".to_string());
                };
                if id.starts_with("TestRewriteEDNS0Revert") {
                    got.extend(opts_of(&v["fromOpts"]));
                }
                let want = opts_of(&v["toOpts"]);
                if got != want {
                    return Err(format!("Expected {want:?} but got {got:?}"));
                }
                Ok(())
            })();
            r.check(id, &row, res);
        }
    }
}

/// `getRecordValueForRewrite`.
fn record_value(r: &Record) -> String {
    let n: Option<Name> = match &r.data {
        RData::SRV(s) => Some(s.target.clone()),
        RData::MX(m) => Some(m.exchange.clone()),
        RData::CNAME(c) => Some(c.0.clone()),
        RData::NS(n) => Some(n.0.clone()),
        RData::NAPTR(n) => Some(n.replacement.clone()),
        RData::SOA(s) => Some(s.mname.clone()),
        RData::PTR(p) => Some(p.0.clone()),
        _ => dname_target(r),
    };
    n.map(|n| n.to_string()).unwrap_or_default()
}

/// A question name as KernDNS has it: fully qualified.
fn fqdn(s: &str) -> String {
    if s.ends_with('.') {
        s.to_string()
    } else {
        format!("{s}.")
    }
}

/// reverter_test.go: `tests` (TestResponseReverter) and `valueTests`
/// (TestValueResponseReverter), each with every rule set of its test. The
/// request carries the table's answer (and extra) records, which
/// `msgPrinter` echoes.
async fn reverter(r: &mut Run) {
    let id = "tests";
    let rule_sets: Vec<Vec<String>> = ["stop", "continue"]
        .iter()
        .map(|mode| vec![format!(r"{mode} name regex (core)\.(dns)\.(rocks) {{2}}.{{1}}.{{3}} answer name (dns)\.(core)\.(rocks) {{2}}.{{1}}.{{3}}")])
        .collect();
    for (row, v) in r.rows(id) {
        let mut res = Ok(());
        for (i, rules) in rule_sets.iter().enumerate() {
            let tag = format!("rewrite-reverter-{row}-{i}");
            let s = printer_server(&tag, rules).await;
            let mut m = question(str_of(&v["from"]), u16_of(&v["fromType"]));
            m.answers = records(&v["answer"]);
            let served = s.serve(m).await;
            let Some(resp) = served.written() else {
                res = Err(format!("rule set {i}: no response"));
                continue;
            };
            let q = &resp.queries[0];
            let (want, want_t) = (fqdn(str_of(&v["to"])), u16_of(&v["toType"]));
            if q.name().to_string() != want || u16::from(q.query_type()) != want_t {
                res = Err(format!(
                    "rule set {i}: question {} {}, expected {want} {want_t}",
                    q.name(),
                    q.query_type()
                ));
            }
        }
        r.check(id, &row, res);
    }

    let id = "valueTests";
    let rule_sets: Vec<Vec<String>> = vec![
        vec![r"stop name regex (.*)\.domain\.uk {1}.cluster.local answer name (.*)\.cluster\.local {1}.domain.uk answer value (.*)\.cluster\.local {1}.domain.uk".into()],
        vec![r"continue name regex (.*)\.domain\.uk {1}.cluster.local answer name (.*)\.cluster\.local {1}.domain.uk answer value (.*)\.cluster\.local {1}.domain.uk".into()],
        vec![r"stop name suffix .domain.uk .cluster.local answer auto answer value (.*)\.cluster\.local {1}.domain.uk".into()],
        vec![
            "continue name suffix .domain.uk .domain.us answer auto".into(),
            "stop name suffix .domain.us .cluster.local answer auto".into(),
        ],
    ];
    for (row, v) in r.rows(id) {
        let mut res = Ok(());
        for (i, rules) in rule_sets.iter().enumerate() {
            let tag = format!("rewrite-value-{row}-{i}");
            let s = printer_server(&tag, rules).await;
            let mut m = question(str_of(&v["from"]), u16_of(&v["fromType"]));
            m.answers = records(&v["answer"]);
            m.additionals = records(&v["extra"]);
            let served = s.serve(m).await;
            let check = || -> Result<(), String> {
                let resp = served.written().ok_or("no response")?;
                let q = &resp.queries[0];
                let (want, want_t) = (fqdn(str_of(&v["to"])), u16_of(&v["toType"]));
                if q.name().to_string() != want || u16::from(q.query_type()) != want_t {
                    return Err(format!(
                        "question {} {}, expected {want} {want_t}",
                        q.name(),
                        q.query_type()
                    ));
                }
                let a = resp.answers.first().ok_or("No Answers")?;
                if u16::from(a.record_type()) != u16_of(&v["expectAnswerType"]) {
                    return Err(format!("Unexpected Answer Record Type {}", a.record_type()));
                }
                let value = record_value(a);
                if value != str_of(&v["expectValue"]) {
                    return Err(format!(
                        "Expected Target to be {:?} but was {value:?}",
                        v["expectValue"]
                    ));
                }
                let x = resp
                    .additionals
                    .first()
                    .filter(|x| x.record_type() == RecordType::A)
                    .ok_or("Unexpected Additional Record Type / No Additional Records")?;
                if x.name.to_string() != str_of(&v["expectAddlName"]) {
                    return Err(format!(
                        "Expected Extra Name to be {:?} but was {:?}",
                        v["expectAddlName"],
                        x.name.to_string()
                    ));
                }
                Ok(())
            };
            if let Err(e) = check() {
                res = Err(format!("rule set {i}: {e}"));
            }
        }
        r.check(id, &row, res);
    }
}
