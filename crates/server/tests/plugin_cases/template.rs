//! plugin/template: the `var`/`expr` tables (Corefile snippets with a
//! query and the expected rcode and sections) and `TestHandler`'s
//! templates, given as Go structs and turned into Corefiles.

use kerndns_core::proto::rr::{DNSClass, RecordType};
use serde_json::Value;

use crate::harness::*;
use crate::policy::ede;

/// `dns.RcodeToString` for the rcodes the tables use.
fn rcode_name(c: u16) -> String {
    match c {
        0 => "NOERROR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        5 => "REFUSED".into(),
        n => n.to_string(),
    }
}

/// A Corefile string token.
fn quoted(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The Corefile for a Go `template` struct (`tmpl` of `TestHandler`).
fn template_corefile(t: &Value, tag: &str) -> String {
    let names = |v: &Value| -> Vec<String> {
        v.as_array()
            .into_iter()
            .flatten()
            .map(|z| str_of(z).to_string())
            .collect()
    };
    let class = DNSClass::from(u16_of(&t["qclass"]));
    let typ = RecordType::from(u16_of(&t["qtype"]));
    let mut b = format!("template {class} {typ} {} {{\n", names(&t["zones"]).join(" "));
    for re in names(&t["regex"]) {
        b += &format!(" match {}\n", quoted(&re));
    }
    for section in ["answer", "additional", "authority"] {
        for tm in t[section].as_array().into_iter().flatten() {
            b += &format!(" {section} {}\n", quoted(str_of(&tm["text"])));
        }
    }
    b += &format!(" rcode {}\n", rcode_name(u16_of(&t["rcode"])));
    if let Some(e) = t["ederror"].as_object() {
        b += &format!(" ederror {} {}\n", u16_of(&e["code"]), quoted(str_of(&e["reason"])));
    }
    let fall = names(&t["fall"]["Zones"]);
    if !fall.is_empty() {
        b += &format!(" fallthrough {}\n", fall.join(" "));
    }
    b += "}";
    format!(".:53 {{\n{b}\n nomad {tag} rcode REFUSED\n}}")
}

/// The records of a section as text, sorted.
fn texts(v: &Value) -> Vec<String> {
    let mut out: Vec<String> = records(v).iter().map(|r| r.to_string()).collect();
    out.sort();
    out
}

pub async fn drive(r: &mut Run) {
    for id in ["TestVar/tests", "TestExpr/tests"] {
        for (row, v) in r.rows(id) {
            let tag = format!("template-{id}-{row}");
            let corefile = format!(".:53 {{\n{}\n nomad {tag} rcode REFUSED\n}}", str_of(&v["config"]));
            let res = async {
                let s = Server::try_new(&corefile).await?;
                let qtype = match u16_of(&v["qtype"]) {
                    0 => 1,
                    t => t,
                };
                let served = s.serve(question(str_of(&v["qname"]), qtype)).await;
                let want = u16_of(&v["expectedCode"]);
                if want == 3841 {
                    // rcodeFallthrough (3841): the next plugin was called
                    return if next_calls(&tag) == 1 {
                        Ok(())
                    } else {
                        Err("expected a fallthrough".to_string())
                    };
                }
                if served.code() != Some(want) {
                    return Err(format!("expected rcode {want}, got {:?}", served.rcode));
                }
                if want != 0 {
                    return Ok(());
                }
                let m = served.written().ok_or("no response")?;
                for (name, w, g) in [
                    ("answer", &v["expectedAnswer"], &m.answers),
                    ("additional", &v["expectedExtra"], &m.additionals),
                    ("authority", &v["expectedNs"], &m.authorities),
                ] {
                    let mut g: Vec<String> = g.iter().map(|r| r.to_string()).collect();
                    g.sort();
                    if texts(w) != g {
                        return Err(format!("{name}: {g:?} != {:?}", texts(w)));
                    }
                }
                Ok(())
            }
            .await;
            r.check(id, &row, res);
        }
    }
    // TestHandler: the checks are Go closures (verifyResponse); each
    // template renders one record, so the sections have as many records
    // as the struct has templates. The error texts are covered by the
    // template unit tests (go/gotmplcases).
    let id = "TestHandler/tests";
    for (row, v) in r.rows(id) {
        let tag = format!("template-handler-{row}");
        let t = &v["tmpl"];
        let corefile = template_corefile(t, &tag);
        let res = async {
            let s = Server::try_new(&corefile)
                .await
                .map_err(|e| format!("{e}\n{corefile}"))?;
            let mut q = question(str_of(&v["qname"]), u16_of(&v["qtype"]));
            q.queries[0].set_query_class(DNSClass::from(u16_of(&v["qclass"])));
            let served = s.serve(q).await;
            let want = u16_of(&v["expectedCode"]);
            if want == 3841 {
                return if next_calls(&tag) == 1 {
                    Ok(())
                } else {
                    Err("expected a fallthrough".to_string())
                };
            }
            if served.code() != Some(want) {
                return Err(format!("expected rcode {want}, got {:?}", served.rcode));
            }
            if !str_of(&v["expectedErr"]).is_empty() || u16_of(&t["rcode"]) == 2 {
                return match served.written() {
                    None => Ok(()),
                    Some(_) => Err("wrote a response".into()),
                };
            }
            let m = served.written().ok_or("no response")?;
            let count = |k: &str| t[k].as_array().map_or(0, Vec::len);
            for (name, want, got) in [
                ("answer", count("answer"), m.answers.len()),
                ("additional", count("additional"), m.additionals.len()),
                ("authority", count("authority"), m.authorities.len()),
            ] {
                if want != got {
                    return Err(format!("{name}: expected {want} records, got {got}"));
                }
            }
            if let Some(e) = t["ederror"].as_object()
                && ede(m) != Some(u16_of(&e["code"]))
            {
                return Err(format!("expected extended error {}, got {:?}", e["code"], ede(m)));
            }
            Ok(())
        }
        .await;
        r.check(id, &row, res);
    }

    // TestExprMatch: whether the template matches (answers) or falls through
    let id = "TestExprMatch/tests";
    for (row, v) in r.rows(id) {
        let tag = format!("template-match-{row}");
        let corefile = format!(".:53 {{\n{}\n nomad {tag} rcode REFUSED\n}}", str_of(&v["config"]));
        let res = async {
            let s = Server::try_new(&corefile).await?;
            let served = s.serve(question(str_of(&v["qname"]), 1)).await;
            let matched = served.wrote && next_calls(&tag) == 0;
            let fell = next_calls(&tag) == 1;
            if matched != v["expectedMatch"].as_bool().unwrap_or(false) {
                return Err(format!("expected match {}, got {matched}", v["expectedMatch"]));
            }
            if !matched && fell != v["expectedFthrough"].as_bool().unwrap_or(false) {
                return Err(format!("expected fallthrough {}, got {fell}", v["expectedFthrough"]));
            }
            Ok(())
        }
        .await;
        r.check(id, &row, res);
    }
}
