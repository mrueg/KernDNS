//! `-log-format=json`, like CoreDNS's `TestJSONLoggingProcess` (which runs
//! CoreDNS's own main and can't be pointed at KernDNS): every line the
//! binary writes is a JSON record with `time`, `level` and `msg`, the
//! startup output and the `log` plugin's query records included, and
//! startup errors are one `FATAL` record on stderr.

use std::io::Write;
use std::net::UdpSocket;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

/// `whoami.example.org. A` over UDP; whether an answer came back.
fn query(port: u16) -> bool {
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["whoami", "example", "org"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    s.send_to(&q, ("127.0.0.1", port)).unwrap();
    let mut buf = [0u8; 512];
    s.recv(&mut buf).is_ok()
}

/// Run the binary with `args` and `stdin`, on a server let it answer one
/// query and stop it with SIGINT (unless it exits first).
fn run(args: &[&str], stdin: &str, serve: Option<u16>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_kerndns"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    if let Some(port) = serve {
        let start = Instant::now();
        while !query(port) {
            if child.try_wait().unwrap().is_some() {
                return child.wait_with_output().unwrap();
            }
            assert!(start.elapsed() < Duration::from_secs(20), "server did not answer");
        }
        let ok = Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status()
            .unwrap()
            .success();
        assert!(ok);
    }
    child.wait_with_output().unwrap()
}

/// Every line of `out` as a JSON record with the common fields.
fn records(out: &[u8]) -> Vec<serde_json::Map<String, Value>> {
    String::from_utf8_lossy(out)
        .lines()
        .map(|l| {
            let v: Value = serde_json::from_str(l).unwrap_or_else(|e| panic!("non-JSON line {l:?}: {e}"));
            let r = v.as_object().unwrap().clone();
            assert!(
                r["time"].is_string() && r["level"].is_string() && r["msg"].is_string(),
                "{l}"
            );
            r
        })
        .collect()
}

fn corefile(port: u16) -> String {
    format!(".:{port} {{\n    bind 127.0.0.1\n    log . \"{{name}} {{rcode}}\"\n    whoami\n}}\n")
}

/// [`run`] with `args` on a server for [`corefile`] on stdin, on a fresh
/// port while the one picked was taken; the output and the port.
fn serve(args: &[&str]) -> (Output, u16) {
    let (out, [port]) = kerndns_testutil::retry(|[port]| {
        let out = run(args, &corefile(port), Some(port));
        let err = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() && kerndns_testutil::addr_in_use(&err) {
            return Err(err.into_owned());
        }
        Ok(out)
    });
    (out, port)
}

#[test]
fn json_records() {
    let (out, port) = serve(&["-log-format=json", "-conf", "stdin"]);
    assert!(out.status.success(), "{out:?}");
    assert!(out.stderr.is_empty(), "{}", String::from_utf8_lossy(&out.stderr));
    let recs = records(&out.stdout);
    let msgs: Vec<&str> = recs.iter().map(|r| r["msg"].as_str().unwrap()).collect();
    assert!(msgs.contains(&format!(".:{port} on 127.0.0.1").as_str()), "{msgs:?}");
    let version = recs
        .iter()
        .find(|r| r["msg"].as_str().unwrap().starts_with("KernDNS-"))
        .expect("version record");
    assert_eq!(version["level"], "INFO");
    assert!(version.get("plugin").is_none());
    assert!(msgs.contains(&"SIGINT: Shutting down"), "{msgs:?}");

    let q = recs
        .iter()
        .find(|r| r.get("plugin").is_some_and(|p| p == "log"))
        .expect("query record");
    assert_eq!(q["level"], "INFO");
    assert_eq!(q["msg"], "whoami.example.org. NOERROR");
    assert_eq!(q["client_ip"], "127.0.0.1");
    assert!(q["client_port"].as_u64().is_some_and(|p| p > 0));
    assert_eq!(q["qname"], "whoami.example.org.");
    assert_eq!(q["qtype"], "A");
    assert_eq!(q["qclass"], "IN");
    assert_eq!(q["protocol"], "udp");
    assert_eq!(q["id"], 0x1234);
    assert_eq!(q["opcode"], 0);
    assert_eq!(q["request_size"], 36);
    assert_eq!(q["dnssec_ok"], false);
    assert_eq!(q["bufsize"], 512);
    assert_eq!(q["rcode"], "NOERROR");
    assert!(q["response_size"].as_u64().is_some_and(|n| n > 36));
    assert!(q["duration_seconds"].is_f64() || q["duration_seconds"].is_u64());
    // field order, as slog writes it
    let line = String::from_utf8_lossy(&out.stdout)
        .lines()
        .find(|l| l.contains("\"plugin\":\"log\""))
        .unwrap()
        .to_string();
    let pos: Vec<usize> = [
        "time",
        "level",
        "msg",
        "plugin",
        "client_ip",
        "client_port",
        "qname",
        "qtype",
        "qclass",
        "protocol",
        "id",
        "opcode",
        "request_size",
        "dnssec_ok",
        "bufsize",
        "rcode",
        "response_size",
        "duration_seconds",
    ]
    .iter()
    .map(|k| {
        line.find(&format!("\"{k}\":"))
            .unwrap_or_else(|| panic!("{k} missing: {line}"))
    })
    .collect();
    assert!(pos.windows(2).all(|w| w[0] < w[1]), "{line}");
    assert!(line.starts_with("{\"time\":\""), "{line}");
    assert_eq!(q.len(), pos.len(), "{line}");
}

#[test]
fn quiet_has_no_startup_records() {
    let (out, _) = serve(&["-log-format=json", "-quiet", "-conf=stdin"]);
    assert!(out.status.success(), "{out:?}");
    let recs = records(&out.stdout);
    assert!(!recs.iter().any(|r| r["msg"].as_str().unwrap().contains("KernDNS-")));
    assert!(
        !recs
            .iter()
            .any(|r| r["msg"].as_str().unwrap().contains(" on 127.0.0.1"))
    );
    assert!(recs.iter().any(|r| r.get("plugin").is_some_and(|p| p == "log")));
}

#[test]
fn text_is_the_default() {
    let (out, port) = serve(&["-conf=stdin"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[INFO] whoami.example.org. NOERROR\n"), "{stdout}");
    assert!(stdout.contains(&format!(".:{port} on 127.0.0.1\n")), "{stdout}");
}

#[test]
fn startup_errors_are_one_fatal_record_on_stderr() {
    for args in [
        &["-log-format=json", "-conf=stdin"][..],
        &["-log-format=json", "-conf=does-not-exist/Corefile"],
        &["-log-format=json", "unexpected"],
    ] {
        let out = run(args, ".:0 {\n    invalid-plugin\n}\n", None);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {out:?}");
        assert!(out.stdout.is_empty(), "{args:?}: {out:?}");
        let recs = records(&out.stderr);
        assert_eq!(recs.len(), 1, "{args:?}: {out:?}");
        assert_eq!(recs[0]["level"], "FATAL");
        if args[1] == "unexpected" {
            assert_eq!(recs[0]["msg"], "extra command line arguments: [unexpected]");
        }
    }
}

#[test]
fn invalid_format_and_plain_text_commands() {
    let out = run(&["-log-format=invalid"], "", None);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "unknown log format \"invalid\": expected text or json\n"
    );
    // -version and -plugins print text, as in CoreDNS
    for flag in ["-version", "-plugins"] {
        let out = run(&["-log-format=json", flag], "", None);
        assert!(out.status.success());
        assert!(!out.stdout.is_empty() && serde_json::from_slice::<Value>(&out.stdout).is_err());
    }
}
