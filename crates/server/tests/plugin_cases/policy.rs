//! Policy plugins: acl; and forward, grpc and tls setup tables.

use kerndns_core::proto::rr::rdata::opt::EdnsOption;

use crate::harness::*;

/// The extended DNS error code of a response, if any.
pub fn ede(m: &kerndns_core::proto::op::Message) -> Option<u16> {
    m.edns.as_ref().and_then(|e| match e.option(15.into()) {
        Some(EdnsOption::Unknown(_, d)) if d.len() >= 2 => Some(u16::from_be_bytes([d[0], d[1]])),
        _ => None,
    })
}

/// forward setup tables whose shape the generic driver doesn't know.
pub async fn forward(r: &mut Run) {
    // TestNextAlternate: these must not parse
    let id = "TestNextAlternate/testsInvalid";
    for (row, v) in r.rows(id) {
        let res = match setup(str_of(&v)) {
            Err(_) => Ok(()),
            Ok(()) => Err(format!("expected an error for {:?}", str_of(&v))),
        };
        r.check(id, &row, res);
    }
    // an expected error message, empty for success
    setup_rows(
        r,
        "TestFailoverValidation/cases",
        "input",
        "wantError",
        Some("wantError"),
    );
    setup_rows(
        r,
        "TestSourceAddress/tests",
        "input",
        "expectedErr",
        Some("expectedErr"),
    );
    resolvconf(r, kerndns_plugins::forward::upstream_names);
}

/// tls acme_test.go: TestParseACMETLSErrors (setup fails with `want`);
/// tls_test.go: TestTLS, whose certificates are relative to the Go
/// package directory (the test's working directory): here the `root`.
pub async fn tls(r: &mut Run) {
    setup_rows(r, "TestParseACMETLSErrors/tests", "input", "want", Some("want"));
    let root = go_dir("plugin/tls");
    let o = SetupOpts {
        root: Some(&root),
        ..Default::default()
    };
    setup_rows_with(r, "TestTLS/tests", "input", "shouldErr", Some("expectedErrContent"), &o);
}

/// setup_test.go: TestSetupResolvconf. The Go test writes its resolv.conf
/// files into its working directory; here into a temporary directory,
/// with the file names in the input made absolute. `expectedNames` are
/// the proxies' names (`Proxy.Addr()`).
fn resolvconf(r: &mut Run, names: fn(&[String]) -> Result<Vec<String>, String>) {
    let dir = TempDir::new();
    let files = [
        ("resolv.conf", "nameserver 10.10.255.252\nnameserver 10.10.255.253"),
        (
            "resolv-ipv6.conf",
            "nameserver 0388:d254:7aec:6892:9f7f:e93b:5806:1b0f%en0",
        ),
        ("empty.conf", "# nameserver 1.1.1.1\n# nameserver 1.0.0.1"),
        ("null.conf", ""),
    ];
    let paths: Vec<(&str, String)> = files.iter().map(|(n, c)| (*n, dir.write(n, c))).collect();
    let id = "TestSetupResolvconf/tests";
    for (row, v) in r.rows(id) {
        // `null.conf` is in the Go test's t.TempDir()
        let args: Vec<String> = str_of(&v["input"])
            .split_whitespace()
            .map(|a| {
                let base = a.rsplit('/').next().unwrap_or(a);
                match paths.iter().find(|(n, _)| *n == base) {
                    Some((_, p)) => p.clone(),
                    None => a.to_string(),
                }
            })
            .collect();
        let input = args.join(" ");
        let res = match (setup(&input), v["shouldErr"].as_bool().unwrap_or(false)) {
            (Ok(()), true) => Err(format!("expected an error for {input:?}")),
            (Err(e), false) => Err(format!("unexpected error for {input:?}: {e}")),
            (Err(e), true) => {
                let want = str_of(&v["expectedErr"]);
                if e.contains(want) {
                    Ok(())
                } else {
                    Err(format!("error {e:?} does not contain {want:?}"))
                }
            }
            (Ok(()), false) => names(&args[2..]).and_then(|got| {
                let want: Vec<&str> = v["expectedNames"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(str_of)
                    .collect();
                for (j, n) in want.iter().enumerate() {
                    if got.get(j).map(String::as_str) != Some(*n) {
                        return Err(format!("{j}: expected {n:?}, got {:?}", got.get(j)));
                    }
                }
                Ok(())
            }),
        };
        r.check(id, &row, res);
    }
}

/// grpc setup_test.go: TestSetupResolvconf.
pub async fn grpc(r: &mut Run) {
    resolvconf(r, kerndns_plugins::grpc::upstream_names);
}

/// acl_test.go and setup_test.go.
pub async fn acl(r: &mut Run) {
    let id = "TestACLServeDNS/tests";
    for (row, v) in r.rows(id) {
        // the zones become the server block's keys and the writer's zone;
        // "eth0" (an IPv6 interface zone for "Address%ifname") can't be a
        // key the query routes to, and a SocketAddr has no zone name, so
        // that row runs in "." from the plain address
        let a = &v["args"];
        let key = match v["zones"].as_array().and_then(|z| z.first()).map(str_of) {
            Some(z) if z.contains('.') => z,
            _ => ".",
        };
        let s = Server::new(&format!(
            "{key}:53 {{\n {}\n nomad acl rcode NOERROR\n}}",
            str_of(&v["config"])
        ))
        .await;
        let ip = str_of(&a["sourceIP"]);
        let remote = if ip.contains(':') {
            format!("[{ip}]:40212")
        } else {
            format!("{ip}:40212")
        };
        // the EDE travels in an OPT record, which acl adds only when the
        // query has one (CoreDNS #8749, after v1.15.0, whose test sends
        // these rows with EDNS; 1.15.0's sends them without)
        let want_ede = u16_of(&v["wantExtendedErrorCode"]);
        let mut q = question(str_of(&a["domain"]), u16_of(&a["qtype"]));
        if want_ede != 0 {
            set_edns(&mut q, 4096, false);
        }
        let served = s.serve_from(q, &remote).await;
        let res = (|| {
            // testResponseWriter: Rcode stays 0 if nothing is written
            let rcode = served.written().map_or(0, |m| u16::from(m.metadata.response_code));
            if rcode != u16_of(&v["wantRcode"]) {
                return Err(format!("Rcode = {rcode}, want {}", v["wantRcode"]));
            }
            if v["expectNoResponse"].as_bool() == Some(true) && served.wrote {
                return Err("responded to client when not expected".into());
            }
            if want_ede != 0 {
                let got = served.written().and_then(ede);
                if got != Some(want_ede) {
                    return Err(format!("Extended DNS Error = {got:?}, want {want_ede}"));
                }
            }
            Ok(())
        })();
        r.check(id, &row, res);
    }
    setup_rows(r, "TestSetup/tests", "config", "wantErr", None);
}
