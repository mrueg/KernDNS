//! `dnssec { key aws_secretsmanager SECRET }` end to end: the binary reads
//! the key pair from a local Secrets Manager endpoint
//! (`AWS_ENDPOINT_URL_SECRETS_MANAGER`, static credentials from the
//! environment) and signs the zone with it; a missing secret stops startup
//! with the SDK's error, worded as CoreDNS's.
#![cfg(feature = "aws")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kerndns_core::proto::dnssec::rdata::{DNSSECRData, RRSIG};
use kerndns_core::proto::dnssec::{PublicKey, Verifier};
use kerndns_core::proto::op::Message;
use kerndns_core::proto::rr::{RData, RecordType};

// An ECDSAP256SHA256 key pair from plugin/dnssec/dnssec_test.go.
const PUB_KEY: &str = "example.org. IN DNSKEY 257 3 13 tVRWNSGpHZbCi7Pr7OmbADVUO3MxJ0Lb8Lk3o/HBHqCxf5K/J50lFqRa 98lkdAIiFOVRy8LyMvjwmxZKwB5MNw==";
const PRIV_KEY: &str = "Private-key-format: v1.3
Algorithm: 13 (ECDSAP256SHA256)
PrivateKey: i8j4OfDGT8CQt24SDwLz2hg9yx4qKOEOh1LvbAuSp1c=
Created: 20160423211746
Publish: 20160423211746
Activate: 20160423211746
";

/// Answer every Secrets Manager request with `status` and `body`, one
/// request per connection; returns the endpoint URL and the X-Amz-Target
/// and body of each request.
/// X-Amz-Target and body of each request the mock got.
type Seen = Arc<Mutex<Vec<(String, String)>>>;

fn mock(status: u16, body: String) -> (String, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let seen: Seen = Arc::default();
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut conn) = conn else { return };
            let mut r = BufReader::new(conn.try_clone().unwrap());
            let (mut target, mut len) = (String::new(), 0usize);
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            loop {
                line.clear();
                r.read_line(&mut line).unwrap();
                let Some((k, v)) = line.trim_end().split_once(':') else {
                    break;
                };
                match k.to_ascii_lowercase().as_str() {
                    "x-amz-target" => target = v.trim().to_string(),
                    "content-length" => len = v.trim().parse().unwrap(),
                    _ => {}
                }
            }
            let mut b = vec![0; len];
            r.read_exact(&mut b).unwrap();
            s2.lock().unwrap().push((target, String::from_utf8(b).unwrap()));
            let reason = if status == 200 { "OK" } else { "Bad Request" };
            let _ = write!(
                conn,
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/x-amz-json-1.1\r\nx-amzn-RequestId: req-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (url, seen)
}

/// The binary with a Corefile on stdin and only the AWS settings the test
/// gives in its environment (no profile, no instance metadata).
fn spawn(bin: &str, endpoint: &str, corefile: &str) -> Child {
    let mut child = Command::new(bin)
        .args(["-conf", "stdin"])
        .env_clear()
        .env("AWS_ENDPOINT_URL_SECRETS_MANAGER", endpoint)
        .env("AWS_ACCESS_KEY_ID", "AKIDTEST")
        .env("AWS_SECRET_ACCESS_KEY", "secret")
        .env("AWS_REGION", "us-east-1")
        .env("AWS_CONFIG_FILE", "/nonexistent/config")
        .env("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent/credentials")
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(corefile.as_bytes()).unwrap();
    child
}

/// `example.org. DNSKEY` with the DO bit, over UDP.
fn query_dnskey(port: u16) -> Option<Message> {
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
    for label in ["example", "org"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 48, 0, 1]);
    // OPT: 4096 bytes, DO
    q.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]);
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    s.send_to(&q, ("127.0.0.1", port)).unwrap();
    let mut buf = [0u8; 4096];
    let n = s.recv(&mut buf).ok()?;
    Some(Message::from_vec(&buf[..n]).unwrap())
}

fn secret_response() -> String {
    serde_json::json!({
        "ARN": "arn:aws:secretsmanager:us-east-1:123456789012:secret:dnssec-key-AbCdEf",
        "Name": "dnssec-key",
        "VersionId": "v1",
        "SecretString": serde_json::json!({"key": PUB_KEY, "private": PRIV_KEY}).to_string(),
    })
    .to_string()
}

fn signs_with_secret(bin: &str) {
    // on a fresh port (and mock) while the one picked was taken
    let ((m, mut child, seen), _) = kerndns_testutil::retry(|[port]| {
        let (endpoint, seen) = mock(200, secret_response());
        let corefile = format!(
            "example.org:{port} {{\n bind 127.0.0.1\n dnssec {{\n  key aws_secretsmanager dnssec-key\n }}\n whoami\n}}\n"
        );
        let mut child = spawn(bin, &endpoint, &corefile);
        let start = Instant::now();
        loop {
            if let Some(m) = query_dnskey(port) {
                return Ok((m, child, seen));
            }
            if let Ok(Some(_)) = child.try_wait() {
                return Err(format!("exited: {:?}", child.wait_with_output()));
            }
            assert!(start.elapsed() < Duration::from_secs(20), "server did not answer");
        }
    });
    let _ = child.kill();
    let _ = child.wait();

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "one GetSecretValue");
    assert_eq!(seen[0].0, "secretsmanager.GetSecretValue");
    let body: serde_json::Value = serde_json::from_str(&seen[0].1).unwrap();
    assert_eq!(body["SecretId"], "dnssec-key");

    let dnskeys: Vec<_> = m
        .answers
        .iter()
        .filter(|r| r.record_type() == RecordType::DNSKEY)
        .collect();
    assert_eq!(dnskeys.len(), 1, "{m}");
    let RData::DNSSEC(DNSSECRData::DNSKEY(key)) = &dnskeys[0].data else {
        unreachable!()
    };
    assert_eq!(
        data_encoding::BASE64.encode(key.public_key().public_bytes()),
        "tVRWNSGpHZbCi7Pr7OmbADVUO3MxJ0Lb8Lk3o/HBHqCxf5K/J50lFqRa98lkdAIiFOVRy8LyMvjwmxZKwB5MNw=="
    );
    let sigs: Vec<(&RRSIG, _)> = m
        .answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::DNSSEC(DNSSECRData::RRSIG(s)) => Some((s, r)),
            _ => None,
        })
        .collect();
    assert_eq!(sigs.len(), 1, "{m}");
    let (sig, r) = sigs[0];
    assert_eq!(sig.input().key_tag, key.calculate_key_tag().unwrap());
    key.verify_rrsig(&r.name, r.dns_class, sig, dnskeys.into_iter())
        .expect("RRSIG verifies with the secret's key");
}

fn missing_secret_is_fatal(bin: &str) {
    let (endpoint, _) = mock(
        400,
        r#"{"__type":"ResourceNotFoundException","Message":"Secrets Manager can't find the specified secret."}"#
            .to_string(),
    );
    let port = kerndns_testutil::free_port();
    let corefile =
        format!("example.org:{port} {{\n bind 127.0.0.1\n dnssec {{\n  key aws_secretsmanager nothere\n }}\n}}\n");
    let out = spawn(bin, &endpoint, &corefile).wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "plugin/dnssec: operation error Secrets Manager: GetSecretValue, https response error StatusCode: 400, RequestID: req-1, ResourceNotFoundException: Secrets Manager can't find the specified secret."
        ),
        "{stderr}"
    );
}

#[test]
fn signs_with_the_key_from_the_secret() {
    signs_with_secret(env!("CARGO_BIN_EXE_kerndns"));
}

#[test]
fn missing_secret_stops_startup() {
    missing_secret_is_fatal(env!("CARGO_BIN_EXE_kerndns"));
}

/// The same against CoreDNS (`target/coredns-ref`, from
/// `cargo xtask difftest`, or `$COREDNS_REF`).
#[test]
#[ignore = "needs a CoreDNS binary"]
fn against_coredns() {
    let bin = std::env::var("COREDNS_REF")
        .unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/coredns-ref").to_string());
    signs_with_secret(&bin);
    missing_secret_is_fatal(&bin);
}
