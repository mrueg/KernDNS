//! A startup hook that fails stops the process with the hook's error on
//! stderr and exit status 1, as CoreDNS's `log.Fatal` of caddy's bare
//! `OnStartup` error: `health` on an address in use prints
//! `listen tcp ADDR: bind: address already in use`, no `plugin/health:`.

use std::net::TcpListener;
use std::process::Command;

#[test]
fn failing_startup_hook_is_fatal() {
    run(env!("CARGO_BIN_EXE_kerndns"));
}

/// The same against CoreDNS (`target/coredns-ref`, from
/// `cargo xtask difftest`, or `$COREDNS_REF`).
#[test]
#[ignore = "needs a CoreDNS binary"]
fn against_coredns() {
    let bin = std::env::var("COREDNS_REF")
        .unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/coredns-ref").to_string());
    run(&bin);
}

fn run(bin: &str) {
    // a plain listener (no SO_REUSEPORT), so health's bind fails
    let busy = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = busy.local_addr().unwrap().port();
    let dns = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("startup-failure-{port}"));
    std::fs::create_dir_all(&dir).unwrap();
    let corefile = dir.join("Corefile");
    std::fs::write(
        &corefile,
        format!(".:{dns} {{\n bind 127.0.0.1\n health 127.0.0.1:{port}\n whoami\n}}\n"),
    )
    .unwrap();
    let out = Command::new(bin).arg("-conf").arg(&corefile).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!("listen tcp 127.0.0.1:{port}: bind: address already in use\n")
    );
    let _ = std::fs::remove_dir_all(&dir);
}
