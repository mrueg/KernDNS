//! UDP listeners bound to a wildcard address answer from the address each
//! query was sent to and report it as the request's local address
//! (`server_ip()`, `{server_ip}`, `{local}`), like CoreDNS #8644 (after
//! v1.15.0). Run on Linux and macOS (with `ifconfig lo0 alias 127.0.0.2`
//! for the second address); `kerndns-core`'s pktinfo test covers Windows.
#![cfg(any(target_os = "linux", target_vendor = "apple"))]

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use kerndns_core::proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use kerndns_core::proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use kerndns_core::proto::rr::{Name, RecordType};
use kerndns_server::{Instance, Options};
use tokio::net::UdpSocket;

async fn start(corefile: &str) -> Instance {
    Instance::start(corefile, "Corefile", &kerndns_plugins::registry(), &Options::default())
        .await
        .unwrap_or_else(|e| panic!("start: {e}"))
}

/// A block that answers only when `server_ip()` is `want` (else REFUSED)
/// and echoes `{server_ip}` in EDNS0 option 0xffee.
fn corefile(bind: &str, want: &str, extra: &str) -> String {
    format!(
        ".:0 {{\n bind {bind}\n {extra}\n view dst {{\n  expr server_ip() == '{want}'\n }}\n rewrite edns0 local set 0xffee {{server_ip}}\n whoami\n}}"
    )
}

fn query(id: u16) -> Vec<u8> {
    let mut m = Message::new(id, MessageType::Query, OpCode::Query);
    m.add_query(Query::query(Name::from_ascii("example.org.").unwrap(), RecordType::A));
    m.edns = Some(Edns::new());
    m.to_vec().unwrap()
}

/// Send `pkt` to `dst` from an unconnected socket; the reply and its source.
async fn exchange(dst: SocketAddr, pkt: &[u8]) -> (Message, SocketAddr) {
    let any: SocketAddr = if dst.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse().unwrap();
    let sock = UdpSocket::bind(any).await.unwrap();
    sock.send_to(pkt, dst).await.unwrap();
    let mut buf = vec![0u8; 1500];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), sock.recv_from(&mut buf))
        .await
        .unwrap_or_else(|_| panic!("no answer from {dst}"))
        .unwrap();
    (Message::from_vec(&buf[..n]).unwrap(), from)
}

/// The `{server_ip}` the server echoed.
fn echoed(m: &Message) -> IpAddr {
    let opt = m.edns.as_ref().expect("an OPT record");
    match opt.option(EdnsCode::Unknown(0xffee)) {
        Some(EdnsOption::Unknown(_, d)) if d.len() == 4 => IpAddr::from(<[u8; 4]>::try_from(&d[..]).unwrap()),
        Some(EdnsOption::Unknown(_, d)) if d.len() == 16 => IpAddr::from(<[u8; 16]>::try_from(&d[..]).unwrap()),
        o => panic!("no {{server_ip}} option: {o:?}"),
    }
}

/// Query `target` on the listener's port: the view matched, the echoed
/// server address and the reply's source are `target`.
async fn check(inst: &Instance, target: &str) {
    let port = inst.listeners()[0].udp.unwrap().port();
    let ip: IpAddr = target.parse().unwrap();
    let dst = SocketAddr::new(ip, port);
    for id in 0..4 {
        let (m, from) = exchange(dst, &query(id)).await;
        assert_eq!(
            m.metadata.response_code,
            ResponseCode::NoError,
            "view for {target}: {m:?}"
        );
        assert_eq!(echoed(&m), ip);
        assert_eq!(from.ip().to_canonical(), ip, "reply source for a query to {target}");
        assert_eq!(from.port(), port);
    }
}

fn ipv6() -> bool {
    std::net::UdpSocket::bind("[::1]:0").is_ok()
}

/// Whether 127.0.0.2 is local (on Linux always, on macOS as an alias).
fn lo2() -> bool {
    let ok = std::net::UdpSocket::bind("127.0.0.2:0").is_ok();
    if !ok {
        eprintln!("skipped: 127.0.0.2 is not a local address");
    }
    ok
}

#[tokio::test]
async fn wildcard4() {
    if !lo2() {
        return;
    }
    // 127.0.0.2 is on lo but not the source the route to 127.0.0.1 picks
    for target in ["127.0.0.1", "127.0.0.2"] {
        let inst = start(&corefile("0.0.0.0", target, "")).await;
        check(&inst, target).await;
    }
}

#[tokio::test]
async fn wildcard4_multisocket() {
    if !lo2() {
        return;
    }
    let inst = start(&corefile("0.0.0.0", "127.0.0.2", "multisocket 4")).await;
    check(&inst, "127.0.0.2").await;
}

#[tokio::test]
async fn wildcard6_and_dual_stack() {
    if !ipv6() {
        eprintln!("skipped: no IPv6 loopback");
        return;
    }
    if !lo2() {
        return;
    }
    for target in ["::1", "127.0.0.1", "127.0.0.2"] {
        let inst = start(&corefile("::", target, "")).await;
        check(&inst, target).await;
    }
}

#[tokio::test]
async fn bound_addresses() {
    let inst = start(&corefile("127.0.0.1", "127.0.0.1", "")).await;
    check(&inst, "127.0.0.1").await;
    if ipv6() {
        let inst = start(&corefile("::1", "::1", "")).await;
        check(&inst, "::1").await;
    }
}

/// With PROXY protocol the client is the header's source, the local address
/// still the packet's destination, and the reply goes back to the proxy
/// from it.
#[tokio::test]
async fn wildcard_proxyproto() {
    if !lo2() {
        return;
    }
    let inst = start(&corefile(
        "0.0.0.0",
        "127.0.0.2",
        "proxyproto {\n  allow 127.0.0.0/8\n }",
    ))
    .await;
    let port = inst.listeners()[0].udp.unwrap().port();
    let mut pkt = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    pkt.extend_from_slice(&[0x21, 0x12, 0, 12, 192, 0, 2, 33, 198, 51, 100, 1]);
    pkt.extend_from_slice(&4242u16.to_be_bytes());
    pkt.extend_from_slice(&53u16.to_be_bytes());
    pkt.extend_from_slice(&query(1));
    let (m, from) = exchange(SocketAddr::from(([127, 0, 0, 2], port)), &pkt).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NoError, "{m:?}");
    assert_eq!(echoed(&m), IpAddr::from([127, 0, 0, 2]));
    let client = m.additionals.iter().find(|r| r.record_type() == RecordType::A).unwrap();
    assert_eq!(client.data.to_string(), "192.0.2.33");
    assert_eq!(from, SocketAddr::from(([127, 0, 0, 2], port)));
}

/// `shed`'s per-socket writer sends from the destination too.
#[tokio::test]
async fn wildcard_shed() {
    if !lo2() {
        return;
    }
    let inst = start(&corefile("0.0.0.0", "127.0.0.2", "shed")).await;
    check(&inst, "127.0.0.2").await;
}
