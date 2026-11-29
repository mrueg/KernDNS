//! A reload applies the new configuration's listener settings to the
//! listeners it keeps, like caddy handing the sockets to servers built from
//! the new Corefile: certificates, limits, timeouts, `proxyproto` and
//! `multisocket` take effect on the next connection (or UDP query) while
//! the sockets stay open, connections already open finish with the old
//! settings, and a failed reload leaves the old settings in force.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use kerndns_core::proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use kerndns_core::proto::rr::{Name, RecordType};
use kerndns_server::{Instance, Options, StartError, load};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn client_tls(alpn: &[u8]) -> rustls::ClientConfig {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut c = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    c.alpn_protocols = vec![alpn.to_vec()];
    c
}

fn localhost(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// A self-signed certificate for `name`, written to `dir`; returns the
/// Corefile's `tls` line and the certificate.
fn cert(dir: &Path, name: &str) -> (String, Vec<u8>) {
    let c = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    let (crt, key) = (dir.join(format!("{name}.crt")), dir.join(format!("{name}.key")));
    std::fs::write(&crt, c.cert.pem()).unwrap();
    std::fs::write(&key, c.signing_key.serialize_pem()).unwrap();
    (
        format!("tls {} {}", crt.display(), key.display()),
        c.cert.der().to_vec(),
    )
}

fn temp_dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("reload_listeners_{name}_{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

async fn start(corefile: &str) -> Instance {
    Instance::start(corefile, "Corefile", &kerndns_plugins::registry(), &Options::default())
        .await
        .unwrap_or_else(|e| panic!("start: {e}"))
}

async fn reload(inst: &mut Instance, corefile: &str) -> Result<(), StartError> {
    let plan = load(corefile, "Corefile", &kerndns_plugins::registry(), &Options::default()).unwrap();
    inst.reload(plan).await
}

fn port(inst: &Instance, scheme: &str) -> u16 {
    inst.listeners()
        .iter()
        .find(|l| l.label.starts_with(&format!("{scheme}://")))
        .unwrap_or_else(|| panic!("no {scheme} listener"))
        .port()
}

fn query(id: u16) -> Vec<u8> {
    let mut m = Message::new(id, MessageType::Query, OpCode::Query);
    m.add_query(Query::query(
        Name::from_ascii("whoami.example.org.").unwrap(),
        RecordType::A,
    ));
    m.to_vec().unwrap()
}

/// The id and the address whoami reports.
fn whoami(wire: &[u8]) -> (u16, String) {
    let m = Message::from_vec(wire).unwrap();
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    let a = m
        .additionals
        .iter()
        .find(|r| r.record_type() == RecordType::A)
        .map(|r| r.data.to_string())
        .unwrap_or_default();
    (m.metadata.id, a)
}

/// A TLS connection to `port` offering `alpn`.
async fn tls_connect(port: u16, alpn: &[u8]) -> tokio_rustls::client::TlsStream<TcpStream> {
    let tcp = TcpStream::connect(localhost(port)).await.unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(client_tls(alpn)))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap()
}

/// The certificate a new TLS handshake on `port` presents.
async fn tls_cert(port: u16, alpn: &[u8]) -> Vec<u8> {
    let s = tls_connect(port, alpn).await;
    s.get_ref().1.peer_certificates().unwrap()[0].to_vec()
}

/// The certificate a new QUIC handshake on `port` presents.
async fn quic_cert(port: u16, alpn: &[u8]) -> Vec<u8> {
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls(alpn)).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let conn = ep.connect(localhost(port), "localhost").unwrap().await.unwrap();
    let certs = conn
        .peer_identity()
        .unwrap()
        .downcast::<Vec<CertificateDer<'static>>>()
        .unwrap();
    conn.close(0u32.into(), b"");
    certs[0].to_vec()
}

/// One length-prefixed DNS exchange on a stream; `None` if it was closed.
async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, q: &[u8]) -> Option<Vec<u8>> {
    let mut out = (q.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(q);
    s.write_all(&out).await.ok()?;
    let mut len = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut len))
        .await
        .ok()?
        .ok()?;
    let mut resp = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut resp).await.ok()?;
    Some(resp)
}

/// The certificate each TLS listener presents to a new handshake.
async fn certs(inst: &Instance) -> [Vec<u8>; 5] {
    [
        tls_cert(port(inst, "tls"), b"dot").await,
        tls_cert(port(inst, "https"), b"h2").await,
        tls_cert(port(inst, "grpc"), b"h2").await,
        quic_cert(port(inst, "quic"), b"doq").await,
        quic_cert(port(inst, "https3"), b"h3").await,
    ]
}

fn tls_corefile(tls: &str) -> String {
    format!("tls://.:0 https://.:0 grpc://.:0 quic://.:0 https3://.:0 {{\n bind 127.0.0.1\n {tls}\n whoami\n}}\n")
}

#[tokio::test]
async fn reload_changes_certificates() {
    let dir = temp_dir("certs");
    let (tls_a, a) = cert(&dir, "a.test");
    let (tls_b, b) = cert(&dir, "b.test");
    let mut inst = start(&tls_corefile(&tls_a)).await;
    let ports: Vec<u16> = inst.listeners().iter().map(|l| l.port()).collect();
    for c in certs(&inst).await {
        assert_eq!(c, a);
    }
    // a DoT connection opened before the reload
    let mut old = tls_connect(port(&inst, "tls"), b"dot").await;
    assert_eq!(whoami(&exchange(&mut old, &query(1)).await.unwrap()).0, 1);

    reload(&mut inst, &tls_corefile(&tls_b)).await.unwrap();
    let kept: Vec<u16> = inst.listeners().iter().map(|l| l.port()).collect();
    assert_eq!(kept, ports, "the listeners were kept");
    for (i, c) in certs(&inst).await.into_iter().enumerate() {
        assert_eq!(c, b, "listener {i} still presents the old certificate");
    }
    // the old connection finishes on its own
    assert_eq!(old.get_ref().1.peer_certificates().unwrap()[0].as_ref(), a);
    assert_eq!(whoami(&exchange(&mut old, &query(2)).await.unwrap()).0, 2);

    // a failed reload (a new listener's address is taken) keeps the
    // running certificate
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let busy = taken.local_addr().unwrap().port();
    let failing = format!("{}.:{busy} {{\n bind 127.0.0.1\n whoami\n}}\n", tls_corefile(&tls_a));
    let err = reload(&mut inst, &failing).await.unwrap_err();
    assert!(matches!(err, StartError::Bind { .. }), "{err:?}");
    for (i, c) in certs(&inst).await.into_iter().enumerate() {
        assert_eq!(c, b, "listener {i} took the failed reload's certificate");
    }
    inst.stop().await;
    let _ = std::fs::remove_dir_all(dir);
}

/// The SETTINGS_MAX_CONCURRENT_STREAMS a DoH listener announces.
async fn doh_max_streams(port: u16) -> Option<u32> {
    let mut s = tls_connect(port, b"h2").await;
    s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0")
        .await
        .unwrap();
    loop {
        let mut hdr = [0u8; 9];
        s.read_exact(&mut hdr).await.unwrap();
        let len = (hdr[0] as usize) << 16 | (hdr[1] as usize) << 8 | hdr[2] as usize;
        let mut payload = vec![0u8; len];
        s.read_exact(&mut payload).await.unwrap();
        if hdr[3] != 4 || hdr[4] & 1 != 0 {
            continue;
        }
        return payload
            .chunks(6)
            .find(|c| u16::from_be_bytes([c[0], c[1]]) == 3)
            .map(|c| u32::from_be_bytes([c[2], c[3], c[4], c[5]]));
    }
}

/// How many queries a new TCP connection to `port` answers (at most 3).
async fn tcp_queries(port: u16) -> u16 {
    let mut s = TcpStream::connect(localhost(port)).await.unwrap();
    let mut n = 0;
    while n < 3 && exchange(&mut s, &query(n)).await.is_some() {
        n += 1;
    }
    n
}

fn limits_corefile(tls: &str, max_streams: u32, max_queries: u32) -> String {
    format!(
        ".:0 https://.:0 {{\n bind 127.0.0.1\n {tls}\n https {{\n  max_streams {max_streams}\n }}\n timeouts {{\n  maxtcpqueries {max_queries}\n }}\n whoami\n}}\n"
    )
}

#[tokio::test]
async fn reload_changes_limits_and_timeouts() {
    let dir = temp_dir("limits");
    let (tls, _) = cert(&dir, "localhost");
    let mut inst = start(&limits_corefile(&tls, 7, 2)).await;
    let (dns, https) = (port(&inst, "dns"), port(&inst, "https"));
    assert_eq!(doh_max_streams(https).await, Some(7));
    assert_eq!(tcp_queries(dns).await, 2);
    // a connection opened before the reload keeps its limit of 2
    let mut old = TcpStream::connect(localhost(dns)).await.unwrap();
    assert!(exchange(&mut old, &query(10)).await.is_some());

    reload(&mut inst, &limits_corefile(&tls, 9, 1)).await.unwrap();
    assert_eq!((port(&inst, "dns"), port(&inst, "https")), (dns, https));
    assert_eq!(doh_max_streams(https).await, Some(9));
    assert_eq!(tcp_queries(dns).await, 1);
    assert!(exchange(&mut old, &query(11)).await.is_some());
    assert!(exchange(&mut old, &query(12)).await.is_none());

    // a failed reload keeps them
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let busy = taken.local_addr().unwrap().port();
    let failing = format!(
        "{}.:{busy} {{\n bind 127.0.0.1\n whoami\n}}\n",
        limits_corefile(&tls, 5, 3)
    );
    assert!(reload(&mut inst, &failing).await.is_err());
    assert_eq!(doh_max_streams(https).await, Some(9));
    assert_eq!(tcp_queries(dns).await, 1);
    inst.stop().await;
    let _ = std::fs::remove_dir_all(dir);
}

/// A PROXY v2 header for `src` over UDP (`0x12`) or TCP (`0x11`).
fn ppv2(transport: u8, src: [u8; 4], port: u16) -> Vec<u8> {
    let mut b = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    b.extend_from_slice(&[0x21, transport, 0, 12]);
    b.extend_from_slice(&src);
    b.extend_from_slice(&[127, 0, 0, 1]);
    b.extend_from_slice(&port.to_be_bytes());
    b.extend_from_slice(&53u16.to_be_bytes());
    b
}

/// The address whoami reports for a UDP query with a PROXY header from
/// 192.0.2.7, `None` if the datagram was dropped.
async fn udp_proxied(port: u16, id: u16) -> Option<String> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut pkt = ppv2(0x12, [192, 0, 2, 7], 4000);
    pkt.extend_from_slice(&query(id));
    sock.send_to(&pkt, localhost(port)).await.unwrap();
    let mut buf = vec![0u8; 1500];
    let n = tokio::time::timeout(Duration::from_millis(500), sock.recv(&mut buf))
        .await
        .ok()?
        .unwrap();
    // without proxyproto the header makes a FORMERR (or nothing)
    let m = Message::from_vec(&buf[..n]).ok()?;
    if m.metadata.id != id || m.metadata.response_code != ResponseCode::NoError {
        return None;
    }
    Some(whoami(&buf[..n]).1)
}

/// The address whoami reports for a TCP query with a PROXY header.
async fn tcp_proxied(port: u16) -> Option<String> {
    let mut s = TcpStream::connect(localhost(port)).await.unwrap();
    s.write_all(&ppv2(0x11, [192, 0, 2, 8], 4000)).await.unwrap();
    exchange(&mut s, &query(3)).await.map(|w| whoami(&w).1)
}

#[tokio::test]
async fn reload_changes_proxyproto_and_multisocket() {
    let plain = ".:0 {\n bind 127.0.0.1\n multisocket 1\n whoami\n}\n";
    let mut inst = start(plain).await;
    let dns = port(&inst, "dns");
    assert_eq!(inst.listeners()[0].servers, 1);
    // without proxyproto the header is not a DNS message
    assert_eq!(udp_proxied(dns, 1).await, None);

    let proxied = ".:0 {\n bind 127.0.0.1\n multisocket 3\n proxyproto {\n  allow 127.0.0.0/8\n }\n whoami\n}\n";
    reload(&mut inst, proxied).await.unwrap();
    assert_eq!(port(&inst, "dns"), dns);
    assert_eq!(inst.listeners()[0].servers, 3);
    assert_eq!(
        inst.sockets()
            .iter()
            .filter(|s| s.1 == kerndns_server::SocketKind::Tcp)
            .count(),
        3
    );
    // every UDP socket and TCP listener reads the headers now
    for id in 0..20 {
        assert_eq!(udp_proxied(dns, id).await.as_deref(), Some("192.0.2.7"));
    }
    for _ in 0..10 {
        assert_eq!(tcp_proxied(dns).await.as_deref(), Some("192.0.2.8"));
    }

    // and back
    reload(&mut inst, plain).await.unwrap();
    assert_eq!(inst.listeners()[0].servers, 1);
    assert_eq!(
        inst.sockets()
            .iter()
            .filter(|s| s.1 == kerndns_server::SocketKind::Tcp)
            .count(),
        1
    );
    assert_eq!(udp_proxied(dns, 2).await, None);
    inst.stop().await;
}
