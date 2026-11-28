//! `pktinfo` on the systems that have it: a socket on a wildcard address
//! learns each packet's destination and replies from it. Run in CI on
//! Linux, macOS and Windows.
#![cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd",
    windows
))]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use kerndns_core::pktinfo::{self, PacketInfo};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

fn wildcard(v6: bool, only_v6: bool) -> Option<UdpSocket> {
    let (domain, any) = if v6 {
        (Domain::IPV6, SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)))
    } else {
        (Domain::IPV4, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
    };
    let s = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    if v6 && s.set_only_v6(only_v6).is_err() {
        return None;
    }
    s.bind(&any.into()).ok()?;
    s.set_nonblocking(true).unwrap();
    Some(UdpSocket::from_std(s.into()).unwrap())
}

fn ipv6() -> bool {
    std::net::UdpSocket::bind("[::1]:0").is_ok()
}

/// A second local IPv4 address: 127.0.0.2 where it is local (Linux; macOS
/// with `ifconfig lo0 alias 127.0.0.2`), else (Windows: Winsock does not
/// send from 127.0.0.2) the address of the default route's interface.
fn second_v4() -> Option<IpAddr> {
    let lo2 = IpAddr::from([127, 0, 0, 2]);
    if !cfg!(windows) && std::net::UdpSocket::bind((lo2, 0)).is_ok() {
        return Some(lo2);
    }
    if cfg!(windows) {
        let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
        s.connect("192.0.2.1:53").ok()?;
        let ip = s.local_addr().ok()?.ip();
        if !ip.is_unspecified() && !ip.is_loopback() {
            return Some(ip);
        }
    }
    None
}

async fn recv(sock: &UdpSocket) -> (Vec<u8>, SocketAddr, Option<PacketInfo>) {
    let mut buf = [0u8; 64];
    let (n, from, info) = tokio::time::timeout(Duration::from_secs(5), pktinfo::recv_from(sock, &mut buf))
        .await
        .expect("no packet")
        .unwrap();
    (buf[..n].to_vec(), from, info)
}

/// Send to `target` on `server`'s port from a socket bound to `from`: the
/// server sees `target` as destination and its reply comes from there.
async fn check(server: &UdpSocket, target: IpAddr, from: IpAddr) {
    let port = server.local_addr().unwrap().port();
    let peer = UdpSocket::bind((from, 0)).await.unwrap();
    peer.send_to(b"query", (target, port)).await.unwrap();
    let (data, client, info) = recv(server).await;
    assert_eq!(data, b"query");
    let info = info.unwrap_or_else(|| panic!("no packet info for {target}"));
    assert_eq!(info.dst, target);
    assert_eq!(info.local(port), SocketAddr::new(target, port));
    let n = pktinfo::send_to(server, b"reply", client, Some(info)).await.unwrap();
    assert_eq!(n, 5);
    let mut buf = [0u8; 64];
    let (n, src) = tokio::time::timeout(Duration::from_secs(5), peer.recv_from(&mut buf))
        .await
        .unwrap_or_else(|_| panic!("no reply from {target}"))
        .unwrap();
    assert_eq!(&buf[..n], b"reply");
    assert_eq!(src.ip().to_canonical(), target, "reply source for a packet to {target}");
    assert_eq!(src.port(), port);
}

const LO4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const ANY4: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

/// Where to send to [`second_v4`] from: 127.0.0.1, so a reply the route
/// picks the source of would come from 127.0.0.1. Windows doesn't route
/// from 127.0.0.1 to its other addresses (WSAENETUNREACH): there the peer
/// is on the same address, as in CoreDNS's test.
const SECOND_PEER: IpAddr = if cfg!(windows) { ANY4 } else { LO4 };

#[tokio::test]
async fn wildcard4() {
    let server = wildcard(false, false).unwrap();
    assert!(pktinfo::enable(&server));
    check(&server, LO4, ANY4).await;
    match second_v4() {
        Some(ip) => check(&server, ip, SECOND_PEER).await,
        None => eprintln!("skipped: no second local IPv4 address"),
    }
}

#[tokio::test]
async fn wildcard6() {
    if !ipv6() {
        eprintln!("skipped: no IPv6 loopback");
        return;
    }
    let server = wildcard(true, true).unwrap();
    assert!(pktinfo::enable(&server));
    check(
        &server,
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    )
    .await;
}

#[tokio::test]
async fn dual_stack() {
    if !ipv6() {
        eprintln!("skipped: no IPv6 loopback");
        return;
    }
    // OpenBSD and DragonFly have IPv6-only sockets
    let Some(server) = wildcard(true, false) else {
        eprintln!("skipped: no dual stack sockets");
        return;
    };
    assert!(pktinfo::enable(&server));
    check(
        &server,
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    )
    .await;
    check(&server, LO4, ANY4).await;
    match second_v4() {
        Some(ip) => check(&server, ip, SECOND_PEER).await,
        None => eprintln!("skipped: no second local IPv4 address"),
    }
}

/// A socket bound to one address keeps the plain path.
#[tokio::test]
async fn bound() {
    let server = UdpSocket::bind((LO4, 0)).await.unwrap();
    assert!(!pktinfo::enable(&server));
    let peer = UdpSocket::bind((LO4, 0)).await.unwrap();
    peer.send_to(b"query", server.local_addr().unwrap()).await.unwrap();
    let (_, client, info) = recv(&server).await;
    assert_eq!(info, None);
    pktinfo::send_to(&server, b"reply", client, info).await.unwrap();
    let mut buf = [0u8; 64];
    let (_, src) = peer.recv_from(&mut buf).await.unwrap();
    assert_eq!(src, server.local_addr().unwrap());
}

#[tokio::test]
async fn try_recv_from() {
    let server = wildcard(false, false).unwrap();
    assert!(pktinfo::enable(&server));
    let mut buf = [0u8; 64];
    let e = pktinfo::try_recv_from(&server, &mut buf).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
    let peer = UdpSocket::bind((LO4, 0)).await.unwrap();
    let port = server.local_addr().unwrap().port();
    peer.send_to(b"query", (LO4, port)).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            server.readable().await.unwrap();
            match pktinfo::try_recv_from(&server, &mut buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                r => return r.unwrap(),
            }
        }
    })
    .await
    .expect("no packet");
    assert_eq!(&buf[..got.0], b"query");
    assert_eq!(got.1, peer.local_addr().unwrap());
    assert_eq!(got.2.map(|i| i.dst), Some(LO4));
}
