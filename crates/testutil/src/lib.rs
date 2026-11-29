//! Free ports for test servers.
//!
//! A test that starts a server on a port of its choosing picks one the
//! kernel just handed out and closes it again, so another socket can take
//! it before the server binds. The usual culprits:
//!
//! - a port picked for UDP only, where the server also listens on TCP:
//!   UDP ports come from the whole ephemeral range, which outgoing TCP
//!   connections share, and a client connection on the port, or its
//!   TIME_WAIT for a minute after, makes a TCP `bind` fail even with
//!   `SO_REUSEADDR` and `SO_REUSEPORT`;
//! - the same port handed out twice in one test process;
//! - another test, here or in a parallel run, taking the port in between.
//!
//! [`free_port`] covers the first two: the port is free for both TCP and
//! UDP on all addresses, and picked with a TCP `bind` (which Linux takes
//! from the half of the range that `connect` doesn't use). [`retry`] and
//! [`retry_async`] cover the last: they start the server again on fresh
//! ports if a bind failed. Where the test allows it, binding port 0 and
//! reading back the address is better still.

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;

use socket2::{Domain, Protocol, Socket, Type};

/// How often [`retry`] and [`retry_async`] start the server.
pub const ATTEMPTS: usize = 5;

/// Ports this process handed out.
static GIVEN: Mutex<Option<HashSet<u16>>> = Mutex::new(None);

/// A socket bound to `port` (0: any) on all addresses, IPv6 and IPv4 (dual
/// stack), or IPv4 alone where there is no IPv6.
fn bind_any(ty: Type, port: u16) -> std::io::Result<Socket> {
    let proto = if ty == Type::STREAM {
        Protocol::TCP
    } else {
        Protocol::UDP
    };
    let v6 = Socket::new(Domain::IPV6, ty, Some(proto)).and_then(|s| {
        s.set_only_v6(false)?;
        Ok(s)
    });
    match v6 {
        Ok(s) => {
            s.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())?;
            Ok(s)
        }
        Err(_) => {
            let s = Socket::new(Domain::IPV4, ty, Some(proto))?;
            s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
            Ok(s)
        }
    }
}

/// A port free for both TCP and UDP on all addresses (so on 127.0.0.1
/// too), never handed out before in this process.
pub fn free_port() -> u16 {
    for _ in 0..1000 {
        let Ok(tcp) = bind_any(Type::STREAM, 0) else {
            continue;
        };
        let Some(port) = tcp.local_addr().ok().and_then(|a| a.as_socket()).map(|a| a.port()) else {
            continue;
        };
        let Ok(_udp) = bind_any(Type::DGRAM, port) else {
            continue;
        };
        let mut given = GIVEN.lock().unwrap_or_else(|e| e.into_inner());
        if given.get_or_insert_with(HashSet::new).insert(port) {
            return port;
        }
    }
    panic!("no port free for both TCP and UDP")
}

/// `N` different ports, each as from [`free_port`].
pub fn free_ports<const N: usize>() -> [u16; N] {
    std::array::from_fn(|_| free_port())
}

/// Whether `err`, a server's error or log, says that a port was taken
/// (as Rust or as Go reports it).
pub fn addr_in_use(err: &str) -> bool {
    err.to_ascii_lowercase().contains("address already in use")
}

/// Start a server with `start` on `N` fresh ports, again on new ports
/// while it fails because one was taken (up to [`ATTEMPTS`] times). It
/// returns what `start` returned and the ports. Any other error panics.
pub fn retry<T, E: std::fmt::Display, const N: usize>(
    mut start: impl FnMut([u16; N]) -> Result<T, E>,
) -> (T, [u16; N]) {
    let mut attempt = 1;
    loop {
        let ports = free_ports::<N>();
        match start(ports) {
            Ok(t) => return (t, ports),
            Err(e) => give_up_unless_taken(&e.to_string(), &mut attempt, &ports),
        }
    }
}

/// [`retry`] for a server started in the test process.
pub async fn retry_async<T, E: std::fmt::Display, const N: usize>(
    mut start: impl AsyncFnMut([u16; N]) -> Result<T, E>,
) -> (T, [u16; N]) {
    let mut attempt = 1;
    loop {
        let ports = free_ports::<N>();
        match start(ports).await {
            Ok(t) => return (t, ports),
            Err(e) => give_up_unless_taken(&e.to_string(), &mut attempt, &ports),
        }
    }
}

fn give_up_unless_taken(err: &str, attempt: &mut usize, ports: &[u16]) {
    assert!(
        addr_in_use(err) && *attempt < ATTEMPTS,
        "starting on ports {ports:?} (attempt {attempt}): {err}"
    );
    eprintln!("ports {ports:?} taken, trying others: {err}");
    *attempt += 1;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_are_free_and_distinct() {
        let ports = free_ports::<50>();
        let set: HashSet<u16> = ports.iter().copied().collect();
        assert_eq!(set.len(), ports.len());
        for p in ports {
            std::net::TcpListener::bind(("127.0.0.1", p)).unwrap();
            std::net::UdpSocket::bind(("127.0.0.1", p)).unwrap();
        }
    }

    #[test]
    fn retries_taken_ports_only() {
        let mut calls = 0;
        let (n, [port]) = retry(|[p]| {
            calls += 1;
            if calls < 3 {
                Err(format!("listen 127.0.0.1:{p}: Address already in use (os error 98)"))
            } else {
                Ok(calls)
            }
        });
        assert_eq!(n, 3);
        assert_ne!(port, 0);
        let other = std::panic::catch_unwind(|| retry(|[_]: [u16; 1]| Err::<(), _>("no such plugin")));
        assert!(other.is_err());
    }

    #[test]
    fn go_errors_count() {
        assert!(addr_in_use("listen tcp 127.0.0.1:1: bind: address already in use"));
        assert!(!addr_in_use("permission denied"));
    }
}
