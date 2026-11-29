//! TCP (and DoT) listeners: two-byte length-framed messages, served in
//! order per connection. Like miekg/dns, the first query must arrive within
//! the read timeout (3s), later ones within the idle timeout (10s), writes
//! must finish within the write timeout (5s), and a connection may be
//! limited to a number of queries; `timeouts` changes these. Responses are
//! encoded and signed by [`crate::dispatch::encode`].

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kerndns_core::proxyproto::ProxyProtoConfig;
use kerndns_core::{ConnInfo, Protocol};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;

use crate::dispatch::Dispatcher;
use crate::drain::{Drain, Stopping};
use crate::proxyproto::Prefixed;
use crate::udp::handle;

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Bind `n` TCP listeners to `addr` (`multisocket`), all with
/// `SO_REUSEPORT` like CoreDNS (see [`crate::udp::bind_reuseport`]). With
/// port 0 the first listener picks the port and the others join it.
pub async fn bind_reuseport(addr: SocketAddr, n: usize) -> std::io::Result<Vec<TcpListener>> {
    use socket2::{Domain, Protocol as SockProto, Socket, Type};
    let domain = if addr.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let mut addr = addr;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n.max(1) {
        let s = Socket::new(domain, Type::STREAM, Some(SockProto::TCP))?;
        if addr.is_ipv6() {
            // dual stack, like Go's ":53"
            let _ = s.set_only_v6(false);
        }
        s.set_reuse_address(true)?;
        s.set_reuse_port(true)?;
        s.set_nonblocking(true)?;
        s.bind(&addr.into())?;
        s.listen(1024)?;
        addr.set_port(s.local_addr()?.as_socket().expect("inet socket").port());
        out.push(TcpListener::from_std(s.into())?);
    }
    Ok(out)
}

/// Per-connection timeouts and query limit.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub read: Duration,
    pub write: Duration,
    pub idle: Duration,
    /// `None` is unlimited.
    pub max_queries: Option<u64>,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            read: Duration::from_secs(3),
            write: Duration::from_secs(5),
            idle: Duration::from_secs(10),
            max_queries: None,
        }
    }
}

impl From<&kerndns_core::plugin::ConnLimits> for Limits {
    fn from(c: &kerndns_core::plugin::ConnLimits) -> Self {
        let d = Limits::default();
        Limits {
            read: c.read.unwrap_or(d.read),
            write: c.write.unwrap_or(d.write),
            idle: c.idle.unwrap_or(d.idle),
            max_queries: c.max_tcp_queries.and_then(|n| u64::try_from(n).ok()),
        }
    }
}

/// Serve DNS over TCP, or over TLS if `tls` is given. Once `drain` stops,
/// no more connections are accepted and open ones read no further queries
/// (like miekg/dns's shutdown, which sets their read deadline to the past):
/// those being answered finish, then the connection closes. Unlike
/// miekg/dns, a connection that hasn't sent its first query yet still gets
/// it read and answered (within the usual timeouts): the client sent it to
/// a connection the server accepted, and closing the socket with the query
/// unread would reset the connection.
pub fn serve(
    listener: Arc<TcpListener>,
    dispatcher: Dispatcher,
    local: SocketAddr,
    tls: Option<TlsAcceptor>,
    limits: Limits,
    proxy: Option<Arc<ProxyProtoConfig>>,
    drain: Drain,
) -> JoinSet<()> {
    let mut set = JoinSet::new();
    set.spawn(async move {
        let mut stopping = drain.stopping();
        loop {
            let accepted = tokio::select! {
                biased;
                () = &mut stopping => return,
                a = listener.accept() => a,
            };
            let Ok((stream, src)) = accepted else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            let d = dispatcher.clone();
            let tls = tls.clone();
            let proxy = proxy.clone();
            let stopping = drain.stopping();
            drain.spawn(async move {
                // PROXY protocol: read the header before anything else. Up
                // to the first query, a stop doesn't cut the connection
                // short (see above).
                let (stream, src, local, info) = match &proxy {
                    None => (Prefixed::new(Vec::new(), stream), src, local, ConnInfo::default()),
                    Some(p) => {
                        let accepted = crate::proxyproto::accept(p, stream, src, limits.read).await;
                        match accepted {
                            Some(a) => {
                                let info = ConnInfo {
                                    proxy_tlvs: a.tlvs,
                                    ..Default::default()
                                };
                                (a.stream, a.client, a.local.unwrap_or(local), info)
                            }
                            None => return,
                        }
                    }
                };
                match tls {
                    None => connection(stream, &d, src, local, Protocol::Tcp, limits, info, stopping).await,
                    Some(acc) => {
                        let handshake = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acc.accept(stream)).await;
                        if let Ok(Ok(s)) = handshake {
                            connection(s, &d, src, local, Protocol::Tls, limits, info, stopping).await;
                        }
                    }
                }
            });
        }
    });
    set
}

#[allow(clippy::too_many_arguments)]
async fn connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    d: &Dispatcher,
    src: SocketAddr,
    local: SocketAddr,
    protocol: Protocol,
    limits: Limits,
    info: ConnInfo,
    mut stopping: Stopping,
) {
    let mut served: u64 = 0;
    loop {
        if limits.max_queries.is_some_and(|m| served >= m) {
            return;
        }
        let wait = if served == 0 { limits.read } else { limits.idle };
        let mut len = [0u8; 2];
        let mut buf = Vec::new();
        let read = async {
            tokio::time::timeout(wait, s.read_exact(&mut len)).await.ok()?.ok()?;
            buf.resize(u16::from_be_bytes(len) as usize, 0);
            tokio::time::timeout(limits.read, s.read_exact(&mut buf))
                .await
                .ok()?
                .ok()
        };
        let read = if served == 0 {
            // the first query is read even while stopping (see `serve`)
            read.await
        } else {
            // a stopping listener reads no more, like a read deadline in
            // the past
            tokio::select! {
                biased;
                () = &mut stopping => return,
                r = read => r,
            }
        };
        if read.is_none() {
            return;
        }
        for wire in handle(d, &buf, src, local, protocol, info.clone()).await {
            let Ok(n) = u16::try_from(wire.len()) else {
                kerndns_core::error!("dropping a {}-byte response: too big for TCP", wire.len());
                continue;
            };
            let mut out = Vec::with_capacity(wire.len() + 2);
            out.extend_from_slice(&n.to_be_bytes());
            out.extend_from_slice(&wire);
            if !matches!(tokio::time::timeout(limits.write, s.write_all(&out)).await, Ok(Ok(()))) {
                return;
            }
        }
        if !matches!(tokio::time::timeout(limits.write, s.flush()).await, Ok(Ok(()))) {
            return;
        }
        served += 1;
    }
}
