//! The destination address of each packet on wildcard UDP listeners.
//!
//! A socket bound to `0.0.0.0` or `::` receives packets sent to any local
//! address. Like CoreDNS (miekg/dns's `SessionUDP`), the reply goes out
//! from the address the query was sent to, not the one the kernel's route
//! would pick, and, like CoreDNS #8644 (after v1.15.0), that address is the
//! request's local address (`server_ip()`, `{local}`). The address comes
//! with each packet as a control message and goes back as one:
//!
//! - Linux, Android and macOS: `IP_PKTINFO`/`IPV6_PKTINFO` both ways.
//! - FreeBSD, DragonFly, NetBSD, OpenBSD: IPv4 destinations come as
//!   `IP_RECVDSTADDR` (as Go's x/net/ipv4 reads them there) and go back as
//!   `IP_SENDSRCADDR`, which CoreDNS doesn't send (x/net can't), so its
//!   IPv4 replies there leave the source to the route; IPv6 uses
//!   `IPV6_PKTINFO`.
//! - Windows: `IP_PKTINFO`/`IPV6_PKTINFO` with `WSARecvMsg`/`WSASendMsg`,
//!   like CoreDNS.
//!
//! Elsewhere [`enable`] is false and the listener keeps the kernel's
//! choice and reports its bind address.

use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6};

use tokio::net::UdpSocket;

/// Where one packet was received: its destination address (IPv4-mapped
/// addresses as IPv4) and the interface it came in on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketInfo {
    pub dst: IpAddr,
    pub ifindex: u32,
}

impl PacketInfo {
    /// The request's local address: the destination with the listener's
    /// `port`; an IPv6 link-local address carries its interface as zone.
    pub fn local(&self, port: u16) -> SocketAddr {
        match self.dst {
            IpAddr::V4(ip) => SocketAddr::V4(SocketAddrV4::new(ip, port)),
            IpAddr::V6(ip) => {
                let scope = if ip.is_unicast_link_local() { self.ifindex } else { 0 };
                SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope))
            }
        }
    }

    /// Whether a reply can be sent from the destination address: not for
    /// packets sent to a multicast or broadcast address.
    fn usable_source(&self) -> bool {
        match self.dst {
            IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
            IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast(),
        }
    }

    /// The interface to send the reply on: only a link-local destination
    /// needs it; for the others the route decides (CoreDNS's
    /// `replyInterface`).
    #[cfg_attr(
        not(any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple",
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd",
            windows
        )),
        allow(dead_code)
    )]
    fn reply_ifindex(&self) -> u32 {
        match self.dst {
            IpAddr::V6(ip) if ip.is_unicast_link_local() => self.ifindex,
            _ => 0,
        }
    }
}

/// Ask the kernel for each packet's destination when `sock` is bound to a
/// wildcard address. Sockets bound to one address already know it: false.
pub fn enable(sock: &UdpSocket) -> bool {
    match sock.local_addr() {
        Ok(local) if local.ip().is_unspecified() => sys::enable(sock, local.is_ipv6()),
        _ => false,
    }
}

/// Receive one packet, like `recv_from`, with its [`PacketInfo`] when the
/// kernel supplied it (after [`enable`]).
pub async fn recv_from(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<PacketInfo>)> {
    sys::recv_from(sock, buf).await
}

/// [`recv_from`] without waiting: `WouldBlock` when no packet is queued.
pub fn try_recv_from(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<PacketInfo>)> {
    sys::try_recv_from(sock, buf)
}

/// Send `data` to `dst`, from `src`'s destination address when given.
/// Should the kernel refuse that source (an address gone meanwhile), the
/// kernel picks one, as without `src`.
pub async fn send_to(sock: &UdpSocket, data: &[u8], dst: SocketAddr, src: Option<PacketInfo>) -> io::Result<usize> {
    match src {
        Some(info) if info.usable_source() => sys::send_from(sock, data, dst, &info).await,
        _ => sock.send_to(data, dst).await,
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
))]
mod sys {
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::{AsRawFd, RawFd};

    use tokio::io::Interest;
    use tokio::net::UdpSocket;

    use super::PacketInfo;

    /// IPv4 on Linux, Android and macOS: `IP_PKTINFO` both ways, an
    /// `in_pktinfo` with the destination in `ipi_addr` coming in and the
    /// source in `ipi_spec_dst` going out (as Go's x/net/ipv4 does).
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    mod v4 {
        use std::mem::size_of;
        use std::net::Ipv4Addr;

        pub const RECV: libc::c_int = libc::IP_PKTINFO;
        pub const SEND: libc::c_int = libc::IP_PKTINFO;
        pub const SEND_LEN: usize = size_of::<libc::in_pktinfo>();

        /// SAFETY: `data` is the payload of a control message of `kind`.
        pub unsafe fn parse(kind: libc::c_int, data: *const u8) -> Option<(Ipv4Addr, u32)> {
            if kind != libc::IP_PKTINFO {
                return None;
            }
            let pi: libc::in_pktinfo = unsafe { std::ptr::read_unaligned(data.cast()) };
            Some((Ipv4Addr::from(u32::from_be(pi.ipi_addr.s_addr)), pi.ipi_ifindex as u32))
        }

        /// SAFETY: `out` has room for `SEND_LEN` bytes.
        pub unsafe fn write(out: *mut u8, src: Ipv4Addr, ifindex: u32) {
            let pi = libc::in_pktinfo {
                ipi_ifindex: ifindex as _,
                ipi_spec_dst: libc::in_addr {
                    s_addr: u32::from(src).to_be(),
                },
                ipi_addr: libc::in_addr { s_addr: 0 },
            };
            unsafe { std::ptr::write_unaligned(out.cast(), pi) }
        }
    }

    /// IPv4 on the BSDs: the destination comes as an `IP_RECVDSTADDR`
    /// `in_addr` (as Go's x/net/ipv4 reads it there), the source goes out
    /// as an `IP_SENDSRCADDR` one; the interface is not needed for IPv4.
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    mod v4 {
        use std::mem::size_of;
        use std::net::Ipv4Addr;

        pub const RECV: libc::c_int = libc::IP_RECVDSTADDR;
        pub const SEND: libc::c_int = libc::IP_SENDSRCADDR;
        pub const SEND_LEN: usize = size_of::<libc::in_addr>();

        /// SAFETY: `data` is the payload of a control message of `kind`.
        pub unsafe fn parse(kind: libc::c_int, data: *const u8) -> Option<(Ipv4Addr, u32)> {
            if kind != libc::IP_RECVDSTADDR {
                return None;
            }
            let a: libc::in_addr = unsafe { std::ptr::read_unaligned(data.cast()) };
            Some((Ipv4Addr::from(u32::from_be(a.s_addr)), 0))
        }

        /// SAFETY: `out` has room for `SEND_LEN` bytes.
        pub unsafe fn write(out: *mut u8, src: Ipv4Addr, _: u32) {
            let a = libc::in_addr {
                s_addr: u32::from(src).to_be(),
            };
            unsafe { std::ptr::write_unaligned(out.cast(), a) }
        }
    }

    pub fn enable(sock: &UdpSocket, v6: bool) -> bool {
        let fd = sock.as_raw_fd();
        // dual stack sockets get both: IPv4 packets come with the IPv4
        // message (or, on some systems, IPV6_PKTINFO with an IPv4-mapped
        // address)
        let v4 = setsockopt_on(fd, libc::IPPROTO_IP, v4::RECV);
        let v6 = v6 && setsockopt_on(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO);
        v4 || v6
    }

    fn setsockopt_on(fd: RawFd, level: libc::c_int, name: libc::c_int) -> bool {
        let on: libc::c_int = 1;
        // SAFETY: `on` outlives the call and its size is passed along.
        unsafe {
            libc::setsockopt(
                fd,
                level,
                name,
                (&on as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            ) == 0
        }
    }

    /// Room for one `in_pktinfo` and one `in6_pktinfo` control message,
    /// aligned for `cmsghdr`.
    #[repr(C, align(8))]
    struct Control([u8; 128]);

    pub async fn recv_from(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<PacketInfo>)> {
        let fd = sock.as_raw_fd();
        sock.async_io(Interest::READABLE, || recvmsg(fd, buf)).await
    }

    pub fn try_recv_from(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<PacketInfo>)> {
        let fd = sock.as_raw_fd();
        sock.try_io(Interest::READABLE, || recvmsg(fd, buf))
    }

    fn recvmsg(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<PacketInfo>)> {
        // SAFETY: all-zero is a valid sockaddr_storage, msghdr and control
        // buffer; every pointer in `msg` points at a live local or `buf`
        // with its length, and the kernel writes at most those lengths.
        unsafe {
            let mut addr: libc::sockaddr_storage = zeroed();
            let mut control = Control([0; 128]);
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            };
            let mut msg: libc::msghdr = zeroed();
            msg.msg_name = (&mut addr as *mut libc::sockaddr_storage).cast();
            msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.0.as_mut_ptr().cast();
            msg.msg_controllen = control.0.len() as _;
            let n = libc::recvmsg(fd, &mut msg, 0);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let src = from_sockaddr(&addr)?;
            let info = if msg.msg_flags & libc::MSG_CTRUNC != 0 {
                None
            } else {
                parse(&msg)
            };
            Ok((n as usize, src, info))
        }
    }

    /// The first IPv4 destination or `IPV6_PKTINFO` message.
    ///
    /// SAFETY: `msg` comes from a successful `recvmsg`.
    unsafe fn parse(msg: &libc::msghdr) -> Option<PacketInfo> {
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(msg);
            while !cmsg.is_null() {
                let c = &*cmsg;
                let data = libc::CMSG_DATA(cmsg);
                if c.cmsg_level == libc::IPPROTO_IP
                    && let Some((dst, ifindex)) = v4::parse(c.cmsg_type, data)
                {
                    return Some(PacketInfo {
                        dst: IpAddr::V4(dst),
                        ifindex,
                    });
                }
                if c.cmsg_level == libc::IPPROTO_IPV6 && c.cmsg_type == libc::IPV6_PKTINFO {
                    let pi: libc::in6_pktinfo = std::ptr::read_unaligned(data.cast());
                    return Some(PacketInfo {
                        dst: Ipv6Addr::from(pi.ipi6_addr.s6_addr).to_canonical(),
                        ifindex: pi.ipi6_ifindex,
                    });
                }
                cmsg = libc::CMSG_NXTHDR(msg, cmsg);
            }
            None
        }
    }

    pub async fn send_from(sock: &UdpSocket, data: &[u8], dst: SocketAddr, src: &PacketInfo) -> io::Result<usize> {
        let fd = sock.as_raw_fd();
        match sock.async_io(Interest::WRITABLE, || sendmsg(fd, data, dst, src)).await {
            Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::EADDRNOTAVAIL)) => {
                sock.send_to(data, dst).await
            }
            r => r,
        }
    }

    fn sendmsg(fd: RawFd, data: &[u8], dst: SocketAddr, src: &PacketInfo) -> io::Result<usize> {
        // SAFETY: as in `recvmsg`; the control message is written inside
        // `control`, whose length `CMSG_SPACE` of the payload fits.
        unsafe {
            let (mut addr, addr_len) = to_sockaddr(dst);
            let mut control = Control([0; 128]);
            let mut iov = libc::iovec {
                iov_base: data.as_ptr() as *mut libc::c_void,
                iov_len: data.len(),
            };
            let mut msg: libc::msghdr = zeroed();
            msg.msg_name = (&mut addr as *mut libc::sockaddr_storage).cast();
            msg.msg_namelen = addr_len;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.0.as_mut_ptr().cast();
            // the IPv4 message also sets the source of IPv4 packets
            // (IPv4-mapped destinations) on dual stack sockets
            let (level, kind, len) = match src.dst {
                IpAddr::V4(_) => (libc::IPPROTO_IP, v4::SEND, v4::SEND_LEN),
                IpAddr::V6(_) => (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, size_of::<libc::in6_pktinfo>()),
            };
            msg.msg_controllen = libc::CMSG_SPACE(len as u32) as _;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = level;
            (*cmsg).cmsg_type = kind;
            (*cmsg).cmsg_len = libc::CMSG_LEN(len as u32) as _;
            let out = libc::CMSG_DATA(cmsg);
            match src.dst {
                IpAddr::V4(ip) => v4::write(out, ip, src.reply_ifindex()),
                IpAddr::V6(ip) => {
                    let pi = libc::in6_pktinfo {
                        ipi6_addr: libc::in6_addr { s6_addr: ip.octets() },
                        ipi6_ifindex: src.reply_ifindex(),
                    };
                    std::ptr::write_unaligned(out.cast(), pi);
                }
            }
            let n = libc::sendmsg(fd, &msg, 0);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(n as usize)
        }
    }

    fn from_sockaddr(addr: &libc::sockaddr_storage) -> io::Result<SocketAddr> {
        match addr.ss_family as libc::c_int {
            libc::AF_INET => {
                // SAFETY: the family says the storage holds a sockaddr_in
                let a = unsafe { &*(addr as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
                Ok(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
                    u16::from_be(a.sin_port),
                )))
            }
            libc::AF_INET6 => {
                // SAFETY: the family says the storage holds a sockaddr_in6
                let a = unsafe { &*(addr as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(a.sin6_addr.s6_addr),
                    u16::from_be(a.sin6_port),
                    a.sin6_flowinfo,
                    a.sin6_scope_id,
                )))
            }
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "not an inet address")),
        }
    }

    fn to_sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
        // SAFETY: all-zero is a valid sockaddr_storage, large and aligned
        // enough for both sockaddr_in and sockaddr_in6.
        unsafe {
            let mut storage: libc::sockaddr_storage = zeroed();
            let len = match addr {
                SocketAddr::V4(a) => {
                    let sin = &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>();
                    sin.sin_family = libc::AF_INET as libc::sa_family_t;
                    #[cfg(not(any(target_os = "linux", target_os = "android")))]
                    {
                        sin.sin_len = size_of::<libc::sockaddr_in>() as u8;
                    }
                    sin.sin_port = a.port().to_be();
                    sin.sin_addr.s_addr = u32::from(*a.ip()).to_be();
                    size_of::<libc::sockaddr_in>()
                }
                SocketAddr::V6(a) => {
                    let sin6 = &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>();
                    sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                    #[cfg(not(any(target_os = "linux", target_os = "android")))]
                    {
                        sin6.sin6_len = size_of::<libc::sockaddr_in6>() as u8;
                    }
                    sin6.sin6_port = a.port().to_be();
                    sin6.sin6_flowinfo = a.flowinfo();
                    sin6.sin6_addr.s6_addr = a.ip().octets();
                    sin6.sin6_scope_id = a.scope_id();
                    size_of::<libc::sockaddr_in6>()
                }
            };
            (storage, len as libc::socklen_t)
        }
    }
}

/// Winsock: `IP_PKTINFO`/`IPV6_PKTINFO` (an `IN_PKTINFO`/`IN6_PKTINFO`
/// both ways, the address first, then the interface), received with
/// `WSARecvMsg` and sent with `WSASendMsg`, as CoreDNS #8644 does it.
#[cfg(windows)]
mod sys {
    use std::io;
    use std::mem::size_of;
    use std::net::SocketAddr;
    use std::os::windows::io::AsRawSocket;
    use std::ptr::null_mut;
    use std::sync::OnceLock;

    use socket2::SockAddr;
    use tokio::io::Interest;
    use tokio::net::UdpSocket;
    use windows_sys::Win32::Networking::WinSock as ws;

    use super::{PacketInfo, wsacmsg};

    const _: () = assert!(wsacmsg::IPPROTO_IP == ws::IPPROTO_IP && wsacmsg::IPPROTO_IPV6 == ws::IPPROTO_IPV6);
    const _: () = assert!(wsacmsg::IP_PKTINFO == ws::IP_PKTINFO && wsacmsg::IPV6_PKTINFO == ws::IPV6_PKTINFO);
    const _: () = assert!(wsacmsg::HDR == size_of::<ws::CMSGHDR>());

    /// `WSARecvMsg` is an extension function: its address comes from
    /// `WSAIoctl` (the same for every socket of the provider).
    static RECVMSG: OnceLock<ws::LPFN_WSARECVMSG> = OnceLock::new();

    fn load_recvmsg(s: ws::SOCKET) -> ws::LPFN_WSARECVMSG {
        *RECVMSG.get_or_init(|| {
            let guid = ws::WSAID_WSARECVMSG;
            let mut f: ws::LPFN_WSARECVMSG = None;
            let mut n = 0u32;
            // SAFETY: the in and out buffers are locals with their sizes.
            let r = unsafe {
                ws::WSAIoctl(
                    s,
                    ws::SIO_GET_EXTENSION_FUNCTION_POINTER,
                    (&guid as *const windows_sys::core::GUID).cast(),
                    size_of::<windows_sys::core::GUID>() as u32,
                    (&mut f as *mut ws::LPFN_WSARECVMSG).cast(),
                    size_of::<ws::LPFN_WSARECVMSG>() as u32,
                    &mut n,
                    null_mut(),
                    None,
                )
            };
            if r == 0 { f } else { None }
        })
    }

    pub fn enable(sock: &UdpSocket, v6: bool) -> bool {
        let s = sock.as_raw_socket() as ws::SOCKET;
        if load_recvmsg(s).is_none() {
            return false;
        }
        // dual stack sockets get both: IPv4 packets come with IP_PKTINFO
        let v4 = setsockopt_on(s, ws::IPPROTO_IP, ws::IP_PKTINFO);
        let v6 = v6 && setsockopt_on(s, ws::IPPROTO_IPV6, ws::IPV6_PKTINFO);
        v4 || v6
    }

    fn setsockopt_on(s: ws::SOCKET, level: i32, name: i32) -> bool {
        let on: u32 = 1;
        // SAFETY: `on` outlives the call and its size is passed along.
        unsafe { ws::setsockopt(s, level, name, (&on as *const u32).cast(), size_of::<u32>() as i32) == 0 }
    }

    pub async fn recv_from(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<PacketInfo>)> {
        let s = sock.as_raw_socket() as ws::SOCKET;
        sock.async_io(Interest::READABLE, || recvmsg(s, buf)).await
    }

    pub fn try_recv_from(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<PacketInfo>)> {
        let s = sock.as_raw_socket() as ws::SOCKET;
        sock.try_io(Interest::READABLE, || recvmsg(s, buf))
    }

    fn last_error() -> io::Error {
        // SAFETY: no preconditions
        io::Error::from_raw_os_error(unsafe { ws::WSAGetLastError() })
    }

    fn recvmsg(s: ws::SOCKET, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<PacketInfo>)> {
        let Some(f) = RECVMSG.get().copied().flatten() else {
            return Err(io::Error::from(io::ErrorKind::Unsupported));
        };
        let mut control = wsacmsg::Control::default();
        // SAFETY: every pointer in `msg` points at a live local, `buf` or
        // the address storage with its length; Winsock writes at most those.
        let ((n, info), addr) = unsafe {
            SockAddr::try_init(|storage, len| {
                let mut data = ws::WSABUF {
                    len: buf.len().min(u32::MAX as usize) as u32,
                    buf: buf.as_mut_ptr(),
                };
                let mut msg = ws::WSAMSG {
                    name: storage.cast(),
                    namelen: *len,
                    lpBuffers: &mut data,
                    dwBufferCount: 1,
                    Control: ws::WSABUF {
                        len: control.0.len() as u32,
                        buf: control.0.as_mut_ptr(),
                    },
                    dwFlags: 0,
                };
                let mut n = 0u32;
                let n = if f(s, &mut msg, &mut n, null_mut(), None) == ws::SOCKET_ERROR {
                    let e = last_error();
                    // a truncated datagram, which std's recv_from returns
                    // as a full buffer too
                    if e.raw_os_error() != Some(ws::WSAEMSGSIZE) {
                        return Err(e);
                    }
                    buf.len()
                } else {
                    n as usize
                };
                *len = msg.namelen;
                let info = if msg.dwFlags & ws::MSG_CTRUNC as u32 != 0 {
                    None
                } else {
                    let used = (msg.Control.len as usize).min(control.0.len());
                    wsacmsg::parse(&control.0[..used])
                };
                Ok((n, info))
            })?
        };
        let src = addr
            .as_socket()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "not an inet address"))?;
        Ok((n, src, info))
    }

    pub async fn send_from(sock: &UdpSocket, data: &[u8], dst: SocketAddr, src: &PacketInfo) -> io::Result<usize> {
        let s = sock.as_raw_socket() as ws::SOCKET;
        match sock.async_io(Interest::WRITABLE, || sendmsg(s, data, dst, src)).await {
            Err(e) if matches!(e.raw_os_error(), Some(ws::WSAEINVAL | ws::WSAEADDRNOTAVAIL)) => {
                sock.send_to(data, dst).await
            }
            r => r,
        }
    }

    fn sendmsg(s: ws::SOCKET, data: &[u8], dst: SocketAddr, src: &PacketInfo) -> io::Result<usize> {
        let addr = SockAddr::from(dst);
        let mut control = wsacmsg::Control::default();
        let control_len = wsacmsg::source(&mut control, src);
        let mut buf = ws::WSABUF {
            len: data.len().min(u32::MAX as usize) as u32,
            buf: data.as_ptr() as *mut u8,
        };
        let msg = ws::WSAMSG {
            name: addr.as_ptr() as *mut ws::SOCKADDR,
            namelen: addr.len(),
            lpBuffers: &mut buf,
            dwBufferCount: 1,
            Control: ws::WSABUF {
                len: control_len as u32,
                buf: control.0.as_mut_ptr(),
            },
            dwFlags: 0,
        };
        let mut n = 0u32;
        // SAFETY: as in `recvmsg`; Winsock only reads through `msg`.
        if unsafe { ws::WSASendMsg(s, &msg, 0, &mut n, null_mut(), None) } == ws::SOCKET_ERROR {
            return Err(last_error());
        }
        // datagrams go out whole; like CoreDNS, don't trust the count
        // (Go saw zero for synchronous sends)
        Ok(data.len())
    }
}

/// Winsock's control messages (`WSACMSGHDR`: a `SIZE_T` length, then the
/// level and type as `INT`s; each message and its data aligned to
/// `SIZE_T`), read and written as bytes. Built everywhere for its tests.
#[cfg(any(windows, test))]
mod wsacmsg {
    use std::mem::size_of;
    use std::net::{IpAddr, Ipv6Addr};

    use super::PacketInfo;

    pub const IPPROTO_IP: i32 = 0;
    pub const IPPROTO_IPV6: i32 = 41;
    pub const IP_PKTINFO: i32 = 19;
    pub const IPV6_PKTINFO: i32 = 19;

    const WORD: usize = size_of::<usize>();
    /// The header's size, already aligned (16 or 12 bytes).
    pub const HDR: usize = WORD + 8;

    const fn align(n: usize) -> usize {
        (n + WORD - 1) & !(WORD - 1)
    }

    /// Room for one `IN_PKTINFO` and one `IN6_PKTINFO` message, aligned
    /// for the header.
    #[repr(C, align(8))]
    pub struct Control(pub [u8; 128]);

    impl Default for Control {
        fn default() -> Self {
            Control([0; 128])
        }
    }

    /// The first `IP_PKTINFO` or `IPV6_PKTINFO` message in `b`, the
    /// control data `WSARecvMsg` returned; None for malformed data.
    pub fn parse(mut b: &[u8]) -> Option<PacketInfo> {
        while b.len() >= HDR {
            let len = usize::from_ne_bytes(b[..WORD].try_into().ok()?);
            if len < HDR || len > b.len() {
                return None;
            }
            let level = i32::from_ne_bytes(b[WORD..WORD + 4].try_into().ok()?);
            let kind = i32::from_ne_bytes(b[WORD + 4..HDR].try_into().ok()?);
            let data = &b[HDR..len];
            let ip_len = match (level, kind) {
                (IPPROTO_IP, IP_PKTINFO) => 4,
                (IPPROTO_IPV6, IPV6_PKTINFO) => 16,
                _ => 0,
            };
            if ip_len != 0 {
                if data.len() < ip_len + 4 {
                    return None;
                }
                let ifindex = u32::from_ne_bytes(data[ip_len..ip_len + 4].try_into().ok()?);
                let dst = match ip_len {
                    4 => IpAddr::from(<[u8; 4]>::try_from(&data[..4]).ok()?),
                    _ => Ipv6Addr::from(<[u8; 16]>::try_from(&data[..16]).ok()?).to_canonical(),
                };
                return Some(PacketInfo { dst, ifindex });
            }
            let next = align(len);
            if next >= b.len() {
                break;
            }
            b = &b[next..];
        }
        None
    }

    /// Write the message that sends from `src`'s destination into `out`;
    /// its length (`WSA_CMSG_SPACE`). IPv4 sources go out with
    /// `IP_PKTINFO`, on dual stack sockets too.
    pub fn source(out: &mut Control, src: &PacketInfo) -> usize {
        let mut octets = [0u8; 16];
        let (level, kind, ip_len) = match src.dst {
            IpAddr::V4(ip) => {
                octets[..4].copy_from_slice(&ip.octets());
                (IPPROTO_IP, IP_PKTINFO, 4)
            }
            IpAddr::V6(ip) => {
                octets = ip.octets();
                (IPPROTO_IPV6, IPV6_PKTINFO, 16)
            }
        };
        let ip = &octets[..ip_len];
        let len = HDR + ip_len + 4;
        let b = &mut out.0;
        b[..WORD].copy_from_slice(&len.to_ne_bytes());
        b[WORD..WORD + 4].copy_from_slice(&level.to_ne_bytes());
        b[WORD + 4..HDR].copy_from_slice(&kind.to_ne_bytes());
        b[HDR..HDR + ip_len].copy_from_slice(ip);
        b[HDR + ip_len..len].copy_from_slice(&src.reply_ifindex().to_ne_bytes());
        align(len)
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd",
    windows
)))]
mod sys {
    use std::io;
    use std::net::SocketAddr;

    use tokio::net::UdpSocket;

    use super::PacketInfo;

    pub fn enable(_: &UdpSocket, _: bool) -> bool {
        false
    }

    pub async fn recv_from(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<PacketInfo>)> {
        sock.recv_from(buf).await.map(|(n, src)| (n, src, None))
    }

    pub fn try_recv_from(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<PacketInfo>)> {
        sock.try_recv_from(buf).map(|(n, src)| (n, src, None))
    }

    pub async fn send_from(sock: &UdpSocket, data: &[u8], dst: SocketAddr, _: &PacketInfo) -> io::Result<usize> {
        sock.send_to(data, dst).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Winsock control data with an `IN_PKTINFO` and an `IN6_PKTINFO`
    /// (CoreDNS #8644's fixtures): parsed, truncations refused, and
    /// written back the same (an IPv4 reply without the interface).
    #[test]
    fn wsacmsg_pktinfo() {
        let (v4, v6) = if size_of::<usize>() == 8 {
            (
                "180000000000000000000000130000007f00000107000000",
                "24000000000000002900000013000000fe8000000000000000000000000000010700000000000000",
            )
        } else {
            (
                "1400000000000000130000007f00000107000000",
                "200000002900000013000000fe80000000000000000000000000000107000000",
            )
        };
        for (encoded, dst) in [(v4, "127.0.0.1"), (v6, "fe80::1")] {
            let mut control = hex(encoded);
            let info = wsacmsg::parse(&control).unwrap();
            assert_eq!(
                info,
                PacketInfo {
                    dst: dst.parse().unwrap(),
                    ifindex: 7
                }
            );
            let ip_len = if info.dst.is_ipv4() { 4 } else { 16 };
            for n in 0..wsacmsg::HDR + ip_len + 4 {
                assert_eq!(wsacmsg::parse(&control[..n]), None, "{dst} truncated to {n}");
            }
            if info.dst.is_ipv4() {
                control[wsacmsg::HDR + 4..wsacmsg::HDR + 8].fill(0);
            }
            let mut out = wsacmsg::Control::default();
            let n = wsacmsg::source(&mut out, &info);
            assert_eq!(&out.0[..n], &control[..], "{dst}");
        }
    }

    #[test]
    fn wsacmsg_malformed() {
        let src = PacketInfo {
            dst: "127.0.0.1".parse().unwrap(),
            ifindex: 0,
        };
        let mut out = wsacmsg::Control::default();
        let n = wsacmsg::source(&mut out, &src);
        let valid = out.0[..n].to_vec();
        let word = size_of::<usize>();
        for len in [
            0,
            wsacmsg::HDR - 1,
            wsacmsg::HDR,
            wsacmsg::HDR + 3,
            valid.len() + 1,
            usize::MAX,
        ] {
            let mut control = valid.clone();
            control[..word].copy_from_slice(&len.to_ne_bytes());
            assert_eq!(wsacmsg::parse(&control), None, "length {len}");
        }
        // an unknown message first is skipped
        let mut control = valid.clone();
        control[word + 4..word + 8].copy_from_slice(&0xffffi32.to_ne_bytes());
        control.extend_from_slice(&valid);
        assert_eq!(wsacmsg::parse(&control), Some(src));
        // an IPv4-mapped IPV6_PKTINFO is IPv4
        let mapped = PacketInfo {
            dst: "::ffff:192.0.2.1".parse().unwrap(),
            ifindex: 3,
        };
        let n = wsacmsg::source(&mut out, &mapped);
        assert_eq!(
            wsacmsg::parse(&out.0[..n]),
            Some(PacketInfo {
                dst: "192.0.2.1".parse().unwrap(),
                ifindex: 0
            })
        );
    }
}
