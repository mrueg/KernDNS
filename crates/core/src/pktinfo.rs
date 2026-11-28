//! The destination address of each packet on wildcard UDP listeners.
//!
//! A socket bound to `0.0.0.0` or `::` receives packets sent to any local
//! address. Like CoreDNS (miekg/dns's `SessionUDP`), the reply goes out
//! from the address the query was sent to, not the one the kernel's route
//! would pick, and, like CoreDNS #8644 (after v1.15.0), that address is the
//! request's local address (`server_ip()`, `{local}`). The address comes
//! from `IP_PKTINFO`/`IPV6_PKTINFO` and goes back the same way.
//!
//! Linux only; elsewhere [`enable`] is false and the listener keeps the
//! kernel's choice and reports its bind address.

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

#[cfg(target_os = "linux")]
mod sys {
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::{AsRawFd, RawFd};

    use tokio::io::Interest;
    use tokio::net::UdpSocket;

    use super::PacketInfo;

    pub fn enable(sock: &UdpSocket, v6: bool) -> bool {
        let fd = sock.as_raw_fd();
        // dual stack sockets get both: IPv4 packets come with IP_PKTINFO
        let v4 = setsockopt_on(fd, libc::IPPROTO_IP, libc::IP_PKTINFO);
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

    /// The first `IP_PKTINFO` or `IPV6_PKTINFO` message.
    ///
    /// SAFETY: `msg` comes from a successful `recvmsg`.
    unsafe fn parse(msg: &libc::msghdr) -> Option<PacketInfo> {
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(msg);
            while !cmsg.is_null() {
                let c = &*cmsg;
                let data = libc::CMSG_DATA(cmsg);
                if c.cmsg_level == libc::IPPROTO_IP && c.cmsg_type == libc::IP_PKTINFO {
                    let pi: libc::in_pktinfo = std::ptr::read_unaligned(data.cast());
                    return Some(PacketInfo {
                        dst: IpAddr::V4(Ipv4Addr::from(u32::from_be(pi.ipi_addr.s_addr))),
                        ifindex: pi.ipi_ifindex as u32,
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
            // IP_PKTINFO also sets the source of IPv4 packets (IPv4-mapped
            // destinations) on dual stack sockets
            let (level, kind, len) = match src.dst {
                IpAddr::V4(_) => (libc::IPPROTO_IP, libc::IP_PKTINFO, size_of::<libc::in_pktinfo>()),
                IpAddr::V6(_) => (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, size_of::<libc::in6_pktinfo>()),
            };
            msg.msg_controllen = libc::CMSG_SPACE(len as u32) as _;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = level;
            (*cmsg).cmsg_type = kind;
            (*cmsg).cmsg_len = libc::CMSG_LEN(len as u32) as _;
            let out = libc::CMSG_DATA(cmsg);
            match src.dst {
                IpAddr::V4(ip) => {
                    let pi = libc::in_pktinfo {
                        ipi_ifindex: src.reply_ifindex() as libc::c_int,
                        ipi_spec_dst: libc::in_addr {
                            s_addr: u32::from(ip).to_be(),
                        },
                        ipi_addr: libc::in_addr { s_addr: 0 },
                    };
                    std::ptr::write_unaligned(out.cast(), pi);
                }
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
                    sin.sin_port = a.port().to_be();
                    sin.sin_addr.s_addr = u32::from(*a.ip()).to_be();
                    size_of::<libc::sockaddr_in>()
                }
                SocketAddr::V6(a) => {
                    let sin6 = &mut *(&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>();
                    sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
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

#[cfg(not(target_os = "linux"))]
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
