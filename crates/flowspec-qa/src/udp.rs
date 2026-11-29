use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::time::Duration;

use anyhow::{Context, Result};

const CONTROL_LEN: usize = 128;

pub(crate) fn set_tos(socket: &UdpSocket, ipv6: bool, tos: u8) -> Result<()> {
    let (level, name) = if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
    } else {
        (libc::IPPROTO_IP, libc::IP_TOS)
    };
    setsockopt_int(socket.as_raw_fd(), level, name, libc::c_int::from(tos))
        .context("setting the TOS socket option")
}

pub(crate) enum Datagram {
    Received {
        tos: Option<u8>,
        ifindex: Option<u32>,
    },
    TimedOut,
}

pub(crate) struct Receiver {
    fd: libc::c_int,
}

impl Receiver {
    pub(crate) fn bind(bind: IpAddr, port: u16, timeout: Duration) -> Result<Self> {
        let ipv6 = bind.is_ipv6();
        let domain = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
        // SAFETY: socket(2) with valid constants; the returned fd is owned by
        // the Receiver and closed only by its Drop.
        let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error()).context("creating the UDP socket");
        }
        let receiver = Self { fd };
        receiver
            .set_int_option(libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)
            .context("enabling SO_REUSEADDR")?;
        let (level, name) = if ipv6 {
            (libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS)
        } else {
            (libc::IPPROTO_IP, libc::IP_RECVTOS)
        };
        receiver
            .set_int_option(level, name, 1)
            .context("enabling TOS capture")?;
        let (level, name) = if ipv6 {
            (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
        } else {
            (libc::IPPROTO_IP, libc::IP_PKTINFO)
        };
        receiver
            .set_int_option(level, name, 1)
            .context("enabling pktinfo capture")?;
        receiver
            .set_read_timeout(timeout)
            .context("setting the receive timeout")?;
        let address = SocketAddr::new(bind, port);
        receiver
            .bind_to(address)
            .with_context(|| format!("binding {address}"))?;
        Ok(receiver)
    }

    pub(crate) fn recv(&self, buffer: &mut [u8]) -> Result<Datagram> {
        loop {
            let mut iov = libc::iovec {
                iov_base: buffer.as_mut_ptr().cast(),
                iov_len: buffer.len(),
            };
            let mut control = [0u8; CONTROL_LEN];
            // SAFETY: a zeroed msghdr is the documented starting state for
            // recvmsg, and every pointer set below refers to live locals.
            let mut message: libc::msghdr = unsafe { mem::zeroed() };
            message.msg_iov = &mut iov;
            message.msg_iovlen = 1;
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = control.len();
            // SAFETY: message describes the live iovec and control buffer.
            let received = unsafe { libc::recvmsg(self.fd, &mut message, 0) };
            if received < 0 {
                let err = io::Error::last_os_error();
                match err.kind() {
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
                        return Ok(Datagram::TimedOut)
                    }
                    io::ErrorKind::Interrupted => continue,
                    _ => return Err(err).context("receiving a datagram"),
                }
            }
            return Ok(Datagram::Received {
                tos: tos_from_message(&message),
                ifindex: ifindex_from_message(&message),
            });
        }
    }

    fn set_int_option(
        &self,
        level: libc::c_int,
        name: libc::c_int,
        value: libc::c_int,
    ) -> Result<()> {
        setsockopt_int(self.fd, level, name, value)
    }

    fn set_read_timeout(&self, timeout: Duration) -> Result<()> {
        let tv = libc::timeval {
            tv_sec: libc::time_t::try_from(timeout.as_secs()).unwrap_or(libc::time_t::MAX),
            tv_usec: libc::suseconds_t::from(timeout.subsec_micros()),
        };
        let length = libc::socklen_t::try_from(mem::size_of_val(&tv))?;
        // SAFETY: `tv` is a live timeval for the duration of the call.
        let rc = unsafe {
            libc::setsockopt(
                self.fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                length,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error()).context("setsockopt(SO_RCVTIMEO)")
        }
    }

    fn bind_to(&self, address: SocketAddr) -> Result<()> {
        let (raw, length) = raw_sockaddr(address)?;
        // SAFETY: `raw` points at a live sockaddr of `length` bytes.
        let rc = unsafe { libc::bind(self.fd, raw.as_ptr().cast(), length) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error()).context("bind(2)")
        }
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        // SAFETY: the fd is owned by this Receiver and is not used afterwards.
        unsafe { libc::close(self.fd) };
    }
}

fn setsockopt_int(
    fd: libc::c_int,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> Result<()> {
    let length = libc::socklen_t::try_from(mem::size_of_val(&value))?;
    // SAFETY: `value` is a live c_int for the duration of the call.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&value as *const libc::c_int).cast(),
            length,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error()).context("setsockopt(2)")
    }
}

fn raw_sockaddr(address: SocketAddr) -> Result<(Vec<u8>, libc::socklen_t)> {
    match address {
        SocketAddr::V4(address) => {
            let raw = libc::sockaddr_in {
                sin_family: u16::try_from(libc::AF_INET)?,
                sin_port: address.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from(*address.ip()).to_be(),
                },
                sin_zero: [0; 8],
            };
            let length = libc::socklen_t::try_from(mem::size_of_val(&raw))?;
            // SAFETY: `raw` is an initialised sockaddr_in of a known size.
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    (&raw as *const libc::sockaddr_in).cast(),
                    mem::size_of_val(&raw),
                )
            };
            Ok((bytes.to_vec(), length))
        }
        SocketAddr::V6(address) => {
            let raw = libc::sockaddr_in6 {
                sin6_family: u16::try_from(libc::AF_INET6)?,
                sin6_port: address.port().to_be(),
                sin6_flowinfo: address.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: address.ip().octets(),
                },
                sin6_scope_id: address.scope_id(),
            };
            let length = libc::socklen_t::try_from(mem::size_of_val(&raw))?;
            // SAFETY: `raw` is an initialised sockaddr_in6 of a known size.
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    (&raw as *const libc::sockaddr_in6).cast(),
                    mem::size_of_val(&raw),
                )
            };
            Ok((bytes.to_vec(), length))
        }
    }
}

fn ancillary_payloads(message: &libc::msghdr) -> impl Iterator<Item = (i32, i32, Vec<u8>)> + '_ {
    // SAFETY: recvmsg filled the control buffer this message points at.
    let mut header = unsafe { libc::CMSG_FIRSTHDR(message) };
    std::iter::from_fn(move || {
        if header.is_null() {
            return None;
        }
        let current = header;
        // SAFETY: current points at a cmsghdr inside the control buffer.
        let (level, kind, length) = unsafe {
            (
                (*current).cmsg_level,
                (*current).cmsg_type,
                (*current).cmsg_len,
            )
        };
        // SAFETY: CMSG_LEN only computes the aligned length of a cmsg header.
        let header_len = usize::try_from(unsafe { libc::CMSG_LEN(0) }).unwrap_or(usize::MAX);
        let payload_len = length.saturating_sub(header_len);
        // SAFETY: the kernel wrote `cmsg_len` bytes of cmsghdr plus data into
        // the control buffer, so CMSG_DATA(current) covers `payload_len` bytes.
        let payload =
            unsafe { std::slice::from_raw_parts(libc::CMSG_DATA(current), payload_len) }.to_vec();
        // SAFETY: current lies inside the control buffer and CMSG_NXTHDR
        // bounds-checks the next one.
        header = unsafe { libc::CMSG_NXTHDR(message, current) };
        Some((level, kind, payload))
    })
}

fn tos_from_message(message: &libc::msghdr) -> Option<u8> {
    ancillary_payloads(message)
        .find_map(|(level, kind, payload)| flowspec_qa::ancillary_tos(level, kind, &payload))
}

fn ifindex_from_message(message: &libc::msghdr) -> Option<u32> {
    ancillary_payloads(message)
        .find_map(|(level, kind, payload)| flowspec_qa::ancillary_ifindex(level, kind, &payload))
}

pub(crate) fn wildcard(destination: IpAddr) -> IpAddr {
    match destination {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    }
}

/// A raw IPv4 socket with IP_HDRINCL for the optioned-header scenario: the
/// caller builds the whole IP header (including its checksum) and the kernel
/// routes the datagram without touching it.
pub(crate) struct RawSocket {
    fd: libc::c_int,
}

impl RawSocket {
    pub(crate) fn ipv4_hdrincl() -> Result<Self> {
        // SAFETY: socket(2) with valid constants; the returned fd is owned by
        // the RawSocket and closed only by its Drop.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW) };
        if fd < 0 {
            return Err(io::Error::last_os_error()).context("creating the raw socket");
        }
        let socket = Self { fd };
        setsockopt_int(socket.fd, libc::IPPROTO_IP, libc::IP_HDRINCL, 1)
            .context("enabling IP_HDRINCL")?;
        Ok(socket)
    }

    /// A raw IPv6 socket with IPV6_HDRINCL: the caller supplies the complete
    /// IPv6 header, and the kernel neither fixes the payload length nor the
    /// UDP checksum (RFC 3542 §3: the checksum MUST be computed by hand).
    pub(crate) fn ipv6_hdrincl() -> Result<Self> {
        // SAFETY: socket(2) with valid constants; the returned fd is owned by
        // the RawSocket and closed only by its Drop.
        let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_RAW, libc::IPPROTO_RAW) };
        if fd < 0 {
            return Err(io::Error::last_os_error()).context("creating the raw IPv6 socket");
        }
        let socket = Self { fd };
        setsockopt_int(socket.fd, libc::IPPROTO_IPV6, libc::IPV6_HDRINCL, 1)
            .context("enabling IPV6_HDRINCL")?;
        Ok(socket)
    }

    pub(crate) fn send_to(&self, packet: &[u8], dst: Ipv4Addr) -> Result<()> {
        self.send_packet(packet, SocketAddr::new(IpAddr::from(dst), 0))
    }

    pub(crate) fn send_to6(&self, packet: &[u8], dst: Ipv6Addr) -> Result<()> {
        self.send_packet(packet, SocketAddr::new(IpAddr::from(dst), 0))
    }

    fn send_packet(&self, packet: &[u8], address: SocketAddr) -> Result<()> {
        let (raw, length) = raw_sockaddr(address)?;
        // SAFETY: `raw` points at a live sockaddr of `length` bytes and the
        // packet slice is live for the duration of the call.
        let sent = unsafe {
            libc::sendto(
                self.fd,
                packet.as_ptr().cast(),
                packet.len(),
                0,
                raw.as_ptr().cast(),
                length,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error()).context("sendto(2) on the raw socket");
        }
        if usize::try_from(sent) != Ok(packet.len()) {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "the raw send wrote fewer bytes than the datagram",
            )
            .into());
        }
        Ok(())
    }
}

const ETH_P_ALL: u16 = 0x0003;
const ETH_ALEN: usize = 6;
const ETH_BROADCAST: [u8; ETH_ALEN] = [0xff; ETH_ALEN];

/// A raw L2 (AF_PACKET) sender: the caller builds the whole Ethernet frame
/// (encapsulation included) and the kernel puts it on the named interface.
/// Used to originate the QinQ/MPLS/PPPoE frames the QA initramfs has no kernel
/// module to build.
pub(crate) struct L2Socket {
    fd: libc::c_int,
    ifindex: libc::c_int,
}

impl L2Socket {
    pub(crate) fn bind(iface: &str) -> Result<Self> {
        let name = std::ffi::CString::new(iface)
            .with_context(|| format!("interface name {iface:?} carries a NUL byte"))?;
        // SAFETY: if_nametoindex only reads the NUL-terminated name.
        let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if ifindex == 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("resolving interface {iface}"));
        }
        let protocol = ETH_P_ALL.to_be();
        // SAFETY: socket(2) with valid constants; the fd is owned by L2Socket.
        let fd =
            unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, libc::c_int::from(protocol)) };
        if fd < 0 {
            return Err(io::Error::last_os_error()).context("creating the AF_PACKET socket");
        }
        let socket = Self {
            fd,
            ifindex: libc::c_int::try_from(ifindex).context("interface index exceeds c_int")?,
        };
        let address = link_address(socket.ifindex, protocol);
        // SAFETY: `address` is a live sockaddr_ll of known size.
        let rc = unsafe {
            libc::bind(
                socket.fd,
                (&address as *const libc::sockaddr_ll).cast(),
                libc::socklen_t::try_from(mem::size_of_val(&address))?,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error()).context("binding the AF_PACKET socket");
        }
        Ok(socket)
    }

    pub(crate) fn send(&self, frame: &[u8]) -> Result<()> {
        let mut address = link_address(self.ifindex, ETH_P_ALL.to_be());
        address.sll_halen = u8::try_from(ETH_ALEN)?;
        address.sll_addr[..ETH_ALEN].copy_from_slice(&ETH_BROADCAST);
        let length = libc::socklen_t::try_from(mem::size_of_val(&address))?;
        // One send per frame: a tc egress filter that returns SHOT consumes the
        // frame before the qdisc and surfaces as ENOBUFS here, and retrying a
        // frame a rule drops only re-runs the dropping program and inflates its
        // counters. The caller decides what an ENOBUFS means.
        // SAFETY: `address` and `frame` are live for the duration of the call.
        let sent = unsafe {
            libc::sendto(
                self.fd,
                frame.as_ptr().cast(),
                frame.len(),
                0,
                (&address as *const libc::sockaddr_ll).cast(),
                length,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error()).context("sendto(2) on the AF_PACKET socket");
        }
        if usize::try_from(sent) != Ok(frame.len()) {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "the frame send wrote fewer bytes than the frame",
            )
            .into());
        }
        Ok(())
    }
}

impl Drop for L2Socket {
    fn drop(&mut self) {
        // SAFETY: the fd is owned by this L2Socket and is not used afterwards.
        unsafe { libc::close(self.fd) };
    }
}

fn link_address(ifindex: libc::c_int, protocol: u16) -> libc::sockaddr_ll {
    libc::sockaddr_ll {
        sll_family: u16::try_from(libc::AF_PACKET).unwrap_or(0),
        sll_protocol: protocol,
        sll_ifindex: ifindex,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    }
}

/// A raw ICMP socket (SOCK_RAW, IPPROTO_ICMP): the kernel delivers a copy of
/// every ICMP datagram it passes up, IPv4 header included. The IPv6 twin
/// (IPPROTO_ICMPV6) delivers the ICMPv6 message without the IPv6 header.
pub(crate) struct IcmpReceiver {
    fd: libc::c_int,
}

impl IcmpReceiver {
    pub(crate) fn bind(bind: Ipv4Addr, timeout: Duration) -> Result<Self> {
        Self::bind_family(
            libc::AF_INET,
            libc::IPPROTO_ICMP,
            IpAddr::from(bind),
            timeout,
        )
    }

    pub(crate) fn bind6(bind: Ipv6Addr, timeout: Duration) -> Result<Self> {
        Self::bind_family(
            libc::AF_INET6,
            libc::IPPROTO_ICMPV6,
            IpAddr::from(bind),
            timeout,
        )
    }

    fn bind_family(
        domain: libc::c_int,
        protocol: libc::c_int,
        bind: IpAddr,
        timeout: Duration,
    ) -> Result<Self> {
        // SAFETY: socket(2) with valid constants; the returned fd is owned by
        // the IcmpReceiver and closed only by its Drop.
        let fd = unsafe { libc::socket(domain, libc::SOCK_RAW, protocol) };
        if fd < 0 {
            return Err(io::Error::last_os_error()).context("creating the raw ICMP socket");
        }
        let receiver = Self { fd };
        receiver
            .set_read_timeout(timeout)
            .context("setting the receive timeout")?;
        let address = SocketAddr::new(bind, 0);
        receiver
            .bind_to(address)
            .with_context(|| format!("binding {address} on the raw ICMP socket"))?;
        Ok(receiver)
    }

    /// One datagram's byte count, or None when the timeout expired first.
    pub(crate) fn recv(&self, buffer: &mut [u8]) -> Result<Option<usize>> {
        loop {
            // SAFETY: buffer is a live, writable slice for the duration of
            // the call.
            let received =
                unsafe { libc::recv(self.fd, buffer.as_mut_ptr().cast(), buffer.len(), 0) };
            if received >= 0 {
                return Ok(Some(received as usize));
            }
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => return Ok(None),
                io::ErrorKind::Interrupted => continue,
                _ => return Err(err).context("receiving an ICMP datagram"),
            }
        }
    }

    fn set_read_timeout(&self, timeout: Duration) -> Result<()> {
        let tv = libc::timeval {
            tv_sec: libc::time_t::try_from(timeout.as_secs()).unwrap_or(libc::time_t::MAX),
            tv_usec: libc::suseconds_t::from(timeout.subsec_micros()),
        };
        let length = libc::socklen_t::try_from(mem::size_of_val(&tv))?;
        // SAFETY: `tv` is a live timeval for the duration of the call.
        let rc = unsafe {
            libc::setsockopt(
                self.fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                length,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error()).context("setsockopt(SO_RCVTIMEO)")
        }
    }

    fn bind_to(&self, address: SocketAddr) -> Result<()> {
        let (raw, length) = raw_sockaddr(address)?;
        // SAFETY: `raw` points at a live sockaddr of `length` bytes.
        let rc = unsafe { libc::bind(self.fd, raw.as_ptr().cast(), length) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error()).context("bind(2)")
        }
    }
}

impl Drop for IcmpReceiver {
    fn drop(&mut self) {
        // SAFETY: the fd is owned by this IcmpReceiver and is not used
        // afterwards.
        unsafe { libc::close(self.fd) };
    }
}

impl Drop for RawSocket {
    fn drop(&mut self) {
        // SAFETY: the fd is owned by this RawSocket and is not used afterwards.
        unsafe { libc::close(self.fd) };
    }
}
