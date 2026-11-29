//! Pure pieces of the flowspec QA traffic helper: the CLI shape the VM scenario
//! driver invokes, TOS parsing and formatting, and the receive verdict rules.
//! The socket code lives in `main.rs` so this module stays unit-testable.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};

pub const DEFAULT_SIZE: usize = 64;
pub const DEFAULT_PPS: f64 = 100.0;
pub const DEFAULT_TIMEOUT_SECS: f64 = 3.0;
/// Four IPv4 NOP options: one word of options, so the raw header has IHL=6
/// and exercises the data plane's optioned-header paths.
pub const RAW_NOP_OPTIONS: [u8; 4] = [0x01, 0x01, 0x01, 0x01];
/// Source port of the raw-sent datagrams (the receiver only filters on the
/// destination port).
pub const RAW_SOURCE_PORT: u16 = 65_000;
/// Identifier and sequence of the ICMP echo-shaped datagrams.
pub const ICMP_IDENTIFIER: u16 = 0x4653;
pub const ICMP_SEQUENCE: u16 = 1;
/// Sequence and acknowledge constants of the raw TCP datagrams.
pub const TCP_SEQUENCE: u32 = 0x1000;
pub const TCP_ACKNOWLEDGE: u32 = 0x2000;
pub const TCP_WINDOW: u16 = 8192;
/// Base identification of the UDP fragmentation pairs; the frag-send loop
/// offsets it by the datagram index so concurrent pairs cannot share an id.
pub const FRAG_ID_BASE: u16 = 0x4600;
/// An 8-octet IPv6 hop-by-hop header (RFC 8200 §4.3): next header UDP, one
/// header-extents word, then a PadN option (type 0x01, four value octets).
pub const HOP_BY_HOP_PADN: [u8; 8] = [17, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00];
/// An 8-octet IPv6 destination-options header (RFC 8200 §4.6) carrying the
/// same PadN option; its next-header octet is rewritten by
/// [`build_ipv6_udp_packet_chain`] so a chain of them leads to UDP.
pub const DST_OPTS_PADN: [u8; 8] = [60, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00];
/// The Fragment offset of [`build_ipv6_tail_fragment`], in 8-octet units: any
/// nonzero value makes it a non-first fragment, and the first fragment of the
/// datagram is never sent.
pub const TAIL_FRAGMENT_OFFSET_UNITS: u16 = 16;
/// Base identification of the IPv6 fragment pairs, 32 bits wide (RFC 8200
/// §4.5). The pair loop rewrites the two inbound fragments and no others.
pub const FRAG6_ID_BASE: u32 = 0x4653_0000;
/// The 20-bit flow-label space (RFC 8200 §3): values above it cannot be
/// encoded into the IPv6 header.
pub const FLOW_LABEL_MAX: u32 = 0xfffff;

#[derive(Debug, Parser)]
#[command(
    name = "flowspec-qa",
    version,
    about = "UDP traffic helper for the flowspec data-plane QA harness"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Send a fixed number of UDP datagrams at a fixed rate.
    Send(SendArgs),
    /// Receive UDP datagrams and report the count and first TOS byte.
    Recv(RecvArgs),
    /// Send hand-built IPv4+UDP datagrams with IP options over a raw socket.
    /// The IPv4 header checksum is computed over the optioned header; the
    /// receiving kernel drops the datagram if the data plane's rewrite of a
    /// marked packet leaves it wrong.
    RawSend(RawSendArgs),
    /// Send hand-built IPv4+ICMP (or IPv6+ICMPv6) datagrams, echo-shaped by
    /// default, over a raw socket: the ICMPv4 checksum covers the segment
    /// (RFC 792) and the ICMPv6 one the IPv6 pseudo-header (RFC 4443 §2.3).
    IcmpSend(IcmpSendArgs),
    /// Receive raw ICMP (or ICMPv6) datagrams on an IPPROTO_ICMP/IPPROTO_ICMPV6
    /// socket and report the count and first ICMP type.
    IcmpRecv(IcmpRecvArgs),
    /// Send hand-built IPv4+TCP (or IPv6+TCP) datagrams carrying a flags mask
    /// over a raw socket, with the pseudo-header checksum computed.
    TcpSend(TcpSendArgs),
    /// Send each datagram as TWO fragments the receiving kernel must
    /// reassemble into one UDP datagram per pair: IPv4 UDP pairs, or IPv6 UDP
    /// pairs; `--mode tail` sends only the IPv6 non-first fragment.
    FragSend(FragSendArgs),
    /// Send complete IPv6+UDP datagrams (optionally behind a hop-by-hop or a
    /// destination-options chain) with a computed pseudo-header checksum.
    Raw6Send(Raw6SendArgs),
    /// Send hand-built Ethernet frames carrying an inner IPv4/UDP datagram
    /// behind a QinQ, MPLS or PPPoE encapsulation (AF_PACKET): the encapsulations
    /// the data plane's parser models but the QA initramfs has no kernel module
    /// to originate.
    ForgeSend(ForgeSendArgs),
}

#[derive(Debug, Args)]
pub struct SendArgs {
    /// Destination address.
    #[arg(long, value_name = "IP")]
    pub dst: IpAddr,
    /// Destination UDP port.
    #[arg(long, value_name = "PORT")]
    pub port: u16,
    /// Number of datagrams to send.
    #[arg(long, value_name = "N")]
    pub count: u64,
    /// Payload size in bytes.
    #[arg(long, default_value_t = DEFAULT_SIZE, value_name = "BYTES")]
    pub size: usize,
    /// Datagrams per second.
    #[arg(long, default_value_t = DEFAULT_PPS, value_name = "PPS")]
    pub pps: f64,
    /// IP TOS/DSCP byte, decimal or 0x hex.
    #[arg(long, value_parser = parse_tos, value_name = "0xNN")]
    pub tos: Option<u8>,
    /// Source address; defaults to the wildcard address of the destination family.
    #[arg(long, value_name = "IP")]
    pub bind: Option<IpAddr>,
    /// Pin the sending thread to this guest CPU, so a per-CPU policer sees one
    /// bucket instead of an unmigrated fresh grant on every scheduler hop.
    #[arg(long, value_name = "N")]
    pub cpu: Option<usize>,
}

#[derive(Debug, Args)]
pub struct RawSendArgs {
    /// Destination address (IPv4).
    #[arg(long, value_name = "IP")]
    pub dst: IpAddr,
    /// Source address (IPv4); the address on the hooked interface.
    #[arg(long, value_name = "IP")]
    pub bind: IpAddr,
    /// Destination UDP port.
    #[arg(long, value_name = "PORT")]
    pub port: u16,
    /// Number of datagrams to send.
    #[arg(long, value_name = "N")]
    pub count: u64,
    /// Payload size in bytes.
    #[arg(long, default_value_t = DEFAULT_SIZE, value_name = "BYTES")]
    pub size: usize,
    /// Datagrams per second.
    #[arg(long, default_value_t = DEFAULT_PPS, value_name = "PPS")]
    pub pps: f64,
    /// IPv4 flags byte ORed into the header's flags field (DF=0x40, MF=0x10).
    #[arg(long, default_value_t = 0, value_parser = parse_tos, value_name = "0xNN")]
    pub flags: u8,
}

#[derive(Debug, Args)]
pub struct IcmpSendArgs {
    /// Destination address (IPv4 or IPv6).
    #[arg(long, value_name = "IP")]
    pub dst: IpAddr,
    /// Source address of the destination's family; the address on the hooked
    /// interface.
    #[arg(long, value_name = "IP")]
    pub bind: IpAddr,
    /// ICMP/ICMPv6 type (8 = IPv4 echo request, 128 = IPv6 one, 0/129 the
    /// matching replies).
    #[arg(long, value_name = "TYPE")]
    pub r#type: u8,
    /// ICMP code.
    #[arg(long, default_value_t = 0, value_name = "CODE")]
    pub code: u8,
    /// Number of datagrams to send.
    #[arg(long, value_name = "N")]
    pub count: u64,
    /// Datagrams per second.
    #[arg(long, default_value_t = DEFAULT_PPS, value_name = "PPS")]
    pub pps: f64,
}

#[derive(Debug, Args)]
pub struct IcmpRecvArgs {
    /// Address to bind the raw socket to: an IPv4 address binds an
    /// IPPROTO_ICMP socket, an IPv6 one an IPPROTO_ICMPV6 socket.
    #[arg(long, value_name = "IP")]
    pub bind: IpAddr,
    /// Seconds to keep receiving.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECS, value_name = "SECS")]
    pub timeout: f64,
    /// Exit successfully only when this many ICMP/ICMPv6 datagrams arrive.
    #[arg(long, value_name = "N")]
    pub expect: u64,
    /// Count only this ICMP/ICMPv6 type (129 = IPv6 echo reply, 0 = IPv4
    /// one); every other arriving type is ignored.
    #[arg(long, value_name = "TYPE")]
    pub r#type: Option<u8>,
}

#[derive(Debug, Args)]
pub struct TcpSendArgs {
    /// Destination address (IPv4 or IPv6).
    #[arg(long, value_name = "IP")]
    pub dst: IpAddr,
    /// Source address of the destination's family; the address on the hooked
    /// interface.
    #[arg(long, value_name = "IP")]
    pub bind: IpAddr,
    /// Destination TCP port.
    #[arg(long, value_name = "PORT")]
    pub port: u16,
    /// Number of datagrams to send.
    #[arg(long, value_name = "N")]
    pub count: u64,
    /// Datagrams per second.
    #[arg(long, default_value_t = DEFAULT_PPS, value_name = "PPS")]
    pub pps: f64,
    /// TCP flags mask (SYN=0x02, ACK=0x10, ...).
    #[arg(long, value_parser = parse_tos, value_name = "0xNN")]
    pub flags: u8,
}

#[derive(Debug, Args)]
pub struct FragSendArgs {
    /// Destination address (IPv4 or IPv6).
    #[arg(long, value_name = "IP")]
    pub dst: IpAddr,
    /// Source address (IPv4 or IPv6); the address on the hooked interface.
    #[arg(long, value_name = "IP")]
    pub bind: IpAddr,
    /// Destination UDP port of the reassembled datagram.
    #[arg(long, value_name = "PORT")]
    pub port: u16,
    /// Number of datagrams, each sent as a two-fragment pair.
    #[arg(long, value_name = "N")]
    pub count: u64,
    /// Datagram pairs per second.
    #[arg(long, default_value_t = DEFAULT_PPS, value_name = "PPS")]
    pub pps: f64,
    /// IPv6 only: send the whole pair, or only the non-first fragment.
    #[arg(long, value_enum, default_value_t = FragMode::Pair)]
    pub mode: FragMode,
    /// IPv6 `--mode tail` only: the next-header value the non-first fragment's
    /// Fragment header names (60 = destination options: a header that lives in
    /// the first fragment, so this fragment's protocol cannot be attributed).
    #[arg(long, default_value_t = 17, value_name = "PROTO")]
    pub inner_next: u8,
}

/// Which fragments of each datagram `frag-send` emits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FragMode {
    /// Both fragments of the pair: the datagram reassembles and is delivered.
    Pair,
    /// Only the non-first fragment (IPv6): a tail fragment whose transport
    /// header stays in the first fragment, which is never sent.
    Tail,
}

#[derive(Debug, Args)]
pub struct Raw6SendArgs {
    /// Destination address (IPv6).
    #[arg(long, value_name = "IP")]
    pub dst: IpAddr,
    /// Source address (IPv6); the address on the hooked interface.
    #[arg(long, value_name = "IP")]
    pub bind: IpAddr,
    /// Destination UDP port.
    #[arg(long, value_name = "PORT")]
    pub port: u16,
    /// Number of datagrams to send.
    #[arg(long, value_name = "N")]
    pub count: u64,
    /// Datagrams per second.
    #[arg(long, default_value_t = DEFAULT_PPS, value_name = "PPS")]
    pub pps: f64,
    /// IPv6 flow label (20 bits).
    #[arg(long, default_value_t = 0, value_name = "N")]
    pub flow_label: u32,
    /// Prepend an 8-octet hop-by-hop (PadN) extension header.
    #[arg(long, conflicts_with = "dst_chain")]
    pub ext_hdr: bool,
    /// Frame the UDP header behind this many 8-octet destination-options
    /// headers instead of the hop-by-hop one; five exceed the data plane's
    /// four-header walk budget.
    #[arg(long, value_name = "N")]
    pub dst_chain: Option<usize>,
}

/// The L2 encapsulation a forged frame carries in front of an inner IPv4/UDP
/// datagram. These are exactly the encapsulations `flowspec-ebpf`'s `parse`
/// models and that the QA initramfs has no kernel module to generate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Encap {
    /// 802.1ad outer S-tag plus one 802.1Q inner C-tag (double-tagged / QinQ).
    Qinq,
    /// A single MPLS unicast label with the bottom-of-stack bit set.
    Mpls,
    /// A PPPoE session header (code 0) carrying a 0x0021 (IPv4) PPP payload.
    Pppoe,
}

#[derive(Debug, Args)]
pub struct ForgeSendArgs {
    /// Interface to transmit the frames on (AF_PACKET, L2).
    #[arg(long, value_name = "IFACE")]
    pub iface: String,
    /// Destination address carried in the inner IPv4 header.
    #[arg(long, value_name = "IP")]
    pub dst: Ipv4Addr,
    /// Source address carried in the inner IPv4 header (the hooked interface).
    #[arg(long, value_name = "IP")]
    pub bind: Ipv4Addr,
    /// Destination UDP port carried in the inner datagram.
    #[arg(long, value_name = "PORT")]
    pub port: u16,
    /// Number of frames to send.
    #[arg(long, value_name = "N")]
    pub count: u64,
    /// Inner payload size in bytes.
    #[arg(long, default_value_t = DEFAULT_SIZE, value_name = "BYTES")]
    pub size: usize,
    /// Frames per second.
    #[arg(long, default_value_t = DEFAULT_PPS, value_name = "PPS")]
    pub pps: f64,
    /// Encapsulation to wrap the inner datagram in.
    #[arg(long, value_enum, value_name = "KIND")]
    pub encap: Encap,
    /// Pin the sending thread to this guest CPU, so a per-CPU policer sees one
    /// bucket instead of an unmigrated fresh grant on every scheduler hop.
    #[arg(long, value_name = "N")]
    pub cpu: Option<usize>,
}

#[derive(Debug, Args)]
pub struct RecvArgs {
    /// UDP port to bind.
    #[arg(long, value_name = "PORT")]
    pub port: u16,
    /// Seconds to keep receiving.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECS, value_name = "SECS")]
    pub timeout: f64,
    /// Exit successfully only when exactly this many datagrams arrive.
    #[arg(long, value_name = "N")]
    pub expect: Option<u64>,
    /// Address to bind; defaults to the IPv4 wildcard address.
    #[arg(long, value_name = "IP")]
    pub bind: Option<IpAddr>,
}

/// Parse a TOS/DSCP byte written as decimal (`184`) or hex (`0xb8`).
pub fn parse_tos(text: &str) -> Result<u8, String> {
    let (digits, radix) = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(rest) => (rest, 16),
        None => (text, 10),
    };
    if digits.is_empty() {
        return Err(not_a_tos(text));
    }
    u8::from_str_radix(digits, radix).map_err(|_| not_a_tos(text))
}

fn not_a_tos(text: &str) -> String {
    format!("{text:?} is not a TOS byte: expected 0..=255 or 0x00..=0xff")
}

/// Render a TOS byte the way the scenario driver greps for it.
pub fn tos_text(tos: u8) -> String {
    format!("0x{tos:02x}")
}

/// The TOS byte carried by an ancillary message, when the message is the IPv4
/// IP_TOS or IPv6 IPV6_TCLASS option the receiver asked the kernel for. Linux
/// sends the IPv4 option as one octet and the IPv6 option as an int.
pub fn ancillary_tos(level: i32, kind: i32, data: &[u8]) -> Option<u8> {
    match (level, kind) {
        (libc::IPPROTO_IP, libc::IP_TOS) => data.first().copied(),
        (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => {
            let bytes: [u8; 4] = data.get(..4)?.try_into().ok()?;
            u8::try_from(i32::from_ne_bytes(bytes)).ok()
        }
        _ => None,
    }
}

/// The arriving interface index carried by an IP_PKTINFO (IPv4) or
/// IPV6_PKTINFO (IPv6) ancillary message: both pktinfo structs start with
/// the interface index as a native-endian 32-bit value.
pub fn ancillary_ifindex(level: i32, kind: i32, data: &[u8]) -> Option<u32> {
    match (level, kind) {
        (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
            let bytes: [u8; 4] = data.get(..4)?.try_into().ok()?;
            u32::try_from(i32::from_ne_bytes(bytes)).ok()
        }
        (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
            let bytes: [u8; 4] = data.get(..4)?.try_into().ok()?;
            Some(u32::from_ne_bytes(bytes))
        }
        _ => None,
    }
}

/// The RFC 1071 internet checksum over `header` (an even-length IPv4 header
/// with the checksum field either zeroed or already filled in).
pub fn ipv4_checksum(header: &[u8]) -> u16 {
    checksum_parts(&[header])
}

/// The RFC 1071 internet checksum over concatenated byte slices. An odd
/// final octet is padded with zero, and an odd-length slice continues into
/// the next slice (a transport checksum concatenates the pseudo-header with
/// the segment, so the padding rule spans the concatenation, not each part).
pub fn checksum_parts(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    let mut high = true;
    for byte in parts.iter().copied().flatten() {
        sum += u32::from(*byte) << (if high { 8 } else { 0 });
        high = !high;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The IPv4 pseudo-header of RFC 768/9293 transport checksums: source and
/// destination address, a zero octet, the protocol number and the
/// upper-layer length.
fn ipv4_pseudo_header(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, len: usize) -> [u8; 12] {
    let mut pseudo = [0u8; 12];
    pseudo[..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[9] = protocol;
    pseudo[10..12].copy_from_slice(&(len as u16).to_be_bytes());
    pseudo
}

/// The IPv6 pseudo-header of RFC 8200 §8.1 transport checksums: the source
/// and destination address, the 32-bit upper-layer length and the next-header
/// value that identifies the upper layer (58 for ICMPv6, 6 for TCP, 17 for
/// UDP — never the first extension header a chain starts with).
pub fn ipv6_pseudo_header(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, len: usize) -> [u8; 40] {
    let mut pseudo = [0u8; 40];
    pseudo[..16].copy_from_slice(&src.octets());
    pseudo[16..32].copy_from_slice(&dst.octets());
    pseudo[32..36].copy_from_slice(&(len as u32).to_be_bytes());
    pseudo[39] = next_header;
    pseudo
}

/// Build one raw IPv4+UDP datagram with IPv4 options (sent with IP_HDRINCL):
/// `options` must be a non-empty multiple of four option octets, and the
/// IPv4 checksum is computed over the optioned header so the receiving
/// kernel accepts the packet before the data plane rewrites it. `flags`
/// carries the 3-bit IPv4 flags field (DF=0x40, MF=0x10) and is ORed into
/// the flags octet.
pub fn build_ipv4_udp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    options: &[u8],
    flags: u8,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if options.is_empty() || options.len() % 4 != 0 {
        return Err("options must be a non-empty multiple of 4 octets".into());
    }
    let header_len = 20 + options.len();
    if header_len > 60 {
        return Err("the header exceeds the 60-octet IPv4 limit".into());
    }
    let total_len = header_len + 8 + payload.len();
    if total_len > usize::from(u16::MAX) {
        return Err("the datagram exceeds the 65535-octet IPv4 limit".into());
    }
    let total_len = total_len as u16;
    let mut packet = vec![0u8; usize::from(total_len)];
    packet[0] = 0x40 | (header_len / 4) as u8;
    packet[1] = 0;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    packet[6] |= flags;
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    packet[20..20 + options.len()].copy_from_slice(options);
    let udp = header_len;
    packet[udp..udp + 2].copy_from_slice(&sport.to_be_bytes());
    packet[udp + 2..udp + 4].copy_from_slice(&dport.to_be_bytes());
    packet[udp + 4..udp + 6].copy_from_slice(&(8 + payload.len() as u16).to_be_bytes());
    packet[udp + 6..udp + 8].copy_from_slice(&0u16.to_be_bytes());
    packet[udp + 8..].copy_from_slice(payload);
    let checksum = ipv4_checksum(&packet[..header_len]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    Ok(packet)
}

const ETH_DST_BROADCAST: [u8; 6] = [0xff; 6];
const ETH_SRC_LOCAL: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

/// Build one complete Ethernet frame carrying an inner IPv4/UDP datagram behind
/// `encap`, as the QA VM must forge it: the initramfs ships no 8021q/MPLS/PPPoE
/// modules, so a VLAN stack, an MPLS label and a PPPoE session are built here
/// and sent raw with AF_PACKET. The destination MAC is broadcast (a passed copy
/// is accepted by the peer) and the inner checksums are valid (a passed frame is
/// real traffic).
///
/// The encapsulation offsets match `flowspec-ebpf`'s `parse`:
/// - QinQ: 0x88a8 S-tag + 0x8100 C-tag, inner ethertype 0x0800 (IP at offset 22);
/// - MPLS: 0x8847 + one label whose bottom-of-stack bit is set (IP at 18);
/// - PPPoE: 0x8864 + session header (code 0) + PPP protocol 0x0021 (IP at 22).
pub fn build_encap_ipv4_udp_frame(
    encap: Encap,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let mut ip = build_inner_ipv4_udp(src, dst, sport, dport, payload)?;
    let mut frame = Vec::with_capacity(22 + ip.len());
    frame.extend_from_slice(&ETH_DST_BROADCAST);
    frame.extend_from_slice(&ETH_SRC_LOCAL);
    match encap {
        Encap::Qinq => {
            frame.extend_from_slice(&0x88a8u16.to_be_bytes()); // outer S-tag TPID
            frame.extend_from_slice(&0x0064u16.to_be_bytes()); // outer VID 100
            frame.extend_from_slice(&0x8100u16.to_be_bytes()); // inner C-tag TPID
            frame.extend_from_slice(&0x00c8u16.to_be_bytes()); // inner VID 200
            frame.extend_from_slice(&0x0800u16.to_be_bytes()); // inner ethertype IPv4
        }
        Encap::Mpls => {
            frame.extend_from_slice(&0x8847u16.to_be_bytes());
            // label 16, TC 0, bottom-of-stack 1 (RFC 3032 section 3.1), TTL 64.
            frame.extend_from_slice(&[0x00, 0x01, 0x01, 0x40]);
        }
        Encap::Pppoe => {
            frame.extend_from_slice(&0x8864u16.to_be_bytes());
            frame.push(0x11); // version 1, type 1
            frame.push(0x00); // code SESSION_DATA (RFC 2516 section 4)
            frame.extend_from_slice(&0x0001u16.to_be_bytes()); // session id
            let ppp_len = ip.len() + 2; // PPP protocol field + IP datagram
            let ppp_len = u16::try_from(ppp_len)
                .map_err(|_| "the PPPoE payload exceeds the 65535-octet limit".to_string())?;
            frame.extend_from_slice(&ppp_len.to_be_bytes());
            frame.extend_from_slice(&0x0021u16.to_be_bytes()); // PPP protocol IPv4
        }
    }
    frame.append(&mut ip);
    Ok(frame)
}

/// The inner IPv4/UDP datagram of a forged frame: a plain 20-octet IPv4 header
/// (no options) over a UDP datagram, with both checksums computed so a frame the
/// data plane passes is accepted by the receiving kernel.
fn build_inner_ipv4_udp(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let total_len = 20 + 8 + payload.len();
    let total = u16::try_from(total_len)
        .map_err(|_| "the datagram exceeds the 65535-octet IPv4 limit".to_string())?;
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total.to_be_bytes());
    packet[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    let udp = 20;
    packet[udp..udp + 2].copy_from_slice(&sport.to_be_bytes());
    packet[udp + 2..udp + 4].copy_from_slice(&dport.to_be_bytes());
    packet[udp + 4..udp + 6].copy_from_slice(&(8 + payload.len() as u16).to_be_bytes());
    packet[udp + 6..udp + 8].copy_from_slice(&0u16.to_be_bytes());
    packet[udp + 8..].copy_from_slice(payload);
    let udp_checksum = checksum_parts(&[
        &ipv4_pseudo_header(src, dst, 17, 8 + payload.len()),
        &packet[udp..],
    ]);
    packet[udp + 6..udp + 8].copy_from_slice(&udp_checksum.to_be_bytes());
    let header_checksum = ipv4_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&header_checksum.to_be_bytes());
    Ok(packet)
}

/// Build one raw IPv4+ICMP datagram (sent with IP_HDRINCL): an 8-octet ICMP
/// header (type, code, checksum, identifier, sequence) over `payload`, with
/// the checksum computed per RFC 1071 over the ICMP segment alone (no
/// pseudo-header, RFC 9500/792 ICMP rules).
pub fn build_ipv4_icmp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    icmp_type: u8,
    icmp_code: u8,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let total_len = 20 + 8 + payload.len();
    if total_len > usize::from(u16::MAX) {
        return Err("the datagram exceeds the 65535-octet IPv4 limit".into());
    }
    let total_len = total_len as u16;
    let mut packet = vec![0u8; usize::from(total_len)];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 1;
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    packet[20] = icmp_type;
    packet[21] = icmp_code;
    packet[24..26].copy_from_slice(&ICMP_IDENTIFIER.to_be_bytes());
    packet[26..28].copy_from_slice(&ICMP_SEQUENCE.to_be_bytes());
    packet[28..].copy_from_slice(payload);
    let checksum = checksum_parts(&[&packet[20..]]);
    packet[22..24].copy_from_slice(&checksum.to_be_bytes());
    let header_checksum = ipv4_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&header_checksum.to_be_bytes());
    Ok(packet)
}

/// Build one raw IPv4+TCP datagram (sent with IP_HDRINCL): a 20-octet TCP
/// header carrying `flags` (the 8-bit mask, e.g. 0x02 SYN, 0x10 ACK) over
/// `payload`, with the checksum computed over the IPv4 pseudo-header plus
/// the segment (RFC 9293 §13.1) and fixed sequence/acknowledge constants.
pub fn build_ipv4_tcp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    flags: u8,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let total_len = 20 + 20 + payload.len();
    if total_len > usize::from(u16::MAX) {
        return Err("the datagram exceeds the 65535-octet IPv4 limit".into());
    }
    let total_len = total_len as u16;
    let mut packet = vec![0u8; usize::from(total_len)];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    let tcp = 20;
    packet[tcp..tcp + 2].copy_from_slice(&sport.to_be_bytes());
    packet[tcp + 2..tcp + 4].copy_from_slice(&dport.to_be_bytes());
    packet[tcp + 4..tcp + 8].copy_from_slice(&TCP_SEQUENCE.to_be_bytes());
    packet[tcp + 8..tcp + 12].copy_from_slice(&TCP_ACKNOWLEDGE.to_be_bytes());
    packet[tcp + 12] = 5 << 4;
    packet[tcp + 13] = flags;
    packet[tcp + 14..tcp + 16].copy_from_slice(&TCP_WINDOW.to_be_bytes());
    packet[tcp + 20..].copy_from_slice(payload);
    let checksum = checksum_parts(&[
        &ipv4_pseudo_header(src, dst, 6, 20 + payload.len()),
        &packet[tcp..],
    ]);
    packet[tcp + 16..tcp + 18].copy_from_slice(&checksum.to_be_bytes());
    let header_checksum = ipv4_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&header_checksum.to_be_bytes());
    Ok(packet)
}

/// Build the two IPv4 fragments of one UDP datagram: fragment 1 carries the
/// UDP header plus the first part of `payload` (a multiple of 8 octets, as
/// the fragment offset is expressed in 8-octet units) with the MF flag set,
/// fragment 2 carries the remainder at the matching offset with MF clear.
/// The UDP checksum covers the WHOLE datagram (the reassembled segment), so
/// the receiving kernel validates it only after reassembling the pair.
pub fn build_ipv4_udp_fragments(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    identification: u16,
    payload: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    if payload.len() < 17 {
        return Err("the payload must span a first part and a non-empty remainder".into());
    }
    let first_len = payload.len().div_ceil(2).div_ceil(8) * 8;
    let remainder = payload.len() - first_len;
    if remainder == 0 {
        return Err("the second fragment would be empty".into());
    }
    let udp_len = 8 + payload.len();
    let mut segment = vec![0u8; udp_len];
    segment[..2].copy_from_slice(&sport.to_be_bytes());
    segment[2..4].copy_from_slice(&dport.to_be_bytes());
    segment[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    segment[6..8].copy_from_slice(&0u16.to_be_bytes());
    segment[8..].copy_from_slice(payload);
    let udp_checksum = checksum_parts(&[&ipv4_pseudo_header(src, dst, 17, udp_len), &segment]);
    segment[6..8].copy_from_slice(&udp_checksum.to_be_bytes());

    let mut first = segment.clone();
    first.truncate(8 + first_len);
    let first_total = 20 + first.len();
    let mut first_packet = vec![0u8; first_total];
    first_packet[0] = 0x45;
    first_packet[2..4].copy_from_slice(&(first_total as u16).to_be_bytes());
    first_packet[4..6].copy_from_slice(&identification.to_be_bytes());
    first_packet[6] = 0x20; // MF set, fragment offset 0
    first_packet[8] = 64;
    first_packet[9] = 17;
    first_packet[12..16].copy_from_slice(&src.octets());
    first_packet[16..20].copy_from_slice(&dst.octets());
    first_packet[20..].copy_from_slice(&first);
    let checksum = ipv4_checksum(&first_packet[..20]);
    first_packet[10..12].copy_from_slice(&checksum.to_be_bytes());

    let rest = &payload[first_len..];
    let second_total = 20 + rest.len();
    let mut second_packet = vec![0u8; second_total];
    second_packet[0] = 0x45;
    second_packet[2..4].copy_from_slice(&(second_total as u16).to_be_bytes());
    second_packet[4..6].copy_from_slice(&identification.to_be_bytes());
    // The fragment offset counts from the start of the DATAGRAM DATA, so
    // the second fragment resumes after the UDP header AND the first part
    // of the payload: an offset of first_len/8 would overlap the first
    // fragment's payload and the kernel would discard the pair.
    let offset_units = ((8 + first_len) / 8) as u16;
    second_packet[6..8].copy_from_slice(&offset_units.to_be_bytes());
    second_packet[8] = 64;
    second_packet[9] = 17;
    second_packet[12..16].copy_from_slice(&src.octets());
    second_packet[16..20].copy_from_slice(&dst.octets());
    second_packet[20..].copy_from_slice(rest);
    let checksum = ipv4_checksum(&second_packet[..20]);
    second_packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    Ok((first_packet, second_packet))
}

/// Build one complete IPv6+UDP datagram (sent with IPV6_HDRINCL): version 6,
/// zero traffic class, `flow_label` (20 bits), next header 17, hop limit 64,
/// and a UDP checksum computed over the IPv6 pseudo-header (RFC 8200 §8.1:
/// the kernel does not fix it under HDRINCL).
pub fn build_ipv6_udp_packet(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    flow_label: u32,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    build_ipv6_udp_segment(src, dst, sport, dport, flow_label, false, payload)
}

/// Like [`build_ipv6_udp_packet`], but with next header 0 (hop-by-hop)
/// followed by the 8-octet PadN hop-by-hop header before the UDP header; the
/// UDP checksum still uses next header 17 (RFC 8200 §8.1: the pseudo-header
/// next header identifies the upper layer, not the preceding extension).
pub fn build_ipv6_udp_packet_ext(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    flow_label: u32,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    build_ipv6_udp_segment(src, dst, sport, dport, flow_label, true, payload)
}

/// An IPv6 UDP datagram behind `chain` 8-octet destination-options headers,
/// each naming the next one and the last naming UDP. Five of them exceed the
/// data plane's four-header walk budget, which is the shape a protocol-scoped
/// rule cannot attribute (the documented boundary: the type-3 component is
/// not enforced, RFC 8956 §7).
pub fn build_ipv6_udp_packet_chain(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    chain: usize,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if chain == 0 || chain > 16 {
        return Err(format!(
            "the destination-options chain must hold 1..=16 headers, got {chain}"
        ));
    }
    let segment = ipv6_udp_datagram(src, dst, sport, dport, payload);
    let ext_len = chain * DST_OPTS_PADN.len();
    let total_len = 40 + ext_len + segment.len();
    if total_len > usize::from(u16::MAX) {
        return Err("the datagram exceeds the 65535-octet IPv6 limit".into());
    }
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&((ext_len + segment.len()) as u16).to_be_bytes());
    packet[6] = DST_OPTS_PADN[0];
    packet[7] = 64;
    packet[8..24].copy_from_slice(&src.octets());
    packet[24..40].copy_from_slice(&dst.octets());
    for index in 0..chain {
        let at = 40 + index * DST_OPTS_PADN.len();
        packet[at..at + DST_OPTS_PADN.len()].copy_from_slice(&DST_OPTS_PADN);
        // Every header but the last names the next destination-options
        // header; the last one names the UDP header behind the chain.
        packet[at] = if index + 1 == chain { 17 } else { 60 };
    }
    packet[40 + ext_len..].copy_from_slice(&segment);
    Ok(packet)
}

/// The two IPv6 fragments of one UDP datagram: the first carries the Fragment
/// header with offset 0 and the more-fragments bit, plus the whole UDP header
/// and the first part of the payload; the second carries the remainder at its
/// 8-octet-unit offset. RFC 8200 §4.5 keeps the Fragment header identical in
/// every fragment, which is exactly what makes a non-first fragment's protocol
/// attributable on the data plane.
pub fn build_ipv6_udp_fragments(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    identification: u32,
    payload: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    if payload.len() < 17 {
        return Err("the payload must span a first part and a non-empty remainder".into());
    }
    let first_len = payload.len().div_ceil(2).div_ceil(8) * 8;
    if payload.len() - first_len == 0 {
        return Err("the second fragment would be empty".into());
    }
    let segment = ipv6_udp_datagram(src, dst, sport, dport, payload);
    // The offset counts from the start of the fragmentable part, so the first
    // fragment's data length (UDP header included) always divides by 8.
    let first_data = 8 + first_len;
    let (head, tail) = segment.split_at(first_data);
    let first = ipv6_fragment(src, dst, 17, identification, 0, true, head);
    let second = ipv6_fragment(
        src,
        dst,
        17,
        identification,
        (first_data / 8) as u16,
        false,
        tail,
    );
    Ok((first, second))
}

/// One non-first IPv6 fragment whose Fragment header names `inner_next` and
/// whose body is opaque filler: offset [`TAIL_FRAGMENT_OFFSET_UNITS`], the
/// more-fragments bit clear, and the first fragment of the datagram never
/// sent. `inner_next` 60 (destination options) is the shape whose protocol no
/// fragment can attribute: the header it names lives in the first fragment
/// alone.
pub fn build_ipv6_tail_fragment(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    inner_next: u8,
    identification: u32,
    body: &[u8],
) -> Vec<u8> {
    ipv6_fragment(
        src,
        dst,
        inner_next,
        identification,
        TAIL_FRAGMENT_OFFSET_UNITS,
        false,
        body,
    )
}

/// The UDP datagram `src` → `dst` with the IPv6 pseudo-header checksum the
/// receiving kernel validates after reassembly (RFC 8200 §8.1: the
/// pseudo-header next header is the upper-layer value, 17).
fn ipv6_udp_datagram(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut segment = vec![0u8; udp_len];
    segment[..2].copy_from_slice(&sport.to_be_bytes());
    segment[2..4].copy_from_slice(&dport.to_be_bytes());
    segment[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    segment[8..].copy_from_slice(payload);
    let checksum = checksum_parts(&[&ipv6_pseudo_header(src, dst, 17, udp_len), &segment]);
    segment[6..8].copy_from_slice(&checksum.to_be_bytes());
    segment
}

/// One IPv6 fragment: the 40-octet header naming the Fragment header (44), the
/// 8-octet Fragment header (RFC 8200 §4.5: next header, reserved, offset and
/// more-fragments, identification) and `data`.
fn ipv6_fragment(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    inner_next: u8,
    identification: u32,
    offset_units: u16,
    more: bool,
    data: &[u8],
) -> Vec<u8> {
    let mut packet = vec![0u8; 40 + 8 + data.len()];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    packet[6] = 44;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&src.octets());
    packet[24..40].copy_from_slice(&dst.octets());
    packet[40] = inner_next;
    // packet[41] is the reserved octet and stays zero.
    let offset_and_more = (offset_units << 3) | u16::from(more);
    packet[42..44].copy_from_slice(&offset_and_more.to_be_bytes());
    packet[44..48].copy_from_slice(&identification.to_be_bytes());
    packet[48..].copy_from_slice(data);
    packet
}

fn build_ipv6_udp_segment(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    flow_label: u32,
    ext_hdr: bool,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if flow_label > FLOW_LABEL_MAX {
        return Err(format!(
            "the flow label must fit the 20-bit IPv6 field, got {flow_label:#x}"
        ));
    }
    let ext_len = if ext_hdr { HOP_BY_HOP_PADN.len() } else { 0 };
    let upper_len = 8 + payload.len();
    let total_len = 40 + ext_len + upper_len;
    if total_len > usize::from(u16::MAX) {
        return Err("the datagram exceeds the 65535-octet IPv6 limit".into());
    }
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x60;
    packet[1..4].copy_from_slice(&[
        (flow_label >> 16) as u8,
        (flow_label >> 8) as u8,
        flow_label as u8,
    ]);
    packet[4..6].copy_from_slice(&((total_len - 40) as u16).to_be_bytes());
    packet[6] = if ext_hdr { 0 } else { 17 };
    packet[7] = 64;
    packet[8..24].copy_from_slice(&src.octets());
    packet[24..40].copy_from_slice(&dst.octets());
    if ext_hdr {
        packet[40..48].copy_from_slice(&HOP_BY_HOP_PADN);
    }
    let udp = 40 + ext_len;
    packet[udp..udp + 2].copy_from_slice(&sport.to_be_bytes());
    packet[udp + 2..udp + 4].copy_from_slice(&dport.to_be_bytes());
    packet[udp + 4..udp + 6].copy_from_slice(&(upper_len as u16).to_be_bytes());
    packet[udp + 6..udp + 8].copy_from_slice(&0u16.to_be_bytes());
    packet[udp + 8..].copy_from_slice(payload);
    let checksum = checksum_parts(&[&ipv6_pseudo_header(src, dst, 17, upper_len), &packet[udp..]]);
    packet[udp + 6..udp + 8].copy_from_slice(&checksum.to_be_bytes());
    Ok(packet)
}

/// Build one raw IPv6+ICMPv6 datagram (sent with IPV6_HDRINCL): a 40-octet
/// IPv6 header naming 58, then the ICMPv6 header (type, code, checksum,
/// identifier, sequence) over `payload`. Unlike ICMPv4 (RFC 792), the ICMPv6
/// checksum covers the IPv6 pseudo-header (RFC 4443 §2.3), so a checksum valid
/// over the message alone is one the receiving kernel drops.
pub fn build_ipv6_icmp_packet(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    icmp_type: u8,
    icmp_code: u8,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let upper_len = 8 + payload.len();
    if upper_len > usize::from(u16::MAX) {
        return Err("the datagram exceeds the 65535-octet IPv6 payload limit".into());
    }
    let mut packet = vec![0u8; 40 + upper_len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(upper_len as u16).to_be_bytes());
    packet[6] = 58;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&src.octets());
    packet[24..40].copy_from_slice(&dst.octets());
    let icmp = 40;
    packet[icmp] = icmp_type;
    packet[icmp + 1] = icmp_code;
    packet[icmp + 4..icmp + 6].copy_from_slice(&ICMP_IDENTIFIER.to_be_bytes());
    packet[icmp + 6..icmp + 8].copy_from_slice(&ICMP_SEQUENCE.to_be_bytes());
    packet[icmp + 8..].copy_from_slice(payload);
    // The checksum is written after the message is complete: the pseudo-header
    // carries the message length, which the payload decides.
    let checksum = checksum_parts(&[
        &ipv6_pseudo_header(src, dst, 58, upper_len),
        &packet[icmp..],
    ]);
    packet[icmp + 2..icmp + 4].copy_from_slice(&checksum.to_be_bytes());
    Ok(packet)
}

/// Build one raw IPv6+TCP datagram (sent with IPV6_HDRINCL): a 20-octet TCP
/// header carrying `flags` (the 8-bit mask, e.g. 0x02 SYN, 0x10 ACK) over
/// `payload`, with the checksum computed over the IPv6 pseudo-header plus the
/// segment (RFC 8200 §8.1, next header 6).
pub fn build_ipv6_tcp_packet(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    flags: u8,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let upper_len = 20 + payload.len();
    if upper_len > usize::from(u16::MAX) {
        return Err("the datagram exceeds the 65535-octet IPv6 payload limit".into());
    }
    let mut packet = vec![0u8; 40 + upper_len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&(upper_len as u16).to_be_bytes());
    packet[6] = 6;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&src.octets());
    packet[24..40].copy_from_slice(&dst.octets());
    let tcp = 40;
    packet[tcp..tcp + 2].copy_from_slice(&sport.to_be_bytes());
    packet[tcp + 2..tcp + 4].copy_from_slice(&dport.to_be_bytes());
    packet[tcp + 4..tcp + 8].copy_from_slice(&TCP_SEQUENCE.to_be_bytes());
    packet[tcp + 8..tcp + 12].copy_from_slice(&TCP_ACKNOWLEDGE.to_be_bytes());
    packet[tcp + 12] = 5 << 4;
    packet[tcp + 13] = flags;
    packet[tcp + 14..tcp + 16].copy_from_slice(&TCP_WINDOW.to_be_bytes());
    packet[tcp + 20..].copy_from_slice(payload);
    let checksum = checksum_parts(&[&ipv6_pseudo_header(src, dst, 6, upper_len), &packet[tcp..]]);
    packet[tcp + 16..tcp + 18].copy_from_slice(&checksum.to_be_bytes());
    Ok(packet)
}

/// The ICMP type byte carried after an IPv4 header, when `packet` is a raw
/// IPv4+ICMP datagram as a kernel delivers it to an IPPROTO_ICMP socket.
pub fn icmp_type_after_ipv4(packet: &[u8]) -> Option<u8> {
    if packet.len() < 21 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || packet[9] != 1 || packet.len() <= ihl {
        return None;
    }
    Some(packet[ihl])
}

/// The ICMPv6 type carried by a datagram as the kernel delivers it to an
/// IPPROTO_ICMPV6 raw socket. Linux hands the ICMPv6 message up without the
/// IPv6 header (unlike the IPv4 socket, whose datagrams start with the IPv4
/// header), so the type is the first octet; a datagram that does start with an
/// IPv6 header naming ICMPv6 resolves the type behind that header instead, and
/// an IPv6 datagram of any other next header yields nothing.
pub fn icmp_type_after_ipv6(packet: &[u8]) -> Option<u8> {
    if packet.first()? >> 4 == 6 {
        if packet.len() < 41 || packet[6] != 58 {
            return None;
        }
        return Some(packet[40]);
    }
    Some(packet[0])
}

/// The pacing interval for a datagrams-per-second rate.
pub fn packet_interval(pps: f64) -> Result<Duration, String> {
    if !(pps.is_finite() && pps > 0.0) {
        return Err(format!("--pps must be a positive number, got {pps}"));
    }
    Ok(Duration::from_secs_f64(1.0 / pps))
}

/// A receive run passes only when it saw exactly the expected count.
pub fn verdict(count: u64, expect: Option<u64>) -> bool {
    expect.is_none_or(|want| count == want)
}

/// The receiver can stop early once it has all the datagrams it expects; an
/// expectation of zero only completes by reaching the timeout.
pub fn reached_expect(count: u64, expect: Option<u64>) -> bool {
    expect.is_some_and(|want| want > 0 && count >= want)
}

#[cfg(test)]
mod tests {
    use super::{
        ancillary_tos, build_encap_ipv4_udp_frame, build_ipv4_icmp_packet, build_ipv4_tcp_packet,
        build_ipv4_udp_fragments, build_ipv4_udp_packet, build_ipv6_icmp_packet,
        build_ipv6_tail_fragment, build_ipv6_tcp_packet, build_ipv6_udp_fragments,
        build_ipv6_udp_packet, build_ipv6_udp_packet_chain, build_ipv6_udp_packet_ext,
        checksum_parts, icmp_type_after_ipv4, icmp_type_after_ipv6, ipv4_checksum,
        ipv6_pseudo_header, packet_interval, parse_tos, reached_expect, tos_text, verdict, Cli,
        Command, Encap, DST_OPTS_PADN, ICMP_IDENTIFIER, ICMP_SEQUENCE, RAW_NOP_OPTIONS,
        RAW_SOURCE_PORT, TAIL_FRAGMENT_OFFSET_UNITS, TCP_ACKNOWLEDGE, TCP_SEQUENCE,
    };
    use clap::Parser;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    #[test]
    fn tos_parses_decimal_and_hex_and_rejects_out_of_range() {
        assert_eq!(parse_tos("184"), Ok(184));
        assert_eq!(parse_tos("0xb8"), Ok(184));
        assert_eq!(parse_tos("0XB8"), Ok(184));
        assert_eq!(parse_tos("255"), Ok(255));
        assert_eq!(parse_tos("0"), Ok(0));
        for bad in ["256", "0x100", "", "0x", "zz", "-1"] {
            assert!(parse_tos(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn tos_text_is_a_two_digit_hex_byte() {
        assert_eq!(tos_text(0xb8), "0xb8");
        assert_eq!(tos_text(0), "0x00");
        assert_eq!(tos_text(0x2e), "0x2e");
    }

    #[test]
    fn only_tos_ancillary_messages_yield_a_byte() {
        assert_eq!(
            ancillary_tos(libc::IPPROTO_IP, libc::IP_TOS, &[184]),
            Some(184)
        );
        assert_eq!(
            ancillary_tos(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, &46i32.to_ne_bytes()),
            Some(46)
        );
        assert_eq!(ancillary_tos(libc::IPPROTO_IP, libc::IP_TTL, &[64]), None);
        assert_eq!(
            ancillary_tos(libc::SOL_SOCKET, libc::SO_TIMESTAMP, &[]),
            None
        );
        assert_eq!(ancillary_tos(libc::IPPROTO_IP, libc::IP_TOS, &[]), None);
        assert_eq!(
            ancillary_tos(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, &[46, 0]),
            None
        );
        assert_eq!(
            ancillary_tos(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, &300i32.to_ne_bytes()),
            None
        );
    }

    #[test]
    fn interval_is_one_over_pps() {
        assert_eq!(packet_interval(100.0), Ok(Duration::from_millis(10)));
        assert_eq!(packet_interval(1000.0), Ok(Duration::from_millis(1)));
        for bad in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert!(packet_interval(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn verdict_requires_the_exact_expected_count() {
        assert!(verdict(0, Some(0)));
        assert!(verdict(50, Some(50)));
        assert!(!verdict(49, Some(50)));
        assert!(!verdict(1, Some(0)));
        assert!(verdict(7, None));
    }

    #[test]
    fn receive_stops_once_the_expectation_is_reached() {
        assert!(!reached_expect(0, None));
        assert!(!reached_expect(0, Some(0)));
        assert!(!reached_expect(49, Some(50)));
        assert!(reached_expect(50, Some(50)));
        assert!(reached_expect(51, Some(50)));
    }

    #[test]
    fn send_defaults_match_the_harness_contract() {
        let cli = Cli::try_parse_from([
            "flowspec-qa",
            "send",
            "--dst",
            "192.168.100.2",
            "--port",
            "9999",
            "--count",
            "50",
        ])
        .expect("the send arguments parse");
        match cli.command {
            Command::Send(args) => {
                assert_eq!(args.size, 64);
                assert_eq!(args.pps, 100.0);
                assert_eq!(args.tos, None);
                assert_eq!(args.bind, None);
            }
            Command::Recv(_)
            | Command::RawSend(_)
            | Command::IcmpSend(_)
            | Command::IcmpRecv(_)
            | Command::TcpSend(_)
            | Command::FragSend(_)
            | Command::Raw6Send(_)
            | Command::ForgeSend(_) => panic!("expected the send subcommand"),
        }
    }

    #[test]
    fn recv_accepts_a_tos_byte_and_an_expectation() {
        let cli = Cli::try_parse_from([
            "flowspec-qa",
            "send",
            "--dst",
            "::1",
            "--port",
            "9999",
            "--count",
            "1",
            "--tos",
            "0xb8",
        ])
        .expect("the send arguments parse");
        match cli.command {
            Command::Send(args) => assert_eq!(args.tos, Some(0xb8)),
            Command::Recv(_)
            | Command::RawSend(_)
            | Command::IcmpSend(_)
            | Command::IcmpRecv(_)
            | Command::TcpSend(_)
            | Command::FragSend(_)
            | Command::Raw6Send(_)
            | Command::ForgeSend(_) => panic!("expected the send subcommand"),
        }
    }

    #[test]
    fn raw_send_arguments_carry_the_optioned_header_contract() {
        let cli = Cli::try_parse_from([
            "flowspec-qa",
            "raw-send",
            "--dst",
            "192.168.100.2",
            "--bind",
            "192.168.100.1",
            "--port",
            "7100",
            "--count",
            "10",
            "--pps",
            "50",
        ])
        .expect("the raw-send arguments parse");
        match cli.command {
            Command::RawSend(args) => {
                assert_eq!(args.size, 64);
                assert_eq!(args.pps, 50.0);
                assert_eq!(args.count, 10);
                assert_eq!(args.flags, 0);
            }
            _ => panic!("expected the raw-send subcommand"),
        }
    }

    #[test]
    fn new_sender_arguments_parse_with_their_contract() {
        let cli = Cli::try_parse_from([
            "flowspec-qa",
            "icmp-send",
            "--dst",
            "192.168.100.2",
            "--bind",
            "192.168.100.1",
            "--type",
            "8",
            "--code",
            "0",
            "--count",
            "10",
            "--pps",
            "50",
        ])
        .expect("the icmp-send arguments parse");
        match cli.command {
            Command::IcmpSend(args) => {
                assert_eq!(args.r#type, 8);
                assert_eq!(args.code, 0);
                assert_eq!(args.count, 10);
            }
            _ => panic!("expected the icmp-send subcommand"),
        }

        let cli = Cli::try_parse_from([
            "flowspec-qa",
            "icmp-recv",
            "--bind",
            "192.168.100.1",
            "--timeout",
            "3",
            "--expect",
            "10",
        ])
        .expect("the icmp-recv arguments parse");
        match cli.command {
            Command::IcmpRecv(args) => {
                assert_eq!(args.expect, 10);
                assert_eq!(args.timeout, 3.0);
            }
            _ => panic!("expected the icmp-recv subcommand"),
        }

        let cli = Cli::try_parse_from([
            "flowspec-qa",
            "tcp-send",
            "--dst",
            "192.168.100.2",
            "--bind",
            "192.168.100.1",
            "--port",
            "7320",
            "--count",
            "20",
            "--flags",
            "0x02",
        ])
        .expect("the tcp-send arguments parse");
        match cli.command {
            Command::TcpSend(args) => {
                assert_eq!(args.flags, 0x02);
                assert_eq!(args.port, 7320);
            }
            _ => panic!("expected the tcp-send subcommand"),
        }

        let cli = Cli::try_parse_from([
            "flowspec-qa",
            "frag-send",
            "--dst",
            "192.168.100.2",
            "--bind",
            "192.168.100.1",
            "--port",
            "7330",
            "--count",
            "10",
        ])
        .expect("the frag-send arguments parse");
        match cli.command {
            Command::FragSend(args) => assert_eq!(args.count, 10),
            _ => panic!("expected the frag-send subcommand"),
        }

        let cli = Cli::try_parse_from([
            "flowspec-qa",
            "raw6-send",
            "--dst",
            "fd00:100::2",
            "--bind",
            "fd00:100::1",
            "--port",
            "7344",
            "--count",
            "20",
            "--flow-label",
            "12345",
            "--ext-hdr",
        ])
        .expect("the raw6-send arguments parse");
        match cli.command {
            Command::Raw6Send(args) => {
                assert_eq!(args.flow_label, 12345);
                assert!(args.ext_hdr);
            }
            _ => panic!("expected the raw6-send subcommand"),
        }

        // Without the flags the raw-send contract stays untouched.
        let cli = Cli::try_parse_from([
            "flowspec-qa",
            "raw-send",
            "--dst",
            "192.168.100.2",
            "--bind",
            "192.168.100.1",
            "--port",
            "7100",
            "--count",
            "1",
            "--flags",
            "0x40",
        ])
        .expect("the raw-send arguments parse");
        match cli.command {
            Command::RawSend(args) => assert_eq!(args.flags, 0x40),
            _ => panic!("expected the raw-send subcommand"),
        }
    }

    // RFC 1071 §3: the example header with a zeroed checksum field sums to
    // 0xb861.
    #[test]
    fn ipv4_checksum_matches_the_rfc_1071_example() {
        let header = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(ipv4_checksum(&header), 0xb861);
        let mut filled = header;
        filled[10..12].copy_from_slice(&0xb861u16.to_be_bytes());
        let mut sum = 0u32;
        for i in (0..filled.len()).step_by(2) {
            sum += u32::from(u16::from_be_bytes([filled[i], filled[i + 1]]));
        }
        sum = (sum & 0xffff) + (sum >> 16);
        sum = (sum & 0xffff) + (sum >> 16);
        assert_eq!(sum, 0xffff, "a filled-in header must verify to all ones");
    }

    #[test]
    fn raw_packet_carries_an_ihl6_header_with_a_valid_checksum() {
        let src = "192.168.100.1".parse().unwrap();
        let dst = "192.168.100.2".parse().unwrap();
        let packet = build_ipv4_udp_packet(
            src,
            dst,
            RAW_SOURCE_PORT,
            7100,
            &RAW_NOP_OPTIONS,
            0,
            &[0x5a; 16],
        )
        .expect("the packet builds");
        assert_eq!(packet[0], 0x46, "version 4, IHL 6");
        assert_eq!(packet[9], 17, "protocol UDP");
        assert_eq!(&packet[20..24], &[0x01, 0x01, 0x01, 0x01], "NOP options");
        assert_eq!(u16::from_be_bytes([packet[2], packet[3]]), 24 + 8 + 16);
        let checksum = u16::from_be_bytes([packet[10], packet[11]]);
        let mut verify = packet.clone();
        verify[10..12].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(ipv4_checksum(&verify[..24]), checksum);
        assert_eq!(ipv4_checksum(&packet[..24]) as u32, 0);
        assert_eq!(packet.len(), 24 + 8 + 16);
        assert_eq!(u16::from_be_bytes([packet[24], packet[25]]), 65000);
        assert_eq!(u16::from_be_bytes([packet[26], packet[27]]), 7100);
        assert_eq!(u16::from_be_bytes([packet[28], packet[29]]), 8 + 16);
    }

    #[test]
    fn raw_packet_build_rejects_bad_option_shapes() {
        let src = "192.168.100.1".parse().unwrap();
        let dst = "192.168.100.2".parse().unwrap();
        assert!(build_ipv4_udp_packet(src, dst, 1, 2, &[], 0, &[0]).is_err());
        assert!(build_ipv4_udp_packet(src, dst, 1, 2, &[0x01, 0x01], 0, &[0]).is_err());
        let big_options = [0x01u8; 44];
        assert!(build_ipv4_udp_packet(src, dst, 1, 2, &big_options, 0, &[0]).is_err());
    }

    #[test]
    fn checksum_parts_folds_across_odd_length_parts() {
        // An odd-length slice continues into the next one: [ab][c] == [abc].
        assert_eq!(
            checksum_parts(&[&[0xab], &[0xc0]]),
            checksum_parts(&[&[0xab, 0xc0]])
        );
        // An odd final octet is zero-padded: [ab][c] == [ab][c0].
        assert_eq!(
            checksum_parts(&[&[0xab], &[0xc0]]),
            checksum_parts(&[&[0xab, 0xc0, 0x00]])
        );
        // The helper agrees with the single-slice RFC 1071 example.
        let header = [
            0x45u8, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        let (left, right) = header.split_at(9);
        assert_eq!(checksum_parts(&[left, right]), 0xb861);
    }

    #[test]
    fn raw_packet_flags_or_into_the_ipv4_flags_field() {
        let src = "192.168.100.1".parse().unwrap();
        let dst = "192.168.100.2".parse().unwrap();
        let plain = build_ipv4_udp_packet(src, dst, 1, 2, &RAW_NOP_OPTIONS, 0, &[0]).unwrap();
        assert_eq!(plain[6], 0, "default sends no IPv4 flags");
        let df = build_ipv4_udp_packet(src, dst, 1, 2, &RAW_NOP_OPTIONS, 0x40, &[0]).unwrap();
        assert_eq!(df[6], 0x40, "DF lands in the flags octet");
        let mf = build_ipv4_udp_packet(src, dst, 1, 2, &RAW_NOP_OPTIONS, 0x10, &[0]).unwrap();
        assert_eq!(mf[6], 0x10, "MF lands in the flags octet");
        // The flags are part of the header the checksum covers.
        assert_eq!(ipv4_checksum(&df[..24]) as u32, 0);
    }

    #[test]
    fn icmp_packet_carries_type_code_and_an_rfc1071_checksum() {
        let src = "192.168.100.1".parse().unwrap();
        let dst = "192.168.100.2".parse().unwrap();
        let packet =
            build_ipv4_icmp_packet(src, dst, 8, 0, &[0x5a; 12]).expect("the packet builds");
        assert_eq!(packet[0], 0x45, "version 4, IHL 5");
        assert_eq!(packet[9], 1, "protocol ICMP");
        assert_eq!(u16::from_be_bytes([packet[2], packet[3]]), 20 + 8 + 12);
        assert_eq!(packet[20], 8, "ICMP type");
        assert_eq!(packet[21], 0, "ICMP code");
        assert_eq!(
            u16::from_be_bytes([packet[24], packet[25]]),
            ICMP_IDENTIFIER
        );
        assert_eq!(u16::from_be_bytes([packet[26], packet[27]]), ICMP_SEQUENCE);
        // The ICMP checksum verifies over the segment alone, with no
        // pseudo-header.
        assert_eq!(ipv4_checksum(&packet[20..]) as u32, 0);
        assert_eq!(ipv4_checksum(&packet[..20]) as u32, 0);
        // A changed type byte changes the checksum.
        let other = build_ipv4_icmp_packet(src, dst, 0, 0, &[0x5a; 12]).unwrap();
        assert_ne!(packet[22..24], other[22..24]);
    }

    #[test]
    fn icmp_type_after_ipv4_extracts_the_type_byte() {
        let src = "192.168.100.1".parse().unwrap();
        let dst = "192.168.100.2".parse().unwrap();
        let packet = build_ipv4_icmp_packet(src, dst, 8, 0, &[0x5a; 12]).unwrap();
        assert_eq!(icmp_type_after_ipv4(&packet), Some(8));
        let reply = build_ipv4_icmp_packet(dst, src, 0, 0, &[0x5a; 12]).unwrap();
        assert_eq!(icmp_type_after_ipv4(&reply), Some(0));
        // Non-ICMP and truncated datagrams yield nothing.
        let udp = build_ipv4_udp_packet(src, dst, 1, 2, &RAW_NOP_OPTIONS, 0, &[0]).unwrap();
        assert_eq!(icmp_type_after_ipv4(&udp), None);
        assert_eq!(icmp_type_after_ipv4(&packet[..8]), None);
        assert_eq!(icmp_type_after_ipv4(&[]), None);
    }

    // An independent pseudo-header checksum recomputation (RFC 9293 §13.1),
    // written out here so a bug in checksum_parts cannot verify itself.
    fn reference_transport_checksum(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        protocol: u8,
        segment: &[u8],
    ) -> u16 {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&src.octets());
        bytes.extend_from_slice(&dst.octets());
        bytes.extend_from_slice(&[0, protocol]);
        bytes.extend_from_slice(&(segment.len() as u16).to_be_bytes());
        bytes.extend_from_slice(segment);
        let mut sum = 0u32;
        let mut i = 0;
        while i + 1 < bytes.len() {
            sum += u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
            i += 2;
        }
        if bytes.len() % 2 == 1 {
            sum += u32::from(bytes[bytes.len() - 1]) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn tcp_packet_verifies_its_pseudo_header_checksum() {
        let src = "192.168.100.1".parse().unwrap();
        let dst = "192.168.100.2".parse().unwrap();
        let packet = build_ipv4_tcp_packet(src, dst, RAW_SOURCE_PORT, 7320, 0x02, &[0x5a; 8])
            .expect("the packet builds");
        assert_eq!(packet[0], 0x45, "version 4, IHL 5");
        assert_eq!(packet[9], 6, "protocol TCP");
        assert_eq!(u16::from_be_bytes([packet[2], packet[3]]), 20 + 20 + 8);
        assert_eq!(packet[20 + 12] >> 4, 5, "TCP data offset 5 words");
        assert_eq!(packet[20 + 13], 0x02, "TCP flags mask");
        assert_eq!(
            u16::from_be_bytes([packet[20], packet[21]]),
            RAW_SOURCE_PORT
        );
        assert_eq!(u16::from_be_bytes([packet[22], packet[23]]), 7320);
        assert_eq!(
            u32::from_be_bytes([packet[24], packet[25], packet[26], packet[27]]),
            TCP_SEQUENCE
        );
        assert_eq!(
            u32::from_be_bytes([packet[28], packet[29], packet[30], packet[31]]),
            TCP_ACKNOWLEDGE
        );
        // Verify the checksum with the independent reference over the
        // segment with its checksum field zeroed.
        let stored = u16::from_be_bytes([packet[20 + 16], packet[20 + 17]]);
        let mut segment = packet[20..].to_vec();
        segment[16..18].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(reference_transport_checksum(src, dst, 6, &segment), stored);
        // An odd-length payload exercises the zero-padding path.
        let odd = build_ipv4_tcp_packet(src, dst, 1, 2, 0x10, &[0x5a; 5]).unwrap();
        let stored = u16::from_be_bytes([odd[20 + 16], odd[20 + 17]]);
        let mut segment = odd[20..].to_vec();
        segment[16..18].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(reference_transport_checksum(src, dst, 6, &segment), stored);
        assert_eq!(ipv4_checksum(&odd[..20]) as u32, 0);
    }

    #[test]
    fn udp_fragments_reassemble_into_one_valid_datagram() {
        let src = "192.168.100.1".parse().unwrap();
        let dst = "192.168.100.2".parse().unwrap();
        let (first, second) =
            build_ipv4_udp_fragments(src, dst, RAW_SOURCE_PORT, 7330, 0x1234, &[0x5a; 32])
                .expect("the fragments build");
        // Fragment 1: MF set, offset 0, the UDP header plus the first part.
        assert_eq!(first[0], 0x45);
        assert_eq!(first[6], 0x20, "MF set");
        assert_eq!(first[7], 0, "offset 0");
        assert_eq!(
            u16::from_be_bytes([first[4], first[5]]),
            0x1234,
            "identification"
        );
        assert_eq!(u16::from_be_bytes([first[2], first[3]]), 20 + 8 + 16);
        assert_eq!(ipv4_checksum(&first[..20]) as u32, 0);
        // Fragment 2: MF clear, offset (8 UDP header + 16 payload)/8 = 3
        // eight-octet units — the offset counts from the start of the
        // datagram data, which includes the UDP header the first fragment
        // carried. No UDP header on the tail fragment.
        assert_eq!(second[6], 0x00, "MF clear");
        assert_eq!(second[7], 3, "offset 3 eight-octet units");
        assert_eq!(
            u16::from_be_bytes([second[4], second[5]]),
            0x1234,
            "identification"
        );
        assert_eq!(u16::from_be_bytes([second[2], second[3]]), 20 + 16);
        assert_eq!(ipv4_checksum(&second[..20]) as u32, 0);
        // The reassembled segment must carry a checksum valid over the WHOLE
        // datagram (the kernel validates it only after reassembly).
        let mut segment = first[20..].to_vec();
        segment.extend_from_slice(&second[20..]);
        assert_eq!(segment.len(), 8 + 32);
        let stored = u16::from_be_bytes([segment[6], segment[7]]);
        segment[6..8].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(reference_transport_checksum(src, dst, 17, &segment), stored);
        // The UDP header advertises the whole datagram length.
        assert_eq!(u16::from_be_bytes([first[20 + 4], first[20 + 5]]), 8 + 32);
    }

    #[test]
    fn fragment_builder_rejects_undersized_payloads() {
        let src = "192.168.100.1".parse().unwrap();
        let dst = "192.168.100.2".parse().unwrap();
        assert!(build_ipv4_udp_fragments(src, dst, 1, 2, 1, &[0x5a; 8]).is_err());
        assert!(build_ipv4_udp_fragments(src, dst, 1, 2, 1, &[0x5a; 16]).is_err());
        // A 17-octet payload splits into a 16-octet first part and one tail
        // octet: valid but the smallest shape the builder allows.
        let (first, second) = build_ipv4_udp_fragments(src, dst, 1, 2, 1, &[0x5a; 17]).unwrap();
        assert_eq!(first.len(), 20 + 8 + 16);
        assert_eq!(second.len(), 20 + 1);
        // the second fragment resumes after the UDP header and the first
        // 16 payload octets: offset 24 octets = 3 units (E19-era builder bug
        // used the payload split alone and overlapped the first fragment)
        assert_eq!(second[7], 3);
    }

    #[test]
    fn ipv6_udp_fragments_reassemble_into_one_valid_datagram() {
        let src: Ipv6Addr = "fd00:100::1".parse().unwrap();
        let dst: Ipv6Addr = "fd00:100::2".parse().unwrap();
        let (first, second) =
            build_ipv6_udp_fragments(src, dst, RAW_SOURCE_PORT, 7348, 0x4653_0001, &[0x5a; 32])
                .expect("the fragments build");
        // Both fragments name the Fragment header in the base header and sit
        // inside the same identification.
        for fragment in [&first, &second] {
            assert_eq!(fragment[0], 0x60, "version 6");
            assert_eq!(fragment[6], 44, "next header Fragment");
            assert_eq!(fragment[7], 64, "hop limit");
            assert_eq!(&fragment[8..24], &src.octets());
            assert_eq!(&fragment[24..40], &dst.octets());
            assert_eq!(fragment[40], 17, "the Fragment header names UDP");
            assert_eq!(
                u32::from_be_bytes([fragment[44], fragment[45], fragment[46], fragment[47]]),
                0x4653_0001,
                "identification"
            );
        }
        // First fragment: offset 0, more-fragments set, the UDP header and
        // the first 16 payload octets.
        assert_eq!(u16::from_be_bytes([first[42], first[43]]), 0x0001, "M set");
        assert_eq!(u16::from_be_bytes([first[4], first[5]]), 8 + 8 + 16);
        assert_eq!(first.len(), 40 + 8 + 8 + 16);
        assert_eq!(u16::from_be_bytes([first[48 + 2], first[48 + 3]]), 7348);
        // Second fragment: offset (8 UDP header + 16 payload)/8 = 3 units,
        // more-fragments clear, no UDP header on the tail.
        assert_eq!(
            u16::from_be_bytes([second[42], second[43]]),
            3 << 3,
            "offset 3 units, M clear"
        );
        assert_eq!(u16::from_be_bytes([second[4], second[5]]), 8 + 16);
        assert_eq!(second.len(), 40 + 8 + 16);
        // The reassembled segment carries a checksum valid over the whole
        // datagram; the kernel validates it only after reassembly.
        let mut segment = first[48..].to_vec();
        segment.extend_from_slice(&second[48..]);
        assert_eq!(segment.len(), 8 + 32);
        let stored = u16::from_be_bytes([segment[6], segment[7]]);
        segment[6..8].copy_from_slice(&0u16.to_be_bytes());
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.extend_from_slice(&u32::try_from(segment.len()).unwrap().to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
        let mut bytes = pseudo;
        bytes.extend_from_slice(&segment);
        let mut sum = 0u32;
        for index in (0..bytes.len()).step_by(2) {
            sum += u32::from(u16::from_be_bytes([bytes[index], bytes[index + 1]]));
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        assert_eq!(!(sum as u16), stored);
        // The UDP header advertises the whole datagram length.
        assert_eq!(u16::from_be_bytes([first[48 + 4], first[48 + 5]]), 8 + 32);
        // Undersized payloads cannot span two fragments.
        assert!(build_ipv6_udp_fragments(src, dst, 1, 2, 1, &[0x5a; 16]).is_err());
    }

    #[test]
    fn ipv6_tail_fragment_is_non_first_and_names_its_inner_header() {
        let src: Ipv6Addr = "fd00:100::1".parse().unwrap();
        let dst: Ipv6Addr = "fd00:100::2".parse().unwrap();
        let tail = build_ipv6_tail_fragment(src, dst, 60, 0x4653_0002, &[0x5a; 16]);
        assert_eq!(tail[6], 44, "next header Fragment");
        assert_eq!(
            tail[40], 60,
            "the Fragment header names destination options"
        );
        assert_eq!(
            u16::from_be_bytes([tail[42], tail[43]]),
            (TAIL_FRAGMENT_OFFSET_UNITS << 3),
            "a nonzero offset with the more-fragments bit clear"
        );
        assert_eq!(u16::from_be_bytes([tail[4], tail[5]]), 8 + 16);
        assert_eq!(tail.len(), 40 + 8 + 16);
    }

    #[test]
    fn ipv6_dst_chain_frames_the_udp_header_behind_the_chain() {
        let src: Ipv6Addr = "fd00:100::1".parse().unwrap();
        let dst: Ipv6Addr = "fd00:100::2".parse().unwrap();
        let packet = build_ipv6_udp_packet_chain(src, dst, RAW_SOURCE_PORT, 7350, 5, &[0x5a; 20])
            .expect("the packet builds");
        assert_eq!(packet[6], 60, "next header destination options");
        assert_eq!(
            u16::from_be_bytes([packet[4], packet[5]]),
            5 * 8 + 8 + 20,
            "payload length covers the chain and the UDP datagram"
        );
        assert_eq!(packet.len(), 40 + 5 * 8 + 8 + 20);
        // Each header but the last names the next destination-options header;
        // the last one names UDP.
        for index in 0..5 {
            let at = 40 + index * 8;
            assert_eq!(packet[at], if index == 4 { 17 } else { 60 });
            assert_eq!(&packet[at + 1..at + 8], &DST_OPTS_PADN[1..]);
        }
        // The UDP header follows the whole chain.
        assert_eq!(
            u16::from_be_bytes([packet[40 + 40 + 2], packet[40 + 40 + 3]]),
            7350
        );
        assert!(build_ipv6_udp_packet_chain(src, dst, 1, 2, 0, &[0x5a; 20]).is_err());
        assert!(build_ipv6_udp_packet_chain(src, dst, 1, 2, 17, &[0x5a; 20]).is_err());
    }

    #[test]
    fn ipv6_udp_packet_carries_the_flow_label_and_a_valid_checksum() {
        let src: Ipv6Addr = "fd00:100::1".parse().unwrap();
        let dst: Ipv6Addr = "fd00:100::2".parse().unwrap();
        let packet = build_ipv6_udp_packet(src, dst, RAW_SOURCE_PORT, 7344, 0x12345, &[0x5a; 20])
            .expect("the packet builds");
        assert_eq!(
            &packet[..4],
            &[0x60, 0x01, 0x23, 0x45],
            "version 6, class 0, flow label"
        );
        assert_eq!(u16::from_be_bytes([packet[4], packet[5]]), 8 + 20);
        assert_eq!(packet[6], 17, "next header UDP");
        assert_eq!(packet[7], 64, "hop limit");
        assert_eq!(&packet[8..24], &src.octets());
        assert_eq!(&packet[24..40], &dst.octets());
        assert_eq!(packet.len(), 40 + 8 + 20);
        // Verify the checksum against an independent IPv6 pseudo-header
        // recomputation.
        let stored = u16::from_be_bytes([packet[40 + 6], packet[40 + 7]]);
        let mut segment = packet[40..].to_vec();
        segment[6..8].copy_from_slice(&0u16.to_be_bytes());
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&src.octets());
        bytes.extend_from_slice(&dst.octets());
        bytes.extend_from_slice(&u32::try_from(segment.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 17]);
        bytes.extend_from_slice(&segment);
        let mut sum = 0u32;
        for i in (0..bytes.len()).step_by(2) {
            sum += u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        assert_eq!(!(sum as u16), stored);
        // Flow labels beyond the 20-bit field are rejected.
        assert!(build_ipv6_udp_packet(src, dst, 1, 2, 0x100000, &[0]).is_err());
    }

    #[test]
    fn ipv6_ext_packet_frames_hop_by_hop_before_udp() {
        let src: Ipv6Addr = "fd00:100::1".parse().unwrap();
        let dst: Ipv6Addr = "fd00:100::2".parse().unwrap();
        let packet = build_ipv6_udp_packet_ext(src, dst, RAW_SOURCE_PORT, 7346, 0, &[0x5a; 20])
            .expect("the packet builds");
        assert_eq!(packet[6], 0, "next header hop-by-hop");
        assert_eq!(u16::from_be_bytes([packet[4], packet[5]]), 8 + 8 + 20);
        assert_eq!(
            &packet[40..48],
            &[17, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00],
            "PadN hop-by-hop header"
        );
        assert_eq!(
            u16::from_be_bytes([packet[48], packet[49]]),
            RAW_SOURCE_PORT,
            "UDP header after the extension"
        );
        assert_eq!(packet.len(), 40 + 8 + 8 + 20);
        // The UDP checksum still verifies over a next-header-17 pseudo-header.
        let stored = u16::from_be_bytes([packet[48 + 6], packet[48 + 7]]);
        let mut segment = packet[48..].to_vec();
        segment[6..8].copy_from_slice(&0u16.to_be_bytes());
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&src.octets());
        bytes.extend_from_slice(&dst.octets());
        bytes.extend_from_slice(&u32::try_from(segment.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 17]);
        bytes.extend_from_slice(&segment);
        let mut sum = 0u32;
        for i in (0..bytes.len()).step_by(2) {
            sum += u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        assert_eq!(!(sum as u16), stored);
    }

    /// The forged frame lays its encapsulation exactly where the data plane's
    /// parse reads it: the inner ethertype at the tail of the stack, and the
    /// inner IPv4 header at the offset each encapsulation resolves to.
    #[test]
    fn forge_frame_places_the_inner_ip_at_the_parsed_offset() {
        let src: Ipv4Addr = "192.168.100.1".parse().unwrap();
        let dst: Ipv4Addr = "192.168.100.2".parse().unwrap();
        let payload = [0x5a; 16];

        let qinq =
            build_encap_ipv4_udp_frame(Encap::Qinq, src, dst, 65000, 7401, &payload).unwrap();
        assert_eq!(&qinq[..6], &[0xff; 6], "broadcast destination MAC");
        assert_eq!(
            u16::from_be_bytes([qinq[12], qinq[13]]),
            0x88a8,
            "outer S-tag"
        );
        assert_eq!(
            u16::from_be_bytes([qinq[16], qinq[17]]),
            0x8100,
            "inner C-tag"
        );
        assert_eq!(
            u16::from_be_bytes([qinq[20], qinq[21]]),
            0x0800,
            "inner IPv4"
        );
        assert_eq!(qinq[22], 0x45, "IPv4 header at offset 22");
        assert_eq!(&qinq[22 + 12..22 + 16], &src.octets());
        assert_eq!(&qinq[22 + 16..22 + 20], &dst.octets());
        assert_eq!(ipv4_checksum(&qinq[22..22 + 20]) as u32, 0);

        let mpls =
            build_encap_ipv4_udp_frame(Encap::Mpls, src, dst, 65000, 7402, &payload).unwrap();
        assert_eq!(
            u16::from_be_bytes([mpls[12], mpls[13]]),
            0x8847,
            "MPLS unicast"
        );
        assert_eq!(mpls[16] & 0x01, 0x01, "bottom-of-stack bit set");
        assert_eq!(mpls[18], 0x45, "IPv4 header at offset 18");
        assert_eq!(&mpls[18 + 16..18 + 20], &dst.octets());
        assert_eq!(ipv4_checksum(&mpls[18..18 + 20]) as u32, 0);

        let pppoe =
            build_encap_ipv4_udp_frame(Encap::Pppoe, src, dst, 65000, 7403, &payload).unwrap();
        assert_eq!(
            u16::from_be_bytes([pppoe[12], pppoe[13]]),
            0x8864,
            "PPPoE session"
        );
        assert_eq!(pppoe[14], 0x11, "version 1, type 1");
        assert_eq!(pppoe[15], 0x00, "session code 0");
        assert_eq!(
            u16::from_be_bytes([pppoe[20], pppoe[21]]),
            0x0021,
            "PPP IPv4"
        );
        assert_eq!(pppoe[22], 0x45, "IPv4 header at offset 22");
        assert_eq!(&pppoe[22 + 16..22 + 20], &dst.octets());
        assert_eq!(ipv4_checksum(&pppoe[22..22 + 20]) as u32, 0);
    }

    #[test]
    fn forge_send_arguments_parse_their_encapsulation() {
        let cli = Cli::try_parse_from([
            "flowspec-qa",
            "forge-send",
            "--iface",
            "fs-a",
            "--dst",
            "192.168.100.2",
            "--bind",
            "192.168.100.1",
            "--port",
            "7401",
            "--count",
            "50",
            "--encap",
            "qinq",
        ])
        .expect("the forge-send arguments parse");
        match cli.command {
            Command::ForgeSend(args) => {
                assert_eq!(args.encap, Encap::Qinq);
                assert_eq!(args.iface, "fs-a");
                assert_eq!(args.count, 50);
            }
            _ => panic!("expected the forge-send subcommand"),
        }
    }

    // An independent IPv6 pseudo-header checksum recomputation (RFC 8200 §8.1),
    // written out here so a bug in checksum_parts cannot verify itself.
    fn reference_v6_transport_checksum(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        next_header: u8,
        segment: &[u8],
    ) -> u16 {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&src.octets());
        bytes.extend_from_slice(&dst.octets());
        bytes.extend_from_slice(&u32::try_from(segment.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, next_header]);
        bytes.extend_from_slice(segment);
        let mut sum = 0u32;
        let mut index = 0;
        while index + 1 < bytes.len() {
            sum += u32::from(u16::from_be_bytes([bytes[index], bytes[index + 1]]));
            index += 2;
        }
        if bytes.len() % 2 == 1 {
            sum += u32::from(bytes[bytes.len() - 1]) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    // RFC 4443 §2.3: the ICMPv6 checksum covers the IPv6 pseudo-header, so the
    // segment-only checksum the ICMPv4 path uses (RFC 792) is exactly the value
    // the guest's kernel drops, and must not be what the builder ships.
    #[test]
    fn ipv6_icmp_packet_carries_type_code_and_a_pseudo_header_checksum() {
        let src: Ipv6Addr = "fd00:100::1".parse().unwrap();
        let dst: Ipv6Addr = "fd00:100::2".parse().unwrap();
        let packet =
            build_ipv6_icmp_packet(src, dst, 128, 0, &[0x5a; 16]).expect("the packet builds");
        assert_eq!(
            &packet[..4],
            &[0x60, 0x00, 0x00, 0x00],
            "version 6, class 0, label 0"
        );
        assert_eq!(u16::from_be_bytes([packet[4], packet[5]]), 8 + 16);
        assert_eq!(packet[6], 58, "next header ICMPv6");
        assert_eq!(packet[7], 64, "hop limit");
        assert_eq!(&packet[8..24], &src.octets());
        assert_eq!(&packet[24..40], &dst.octets());
        assert_eq!(packet.len(), 40 + 8 + 16);
        assert_eq!(packet[40], 128, "echo request");
        assert_eq!(packet[41], 0, "code");
        assert_eq!(
            u16::from_be_bytes([packet[44], packet[45]]),
            ICMP_IDENTIFIER
        );
        assert_eq!(u16::from_be_bytes([packet[46], packet[47]]), ICMP_SEQUENCE);
        let stored = u16::from_be_bytes([packet[42], packet[43]]);
        let mut message = packet[40..].to_vec();
        message[2..4].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            reference_v6_transport_checksum(src, dst, 58, &message),
            stored
        );
        assert_ne!(
            checksum_parts(&[&message]),
            stored,
            "a message-only checksum is the ICMPv4 rule, not this one"
        );
        // A complete message plus its pseudo-header verifies to all ones.
        let mut verify = ipv6_pseudo_header(src, dst, 58, message.len()).to_vec();
        verify.extend_from_slice(&packet[40..]);
        assert_eq!(checksum_parts(&[&verify]) as u32, 0);
        // A changed type changes the checksum, and an oversized payload is
        // refused rather than silently truncated.
        let other = build_ipv6_icmp_packet(src, dst, 129, 0, &[0x5a; 16]).unwrap();
        assert_ne!(packet[42..44], other[42..44]);
        assert!(
            build_ipv6_icmp_packet(src, dst, 128, 0, &vec![0x5a; usize::from(u16::MAX)]).is_err()
        );
    }

    #[test]
    fn ipv6_tcp_packet_carries_flags_and_a_pseudo_header_checksum() {
        let src: Ipv6Addr = "fd00:100::1".parse().unwrap();
        let dst: Ipv6Addr = "fd00:100::2".parse().unwrap();
        let tcp = 40;
        let packet = build_ipv6_tcp_packet(src, dst, RAW_SOURCE_PORT, 7580, 0x02, &[0x5a; 8])
            .expect("the packet builds");
        assert_eq!(
            &packet[..4],
            &[0x60, 0x00, 0x00, 0x00],
            "version 6, class 0, label 0"
        );
        assert_eq!(u16::from_be_bytes([packet[4], packet[5]]), 20 + 8);
        assert_eq!(packet[6], 6, "next header TCP");
        assert_eq!(packet[7], 64, "hop limit");
        assert_eq!(&packet[8..24], &src.octets());
        assert_eq!(&packet[24..40], &dst.octets());
        assert_eq!(packet.len(), 40 + 20 + 8);
        assert_eq!(
            u16::from_be_bytes([packet[tcp], packet[tcp + 1]]),
            RAW_SOURCE_PORT
        );
        assert_eq!(u16::from_be_bytes([packet[tcp + 2], packet[tcp + 3]]), 7580);
        assert_eq!(
            u32::from_be_bytes([
                packet[tcp + 4],
                packet[tcp + 5],
                packet[tcp + 6],
                packet[tcp + 7]
            ]),
            TCP_SEQUENCE
        );
        assert_eq!(
            u32::from_be_bytes([
                packet[tcp + 8],
                packet[tcp + 9],
                packet[tcp + 10],
                packet[tcp + 11]
            ]),
            TCP_ACKNOWLEDGE
        );
        assert_eq!(packet[tcp + 12] >> 4, 5, "TCP data offset 5 words");
        assert_eq!(packet[tcp + 13], 0x02, "TCP flags mask");
        // The checksum verifies with the independent pseudo-header
        // recomputation, on an even and an odd payload (the zero-padding path).
        for payload_len in [8usize, 5] {
            let packet =
                build_ipv6_tcp_packet(src, dst, 1, 2, 0x10, &vec![0x5a; payload_len]).unwrap();
            let stored = u16::from_be_bytes([packet[tcp + 16], packet[tcp + 17]]);
            let mut segment = packet[tcp..].to_vec();
            segment[16..18].copy_from_slice(&0u16.to_be_bytes());
            assert_eq!(
                reference_v6_transport_checksum(src, dst, 6, &segment),
                stored
            );
        }
        assert!(
            build_ipv6_tcp_packet(src, dst, 1, 2, 0x02, &vec![0x5a; usize::from(u16::MAX)])
                .is_err()
        );
    }

    // Linux hands an ICMPv6 message to an IPPROTO_ICMPV6 raw socket without the
    // IPv6 header; the attribution accepts a header-included shape as well and
    // refuses anything that is not ICMPv6.
    #[test]
    fn icmp_type_after_ipv6_accepts_both_delivered_shapes() {
        let src: Ipv6Addr = "fd00:100::1".parse().unwrap();
        let dst: Ipv6Addr = "fd00:100::2".parse().unwrap();
        let request = build_ipv6_icmp_packet(src, dst, 128, 0, &[0x5a; 16]).unwrap();
        assert_eq!(icmp_type_after_ipv6(&request), Some(128));
        assert_eq!(icmp_type_after_ipv6(&request[40..]), Some(128));
        assert_eq!(icmp_type_after_ipv6(&request[..40]), None);
        assert_eq!(icmp_type_after_ipv6(&[]), None);
        let udp = build_ipv6_udp_packet(src, dst, 1, 2, 0, &[0x5a; 8]).unwrap();
        assert_eq!(icmp_type_after_ipv6(&udp), None);
    }

    #[test]
    fn icmp_recv_accepts_an_ipv6_bind_and_a_type_filter() {
        let cli = Cli::try_parse_from([
            "flowspec-qa",
            "icmp-recv",
            "--bind",
            "fd00:100::1",
            "--type",
            "129",
            "--expect",
            "20",
        ])
        .expect("the icmp-recv arguments parse");
        match cli.command {
            Command::IcmpRecv(args) => {
                assert_eq!(args.r#type, Some(129));
                assert!(args.bind.is_ipv6());
                assert_eq!(args.expect, 20);
            }
            _ => panic!("expected the icmp-recv subcommand"),
        }
    }
}
