use flowspec_common::eval::PacketView;
use flowspec_common::wire::{
    Family, FRAG_DF, FRAG_FF, FRAG_ISF, FRAG_LF, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP,
};

use crate::packet::PktIo;

const ETH_HDR_LEN: usize = 14;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88a8;
// MPLS unicast label stacks (RFC 3032 §5) and the PPPoE session stage
// (RFC 2516 §4). MPLS multicast (0x8848) and the PPPoE discovery stage
// (0x8863) stay unmodeled and pass unfiltered.
const ETHERTYPE_MPLS_UNICAST: u16 = 0x8847;
const ETHERTYPE_PPPOE_SESSION: u16 = 0x8864;

// 802.1Q/802.1ad stack depth: an outer S-tag plus one inner C-tag is QinQ
// (two inner VLAN tags), and a third tag is unmodeled.
const MAX_VLAN_TAGS: u8 = 2;
const VLAN_TAG_LEN: usize = 4;

// MPLS label stack entry (RFC 3032 §3.1): a 20-bit label, 3-bit TC, the
// 1-bit bottom-of-stack flag and an 8-bit TTL. The flag is the low bit of the
// entry's third octet. Exactly one label is walked, so an entry whose flag is
// clear — a stack under it — is unmodeled.
const MPLS_LABEL_LEN: usize = 4;
const MPLS_BOTTOM_OF_STACK_OFFSET: usize = 2;
const MPLS_BOTTOM_OF_STACK: u8 = 0x01;

// PPPoE session header (RFC 2516 §4: version/type, code, session id, length)
// followed by the 2-octet PPP protocol field (RFC 1661 §2).
const PPPOE_HDR_LEN: usize = 6;
const PPPOE_PROTO_FIELD_LEN: usize = 2;
const PPPOE_CODE_OFFSET: usize = 1;
const PPPOE_CODE_SESSION_DATA: u8 = 0x00;
const PPP_PROTO_IPV4: u16 = 0x0021;
const PPP_PROTO_IPV6: u16 = 0x0057;

const IP_VERSION_4: u8 = 4;
const IP_VERSION_6: u8 = 6;

const IPV4_MIN_HDR_LEN: usize = 20;
const IPV6_HDR_LEN: usize = 40;

const IPPROTO_HOPOPTS: u8 = 0;
const IPPROTO_ROUTING: u8 = 43;
const IPPROTO_FRAGMENT: u8 = 44;
const IPPROTO_AH: u8 = 51;
const IPPROTO_NONE: u8 = 59;
const IPPROTO_DSTOPTS: u8 = 60;
// Mobility (RFC 6275), HIP (RFC 7401) and Shim6 (RFC 5533) headers carry a
// length in the same 8-octet units as the option headers above. Treating them
// as upper-layer protocols made the type-3 component match the extension
// value itself and hid the transport header behind it (E11).
const IPPROTO_MOBILITY: u8 = 135;
const IPPROTO_HIP: u8 = 139;
const IPPROTO_SHIM6: u8 = 140;

// Extension-header walk budget. RFC 8200 §4.1 sets no limit on chain length;
// the verifier budget does. A chain longer than this leaves the type-3
// (next header) component unenforced — `proto_ok` stays false and the
// evaluator skips that component (RFC 8956 §7). An explicit, documented
// boundary rather than a silent mis-parse (E11).
const MAX_EXTENSIONS: u8 = 4;

// The parsed packet view carried through the interpreter walk in the per-CPU
// scratch: Copy keeps the handoff a plain map store instead of a borrow the
// bpf_loop callback boundary cannot carry.
#[derive(Clone, Copy)]
pub struct Parsed {
    pub view: PacketView,
    pub l3_offset: usize,
}

/// Locates the IP header behind the Ethernet type and dispatches on its
/// version nibble, so the RFC 8955 §4.2 match components — l3 offset, source
/// and destination address, protocol, transport fields — are filled for each
/// modeled encapsulation.
///
/// Every encapsulation resolves to the same two scalars (the IP header offset
/// and its version), so each family decoder keeps exactly one call site: an
/// added call site is one more verifier state the 1M-instruction budget pays
/// for, and the containment entry has only a few percent of margin left.
#[inline(never)]
pub fn parse(io: &impl PktIo) -> Option<Parsed> {
    let mut l3_offset = ETH_HDR_LEN;
    let mut ethertype = io.read_be16(12)?;
    let mut tags = 0;
    // 802.1Q/802.1ad: each tag is 4 octets whose last two carry the next
    // Ethernet type; up to two tags is QinQ, and a deeper stack is unmodeled.
    while tags < MAX_VLAN_TAGS && (ethertype == ETHERTYPE_VLAN || ethertype == ETHERTYPE_QINQ) {
        ethertype = io.read_be16(l3_offset.checked_add(2)?)?;
        l3_offset = l3_offset.checked_add(VLAN_TAG_LEN)?;
        tags += 1;
    }
    let version = match ethertype {
        ETHERTYPE_IPV4 => IP_VERSION_4,
        ETHERTYPE_IPV6 => IP_VERSION_6,
        ETHERTYPE_MPLS_UNICAST => {
            // A bottom-of-stack flag that is clear means another label
            // follows; that stack is not walked (RFC 3032 §3.1).
            let label = io.read_u8(l3_offset.checked_add(MPLS_BOTTOM_OF_STACK_OFFSET)?)?;
            if label & MPLS_BOTTOM_OF_STACK == 0 {
                return None;
            }
            l3_offset = l3_offset.checked_add(MPLS_LABEL_LEN)?;
            // An MPLS payload carries no Ethernet type of its own, so the
            // first nibble names the IP version (RFC 4385 §3, from RFC 3032
            // §3.1). A payload that is not IP — a pseudowire control word,
            // for example — has no 4 or 6 there and stays unmodeled.
            io.read_u8(l3_offset)? >> 4
        }
        ETHERTYPE_PPPOE_SESSION => {
            // RFC 2516 §4/§5: only the session stage (code 0) carries a PPP
            // payload; a nonzero code under a session Ethernet type is
            // malformed and is not classified.
            if io.read_u8(l3_offset.checked_add(PPPOE_CODE_OFFSET)?)? != PPPOE_CODE_SESSION_DATA {
                return None;
            }
            let ppp_protocol = io.read_be16(l3_offset.checked_add(PPPOE_HDR_LEN)?)?;
            l3_offset = l3_offset
                .checked_add(PPPOE_HDR_LEN)
                .and_then(|ip| ip.checked_add(PPPOE_PROTO_FIELD_LEN))?;
            match ppp_protocol {
                PPP_PROTO_IPV4 => IP_VERSION_4,
                PPP_PROTO_IPV6 => IP_VERSION_6,
                // RFC 1661 §2: any other PPP protocol (LCP, IPX, ...) is
                // not IP and is not classified.
                _ => return None,
            }
        }
        _ => return None,
    };
    match version {
        IP_VERSION_4 => parse_ipv4(io, l3_offset),
        IP_VERSION_6 => parse_ipv6(io, l3_offset),
        _ => None,
    }
}

// inline(never): the checksum recompute's locals stay off the caller's
// frame (512B BPF stack cap).
#[inline(never)]
/// Rewrites the DSCP field and returns true only when every store that the
/// rewrite consists of landed; the caller charges StatsKind::Marked on it
/// (E14).
pub fn apply_dscp(io: &impl PktIo, parsed: &Parsed, dscp: u8) -> bool {
    // DSCP > 63 cannot be encoded in the 6-bit field; the agent rejects such
    // values at install time (E18) and a map written around it truncates
    // here.
    let dscp = dscp & 0x3f;
    match parsed.view.family {
        Family::Ipv4 => {
            let offset = parsed.l3_offset + 1;
            let Some(old_tos) = io.read_u8(offset) else {
                return false;
            };
            let new_tos = (dscp << 2) | (old_tos & 0x03);
            // RFC 1624 incremental checksum update: only the TOS byte (the
            // low half of the header's first 16-bit word) changes, so the
            // header sum shifts by new_tos - old_tos and every other word —
            // IP options included — cancels out of the old checksum. The
            // IHL-generic full recompute forms tried here (a fixed 20-byte
            // form and unrolled optioned-header scans) either corrupted
            // optioned packets or exceeded the verifier's 1M-insn budget.
            // The old checksum is read through read_u8 (constant-size helper
            // calls): a read_into here sits outside parse, where l3_offset's
            // merged scalar range stops aya's length clamp from being proven
            // non-zero and the kernel rejects the call outright.
            let Some(old_cksum) = io.read_be16(parsed.l3_offset + 10) else {
                return false;
            };
            let checksum = flowspec_common::wire::ipv4_checksum_delta(old_cksum, old_tos, new_tos);
            io.write_u8(offset, new_tos)
                && io.write_u8(parsed.l3_offset + 10, (checksum >> 8) as u8)
                && io.write_u8(parsed.l3_offset + 11, (checksum & 0xff) as u8)
        }
        Family::Ipv6 => {
            // IPv6 has no header checksum; rewrite the traffic class only.
            let high_offset = parsed.l3_offset;
            let low_offset = parsed.l3_offset + 1;
            let (Some(high), Some(low)) = (io.read_u8(high_offset), io.read_u8(low_offset)) else {
                return false;
            };
            let traffic_class = ((high & 0x0f) << 4) | (low >> 4);
            let marked = (dscp << 2) | (traffic_class & 0x03);
            io.write_u8(high_offset, (high & 0xf0) | (marked >> 4))
                && io.write_u8(low_offset, ((marked & 0x0f) << 4) | (low & 0x0f))
        }
    }
}

fn parse_ipv4(io: &impl PktIo, offset: usize) -> Option<Parsed> {
    let version_ihl = io.read_u8(offset)?;
    if version_ihl >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(version_ihl & 0x0f) * 4;
    let tos = io.read_u8(offset + 1)?;
    let total_len = io.read_be16(offset + 2)?;
    let flags_fragment = io.read_be16(offset + 6)?;
    let protocol = io.read_u8(offset + 9)?;
    let more_fragments = flags_fragment & 0x2000 != 0;
    let fragment_offset = flags_fragment & 0x1fff;
    let mut frag_bits = 0u8;
    if flags_fragment & 0x4000 != 0 {
        frag_bits |= FRAG_DF;
    }
    if fragment_offset != 0 {
        frag_bits |= FRAG_ISF;
    }
    if fragment_offset == 0 && more_fragments {
        frag_bits |= FRAG_FF;
    }
    if fragment_offset != 0 && !more_fragments {
        frag_bits |= FRAG_LF;
    }
    let packet_len = if total_len == 0 {
        frame_len(io, offset)
    } else {
        total_len
    };
    // End of the IP datagram (RFC 791 Total Length). Every L4 read is clamped
    // to it: Ethernet padding and IP trailers carry bytes that are not part
    // of the transport header (E3). A zero Total Length (offload or a
    // malformed frame) and a frame shorter than the declared length both fall
    // back to what actually arrived.
    let l3_end = if total_len == 0 {
        io.len()
    } else {
        offset.saturating_add(usize::from(total_len)).min(io.len())
    };
    // Every field is explicit: a `..PacketView::default()` functional update
    // zero-fills the whole struct with a compiler-generated byte loop (BPF
    // has no bulk memset) that the verifier walked per state.
    let mut view = PacketView {
        family: Family::Ipv4,
        dst_addr: [0; 16],
        src_addr: [0; 16],
        protocol,
        proto_ok: true,
        dscp: tos >> 2,
        flow_label: 0,
        packet_len: u32::from(packet_len),
        frag_bits,
        l4_ok: false,
        src_port: 0,
        dst_port: 0,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags16: 0,
    };
    if !io.read_into(offset + 12, &mut view.src_addr[..4]) {
        return None;
    }
    if !io.read_into(offset + 16, &mut view.dst_addr[..4]) {
        return None;
    }
    // E7: an IHL below the 20-octet minimum is malformed, but prefix,
    // protocol, fragment bits, DSCP and packet length all come from the fixed
    // basic header, so only the transport header stays unavailable
    // (RFC 8955 §4.2.2.1/§4.2.2.3/§4.2.2.10).
    if header_len >= IPV4_MIN_HDR_LEN && fragment_offset == 0 {
        if let Some(l4_offset) = offset.checked_add(header_len) {
            view = fill_l4(io, view, l4_offset, l3_end);
        }
    }
    Some(Parsed {
        view,
        l3_offset: offset,
    })
}

fn parse_ipv6(io: &impl PktIo, offset: usize) -> Option<Parsed> {
    let first = io.read_u8(offset)?;
    if first >> 4 != 6 {
        return None;
    }
    let second = io.read_u8(offset + 1)?;
    let flow_label = (u32::from(second & 0x0f) << 16)
        | (u32::from(io.read_u8(offset + 2)?) << 8)
        | u32::from(io.read_u8(offset + 3)?);
    let payload_len = io.read_be16(offset + 4)?;
    let mut transport = io.read_u8(offset + 6)?;
    // End of the IP datagram: 40 + Payload Length (RFC 8200 §3). Payload
    // Length == 0 states no length at all (a jumbogram carries it in a Jumbo
    // Payload option), so the L3 frame length is the only bound available
    // (E3, E8).
    let l3_end = if payload_len == 0 {
        io.len()
    } else {
        offset
            .saturating_add(IPV6_HDR_LEN)
            .saturating_add(usize::from(payload_len))
            .min(io.len())
    };
    let mut view = PacketView {
        family: Family::Ipv6,
        dst_addr: [0; 16],
        src_addr: [0; 16],
        protocol: 0,
        proto_ok: false,
        dscp: (((first & 0x0f) << 4) | (second >> 4)) >> 2,
        flow_label,
        packet_len: 0,
        frag_bits: 0,
        l4_ok: false,
        src_port: 0,
        dst_port: 0,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags16: 0,
    };
    if !io.read_into(offset + 8, &mut view.src_addr) {
        return None;
    }
    if !io.read_into(offset + 24, &mut view.dst_addr) {
        return None;
    }
    let mut frag_bits = 0u8;
    let mut l4_offset = offset + IPV6_HDR_LEN;
    let mut first_fragment = true;
    let mut fragment_seen = false;
    let mut chain_ok = true;
    let mut extensions = 0;
    while extensions < MAX_EXTENSIONS {
        // Each extension header decoded below needs its next-header and
        // length octets inside the datagram; a chain that points past l3_end
        // cannot be followed, so no upper-layer header is located.
        if is_extension_header(transport) && !fits(l4_offset, 2, l3_end) {
            chain_ok = false;
            break;
        }
        match transport {
            IPPROTO_FRAGMENT => {
                let fragment_next = io.read_u8(l4_offset)?;
                let offset_and_more = io.read_be16(l4_offset + 2)?;
                let fragment_offset = offset_and_more >> 3;
                let more_fragments = offset_and_more & 0x0001 != 0;
                if fragment_offset != 0 {
                    frag_bits |= FRAG_ISF;
                }
                if fragment_offset == 0 && more_fragments {
                    frag_bits |= FRAG_FF;
                }
                if fragment_offset != 0 && !more_fragments {
                    frag_bits |= FRAG_LF;
                }
                transport = fragment_next;
                l4_offset += 8;
                fragment_seen = true;
                if fragment_offset != 0 {
                    first_fragment = false;
                    break;
                }
            }
            IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_DSTOPTS | IPPROTO_MOBILITY
            | IPPROTO_HIP | IPPROTO_SHIM6 => {
                let extension_next = io.read_u8(l4_offset)?;
                let extension_len = (usize::from(io.read_u8(l4_offset + 1)?) + 1) * 8;
                transport = extension_next;
                l4_offset += extension_len;
            }
            IPPROTO_AH => {
                let extension_next = io.read_u8(l4_offset)?;
                let extension_len = (usize::from(io.read_u8(l4_offset + 1)?) + 2) * 4;
                transport = extension_next;
                l4_offset += extension_len;
            }
            IPPROTO_NONE => {
                // RFC 8200 §4.7: nothing follows this value. 59 is a real
                // next-header value the type-3 component may match and no
                // upper-layer header hides behind it, so the scan ends here
                // with protocol = 59 and no L4 fields (E11).
                break;
            }
            _ => break,
        }
        extensions += 1;
    }
    // RFC 8200 §3: the packet is 40 + Payload Length octets. 40 + 65535 =
    // 65575 exceeds any 16-bit value, so the sum is formed in u32 against the
    // u32 PacketView field; Payload Length == 0 (jumbogram) falls back to the
    // L3 frame length (E8).
    let packet_len = if payload_len == 0 {
        u32::from(frame_len(io, offset))
    } else {
        (IPV6_HDR_LEN as u32) + u32::from(payload_len)
    };
    view.protocol = transport;
    // RFC 8956 §3.3: the next-header component matches the first Next Header
    // naming a non-extension protocol; proto_ok says that value was decoded
    // off this packet rather than invented by a walk that gave up. It is false
    // — the component is not enforced (RFC 8956 §7; the evaluator skips the
    // group, and the rule's other components decide) — exactly when no such
    // header could be decoded: the walk stopped on an extension value (a chain
    // over MAX_EXTENSIONS, or one that leaves the datagram), or a non-first
    // fragment's Fragment header names an extension header, whose value sits
    // in the first fragment and nowhere in this one.
    //
    // A non-first fragment whose Fragment header names a transport DOES decode
    // its protocol: RFC 8200 §4.5 requires that identical Fragment header in
    // every fragment, so the value is the datagram's protocol even though the
    // transport header itself is absent. Requiring `first_fragment` here (the
    // pre-0.7.0 shape) therefore turned every non-first fragment's type-3
    // component into "satisfied", and a protocol-scoped rule policed the
    // fragments of every other protocol (0.7.0 dp F1). The absence of the L4
    // header is `l4_ok`, which already keeps port, ICMP and TCP-flag
    // components from matching; it does not hide the protocol value. The
    // attribute-direction table for every family and fragment shape lives in
    // flowspec_common::eval's module docs.
    view.proto_ok = !is_extension_header(transport) && chain_ok;
    view.packet_len = packet_len;
    view.frag_bits = frag_bits;
    if first_fragment {
        view = fill_l4(io, view, l4_offset, l3_end);
        // A first fragment that claims a known upper-layer header but does
        // not carry one violates RFC 8200 §4.5 (see RFC 7112): RFC 8956 §7
        // says the next-header component is not enforced for such packets.
        if fragment_seen
            && !view.l4_ok
            && matches!(transport, PROTO_TCP | PROTO_UDP | PROTO_ICMP | PROTO_ICMPV6)
        {
            view.proto_ok = false;
        }
    }
    Some(Parsed {
        view,
        l3_offset: offset,
    })
}

#[inline(never)]
fn fill_l4(io: &impl PktIo, mut view: PacketView, l4_offset: usize, l3_end: usize) -> PacketView {
    // Every read is clamped to the IP datagram (`l3_end`), not just to the
    // frame: Ethernet padding and IP trailers supply bytes that are not part
    // of the transport header, and RFC 8955 §4.2.2.4/§4.2.2.9 forbid the
    // component from matching when the header cannot be located (E3).
    match view.protocol {
        PROTO_TCP => {
            let ports_ok = fits(l4_offset, 4, l3_end);
            let flags_ok = fits(l4_offset, 14, l3_end);
            if ports_ok {
                if let (Some(src_port), Some(dst_port)) =
                    (io.read_be16(l4_offset), io.read_be16(l4_offset + 2))
                {
                    view.src_port = src_port;
                    view.dst_port = dst_port;
                }
            }
            if flags_ok {
                if let (Some(byte12), Some(byte13)) =
                    (io.read_u8(l4_offset + 12), io.read_u8(l4_offset + 13))
                {
                    // The TCP data offset (RFC 9293 §3.1) must cover the
                    // 20-octet fixed header; anything smaller is no TCP
                    // header at all, so neither ports nor flags are adopted
                    // (E12).
                    if byte12 >> 4 >= 5 {
                        view.tcp_flags16 = (u16::from(byte12 & 0x0f) << 8) | u16::from(byte13);
                        view.l4_ok = ports_ok;
                    }
                }
            }
        }
        PROTO_UDP => {
            if fits(l4_offset, 4, l3_end) {
                if let (Some(src_port), Some(dst_port)) =
                    (io.read_be16(l4_offset), io.read_be16(l4_offset + 2))
                {
                    view.src_port = src_port;
                    view.dst_port = dst_port;
                    view.l4_ok = true;
                }
            }
        }
        PROTO_ICMP | PROTO_ICMPV6 => {
            if fits(l4_offset, 2, l3_end) {
                if let (Some(icmp_type), Some(icmp_code)) =
                    (io.read_u8(l4_offset), io.read_u8(l4_offset + 1))
                {
                    view.icmp_type = icmp_type;
                    view.icmp_code = icmp_code;
                    view.l4_ok = true;
                }
            }
        }
        _ => {}
    }
    view
}

/// True when the `len` octets starting at `offset` end at or before `end`.
#[inline(always)]
fn fits(offset: usize, len: usize, end: usize) -> bool {
    match offset.checked_add(len) {
        Some(field_end) => field_end <= end,
        None => false,
    }
}

fn is_extension_header(proto: u8) -> bool {
    matches!(
        proto,
        IPPROTO_HOPOPTS
            | IPPROTO_ROUTING
            | IPPROTO_FRAGMENT
            | IPPROTO_AH
            | IPPROTO_DSTOPTS
            | IPPROTO_MOBILITY
            | IPPROTO_HIP
            | IPPROTO_SHIM6
    )
}

fn frame_len(io: &impl PktIo, l3_offset: usize) -> u16 {
    let length = io.len().saturating_sub(l3_offset);
    length.min(usize::from(u16::MAX)) as u16
}
