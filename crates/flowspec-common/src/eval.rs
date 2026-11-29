//! Packet match evaluator over FS-FIB rule entries. This is the single
//! matching implementation used by both the eBPF data plane (no_std) and the
//! userspace control plane, so the two can never disagree.
//!
//! Semantics per RFC 8955 §4.2: a packet matches a rule when it matches the
//! AND of all components; a component's {op, value} pairs fold with AND
//! binding tighter than OR; port/ICMP/TCP-flag components only match
//! TCP/UDP/ICMP packets whose transport header is located and that are not
//! a non-first fragment (§4.2.2.4/§4.2.2.7/§4.2.2.9). RFC 8956 §7 exempts the
//! IPv6 next-header (type 3) component for packets whose upper-layer header
//! cannot be located: its group is skipped (satisfied) instead of failing the
//! whole rule.
//!
//! ## Attribute direction
//!
//! "Cannot attribute" is not one rule but two, and each component type takes
//! the one its RFC assigns it:
//!
//! - The type-3 (next-header) group is **skipped** when [`PacketView::proto_ok`]
//!   is false: the group counts as satisfied, so the rule's other components
//!   decide (RFC 8956 §7, "will not be enforced"). A packet whose protocol
//!   cannot be decoded is therefore not exempt from a protocol-scoped rule —
//!   it is policed as if the component matched, which is what the RFC means by
//!   not enforcing the component. This is the direction the pre-0.7.0 parser
//!   got wrong for non-first IPv6 fragments (0.7.0 dp F1).
//! - Every other transport-derived component (types 4/5/6 ports, 7/8 ICMP,
//!   9 TCP flags) **never matches** when its header is absent: its validity
//!   bit is clear, so the group fails and the packet does not match that rule.
//!
//! Which packets make `proto_ok` false, per family and packet shape (the
//! parser sets it; this table is the contract a reader of either side relies
//! on):
//!
//! | family | packet shape | protocol |
//! | --- | --- | --- |
//! | IPv4 | any — the base header always carries Protocol, fragment offset 0 or not | known |
//! | IPv6 | no Fragment header, generally no extension headers | known |
//! | IPv6 | first fragment (offset 0) whose Fragment header names a transport | known |
//! | IPv6 | non-first fragment (offset != 0) whose Fragment header names a transport | known |
//! | IPv6 | non-first fragment whose Fragment header names an extension header (only the first fragment carries it) | unknown |
//! | IPv6 | a chain of more than four extension headers, or one that leaves the datagram | unknown |
//! | IPv6 | first fragment naming a known transport but carrying no such header (RFC 7112 violation) | unknown |
//!
//! "Unknown" is the RFC 8956 §7 boundary, not a parser shortcut: the walk holds
//! no protocol value to compare, so the component stands down and the remaining
//! components (the destination prefix above all) apply in full.

use crate::fib::{entry_family, FsComponent, FsRuleEntry};
use crate::wire::*;

/// Header facts extracted from a packet by the caller (the eBPF program
/// parses on the data plane; tests construct this directly).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PacketView {
    /// Address family the packet was parsed as.
    pub family: Family,
    /// Destination address; IPv4 occupies bytes 0..4.
    pub dst_addr: [u8; 16],
    /// Source address; IPv4 occupies bytes 0..4.
    pub src_addr: [u8; 16],
    /// IP protocol number (or the located IPv6 next-header value).
    pub protocol: u8,
    /// False when the upper-layer protocol value is not trustworthy: the
    /// extension-header walk ran out of budget or left the datagram, a
    /// non-first fragment's Fragment header names an extension header, or an
    /// (illegal, RFC 7112) first fragment carried no upper-layer header.
    /// RFC 8956 §7 says the IPv6 next-header component "will not be enforced"
    /// for such packets, so [`rule_matches`] treats a type-3 group as satisfied
    /// when this is false; every other transport component still never
    /// matches. The module docs carry the full attribute-direction table.
    pub proto_ok: bool,
    /// DSCP from the IPv4 TOS / IPv6 traffic-class byte (6 bits).
    pub dscp: u8,
    /// IPv6 flow label (always 0 for IPv4).
    pub flow_label: u32,
    /// Total IP datagram length in octets (RFC 791 Total Length / RFC 8200
    /// 40 + Payload Length). u32 because an IPv6 datagram can reach 65575
    /// octets, which no 16-bit value can hold (E8).
    pub packet_len: u32,
    /// RFC 8955 §4.2.2.12 bits (FRAG_DF/FRAG_ISF/FRAG_FF/FRAG_LF).
    pub frag_bits: u8,
    /// False when no transport header could be located.
    pub l4_ok: bool,
    /// L4 source port, meaningful only when `l4_ok`.
    pub src_port: u16,
    /// L4 destination port, meaningful only when `l4_ok`.
    pub dst_port: u16,
    /// ICMP/ICMPv6 type, meaningful only when `l4_ok`.
    pub icmp_type: u8,
    /// ICMP/ICMPv6 code, meaningful only when `l4_ok`.
    pub icmp_code: u8,
    /// TCP header bytes 13-14 with the data offset nibble treated as 0
    /// (§4.2.2.9); only meaningful for TCP packets with l4_ok.
    pub tcp_flags16: u16,
}

impl PacketView {
    fn first_fragment(&self) -> bool {
        self.frag_bits & FRAG_ISF == 0
    }

    fn port_eligible(&self) -> bool {
        self.first_fragment()
            && self.l4_ok
            && (self.protocol == PROTO_TCP || self.protocol == PROTO_UDP)
    }

    fn icmp_eligible(&self) -> bool {
        let proto_ok = match self.family {
            Family::Ipv4 => self.protocol == PROTO_ICMP,
            Family::Ipv6 => self.protocol == PROTO_ICMPV6,
        };
        self.first_fragment() && self.l4_ok && proto_ok
    }

    fn tcp_eligible(&self) -> bool {
        self.first_fragment() && self.l4_ok && self.protocol == PROTO_TCP
    }
}

/// The DSCP a walk has already marked onto this packet: `active` is set by
/// the first marking action that lands, `dscp` is its value (6 bits, as it
/// will be written). RFC 8955 §7.3 leaves interfering marks to the
/// implementation, and the data plane defers the packet write to the end of
/// the walk (last mark wins), so a dscp-match component evaluated later in
/// the same walk must see the marked value rather than the parse-time TOS:
/// it is what the packet will carry. `default()` — inactive — is the
/// unmarked packet, which matches the parse-time TOS exactly as before.
///
/// A plain scalar pair rather than `Option<u8>`: the type crosses into the
/// eBPF data plane, where an `Option` field or return in the hot path is the
/// shape that priced the 0.5.0 attempt out (E20/E14 in the eBPF crate's
/// notes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MarkedDscp {
    /// True once a marking action earlier in this walk has landed.
    pub active: bool,
    /// The marked DSCP, in the 6-bit DS field's own range.
    pub dscp: u8,
}

fn component_group_end(comp: &FsComponent) -> bool {
    comp.op & OP_END != 0
}

fn prefix_matches(family: Family, comp: &FsComponent, pkt: &PacketView, dst: bool) -> bool {
    // The rule family is checked once per rule in rule_matches; here the
    // family only decides whether `op` carries the IPv6 prefix offset
    // (RFC 8956 §3.1) or IPv4's implicit zero.
    let (addr, end) = if dst {
        (&pkt.dst_addr, comp.len)
    } else {
        (&pkt.src_addr, comp.len)
    };
    let start = if family == Family::Ipv6 { comp.op } else { 0 };
    prefix_bits_match(addr, start, end, &comp.val)
}

/// Packet-side comparison values indexed by component type (RFC 8955 §4.2.2
/// type numbers). `primary` holds the compared value (every packet-side value
/// fits u32); `valid_bm` packs the validity flag (bit 0 — 0 makes every pair
/// of the type report no-match, covering unknown types and types whose
/// packet context is absent, such as ports on non-TCP/UDP or fragmented
/// datagrams, flow label on IPv4) and the bitmask-matcher class (bit 1).
/// The struct is 80 bytes: the previous 288-byte u64 form pushed the call
/// chain past the 512-byte BPF stack limit ("combined stack size of 3 calls
/// is 608").
struct PacketValues {
    primary: [u32; 16],
    valid_bm: [u8; 16],
}

impl PacketValues {
    fn build(pkt: &PacketView, marked: MarkedDscp) -> Self {
        // A mark collected earlier in the walk replaces the parse-time TOS.
        // The select is mask arithmetic rather than an `if`: this runs once
        // per rule inside the walk's step, and a data-dependent branch there
        // is what the verifier prices per state — the 0.5.0 scratch-view
        // write crossed the 1M wall with peak_states 149114 from an
        // 11-instruction body change alone. The marked value is masked to
        // the DS field's 6 bits so the match agrees with the byte
        // `parse::apply_dscp` will write (it masks the same way).
        let marked_mask = 0u32.wrapping_sub(u32::from(marked.active));
        let dscp =
            (u32::from(marked.dscp & 0x3f) & marked_mask) | (u32::from(pkt.dscp) & !marked_mask);
        // Fully-initialized literals: a `[0; N]` + partial-overwrite build
        // zero-fills the table with a compiler-generated byte loop (BPF has
        // no bulk memset) that the verifier walked per state.
        Self {
            primary: [
                0,
                0,
                0,
                pkt.protocol as u32,
                pkt.dst_port as u32,
                pkt.dst_port as u32,
                pkt.src_port as u32,
                pkt.icmp_type as u32,
                pkt.icmp_code as u32,
                u32::from(pkt.tcp_flags16 & 0xff),
                pkt.packet_len,
                dscp,
                pkt.frag_bits as u32,
                pkt.flow_label,
                0,
                0,
            ],
            valid_bm: [
                0,
                0,
                0,
                u8::from(pkt.proto_ok),
                pkt.port_eligible() as u8,
                pkt.port_eligible() as u8,
                pkt.port_eligible() as u8,
                pkt.icmp_eligible() as u8,
                pkt.icmp_eligible() as u8,
                (pkt.tcp_eligible() as u8) | 2,
                1,
                1,
                3,
                (pkt.family == Family::Ipv6) as u8,
                0,
                0,
            ],
        }
    }
}

/// True when every component group of the rule matches the packet view.
///
/// A type-3 (IPv6 next-header) group whose validity bit is clear — the
/// packet's upper-layer header could not be located — is skipped as
/// satisfied (RFC 8956 §7: "will not be enforced"), so a rule whose only
/// component is type 3 matches such packets while the other components of a
/// mixed rule still decide the result.
///
/// `marked` is the mark an enclosing walk has collected so far: inactive for
/// a packet that has not been marked (the parse-time TOS decides, unchanged),
/// and otherwise the DSCP a dscp-match component compares against.
pub fn rule_matches(rule: &FsRuleEntry, pkt: &PacketView, marked: MarkedDscp) -> bool {
    if rule.enabled == 0 {
        return false;
    }
    // RFC 8955 and RFC 8956 rules are learned in separate tables (SAFI 133
    // per AFI), so a rule never applies outside its own family — this also
    // covers short IPv6 prefixes (len <= 32), which a per-component length
    // heuristic cannot classify.
    if entry_family(rule) != Some(pkt.family) {
        return false;
    }
    let vals = PacketValues::build(pkt, marked);
    let n = (rule.component_count as usize).min(rule.components.len());
    let mut i = 0usize;
    while i < n {
        // get-based access: component_count comes from the map and is not
        // provably < MAX_COMPONENTS, so direct indexing would emit a panic
        // tail that check_cfg rejects in bpf2bpf subprograms.
        let Some(first) = rule.components.get(i) else {
            return false;
        };
        if first.typ == T_DST_PREFIX || first.typ == T_SRC_PREFIX {
            if !prefix_matches(pkt.family, first, pkt, first.typ == T_DST_PREFIX) {
                return false;
            }
            i += 1;
            continue;
        }
        let mut acc = false;
        let mut group = true;
        let mut acc2 = false;
        let mut group2 = true;
        let mut first_pair = true;
        loop {
            let Some(comp) = rule.components.get(i) else {
                return false;
            };
            let value = crate::fib::component_value(comp);
            let ti = comp.typ as usize;
            let p0 = u64::from(vals.primary.get(ti).copied().unwrap_or(0));
            let vb = vals.valid_bm.get(ti).copied().unwrap_or(0);
            // The secondary value is the source port for the two-port form
            // (§4.2.2.4) and a repeat of the primary for every other type, so
            // the fold stays idempotent on the secondary side. For TCP flags
            // the 2-octet form compares bytes 13-14 with the data offset
            // treated as 0 (§4.2.2.9), which is the full 16-bit view rather
            // than the flags-only primary.
            let p1 = if comp.typ == T_PORT {
                u64::from(pkt.src_port)
            } else if comp.typ == T_TCP_FLAGS {
                u64::from(pkt.tcp_flags16)
            } else {
                p0
            };
            // The TCP-flag form reads byte 14 with a 1-octet mask and bytes
            // 13-14 with a 2-octet mask (§4.2.2.9).
            let data = if ComponentSpec::pair_value_len(comp.op) == 1 {
                p0
            } else {
                p1
            };
            // Type 4 (port) folds the pair list against each side separately
            // and OR-s the group results (§4.2.2.4: "matches if either the
            // destination port OR the source port matches the value") — an
            // AND-bound value must hold on ONE port, not be split across the
            // two. Every other type folds a single view.
            let is_port = comp.typ == T_PORT;
            let matched1 = if vb & 2 != 0 {
                bitmask_pair_matches(comp.op, data, value) as u64
            } else {
                numeric_pair_matches(comp.op, p0, value) as u64
            };
            let matched2 = if is_port {
                numeric_pair_matches(comp.op, p1, value) as u64
            } else {
                matched1
            };
            // RFC 8956 §7: for packets whose upper-layer header cannot be
            // located (over-long extension-header chains, or a first fragment
            // without the upper-layer header) the IPv6 next-header component
            // "will not be enforced". Its group is therefore skipped — a
            // skipped group counts as satisfied — and the remaining
            // components decide the match. Every other component type keeps
            // its never-match semantics on an invalid context (§3.4/§3.5).
            let skipped = comp.typ == T_IP_PROTOCOL && vb & 1 == 0;
            let m1 = skipped || matched1 & u64::from(vb & 1) != 0;
            let m2 = skipped || matched2 & u64::from(vb & 1) != 0;
            // RFC 8955 §4.2.1: AND binds tighter than OR. Value-select form:
            // branching here would make the verifier explore every fold-path
            // combination separately.
            let or_boundary = !first_pair && comp.op & OP_AND == 0;
            acc = if or_boundary { acc || group } else { acc };
            group = if first_pair || or_boundary {
                m1
            } else {
                group && m1
            };
            acc2 = if or_boundary { acc2 || group2 } else { acc2 };
            group2 = if first_pair || or_boundary {
                m2
            } else {
                group2 && m2
            };
            first_pair = false;
            let ended = component_group_end(comp);
            i += 1;
            if ended || i >= n {
                break;
            }
        }
        if !(acc || group || acc2 || group2) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fib::{rule_from_flowspec, FsRuleEntry};
    use crate::nlri::parse_nlri_frame;

    fn fs_of(comps: &[ComponentSpec]) -> Flowspec {
        fs_of_family(Family::Ipv4, comps)
    }

    fn fs_of_family(family: Family, comps: &[ComponentSpec]) -> Flowspec {
        let mut fs = Flowspec::empty(family);
        for c in comps {
            fs.push(*c).unwrap();
        }
        fs
    }

    fn entry_of(fs: &Flowspec) -> FsRuleEntry {
        rule_from_flowspec(fs, &[]).unwrap()
    }

    /// A rule match on a packet no marking action has touched: the parse-time
    /// TOS decides, which is every test outside the mark tests below.
    fn unmarked(rule: &FsRuleEntry, pkt: &PacketView) -> bool {
        rule_matches(rule, pkt, MarkedDscp::default())
    }

    fn dscp_rule(value: u64) -> FsRuleEntry {
        entry_of(&fs_of(&[ComponentSpec::pairs(
            T_DSCP,
            &[Pair {
                op: OP_EQ | OP_END,
                value,
            }],
        )
        .unwrap()]))
    }

    fn base_pkt() -> PacketView {
        PacketView {
            family: Family::Ipv4,
            dst_addr: {
                let mut a = [0u8; 16];
                a[0..4].copy_from_slice(&[192, 0, 2, 1]);
                a
            },
            src_addr: {
                let mut a = [0u8; 16];
                a[0..4].copy_from_slice(&[198, 51, 100, 9]);
                a
            },
            protocol: PROTO_TCP,
            proto_ok: true,
            dscp: 0,
            flow_label: 0,
            packet_len: 1500,
            frag_bits: FRAG_DF,
            l4_ok: true,
            src_port: 40000,
            dst_port: 25,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags16: 0x0012,
        }
    }

    // RFC 8955 §4.3.1: dst 192.0.2.0/24 AND proto tcp AND port 25.
    #[test]
    fn rfc8955_example1_matches() {
        let framed = [
            0x0b, 0x01, 0x18, 0xc0, 0x00, 0x02, 0x03, 0x81, 0x06, 0x04, 0x81, 0x19,
        ];
        let (fs, _) = parse_nlri_frame(&framed, Family::Ipv4).unwrap();
        let rule = entry_of(&fs);
        assert!(unmarked(&rule, &base_pkt()));
        let mut other = base_pkt();
        other.dst_port = 26;
        assert!(!unmarked(&rule, &other));
    }

    #[test]
    fn prefix_matching_v4() {
        let mut fs = fs_of(&[ComponentSpec::prefix(
            T_DST_PREFIX,
            PrefixSpec {
                len: 24,
                offset: 0,
                pattern: [192, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                pattern_len: 3,
            },
        )]);
        let rule = entry_of(&fs);
        assert!(unmarked(&rule, &base_pkt()));
        let mut other = base_pkt();
        other.dst_addr[2] = 3;
        assert!(!unmarked(&rule, &other));
        // an IPv4 rule never matches an IPv6 packet
        let mut v6 = base_pkt();
        v6.family = Family::Ipv6;
        assert!(!unmarked(&rule, &v6));
        let _ = &mut fs;
    }

    #[test]
    fn port_matches_either_side() {
        let fs =
            fs_of(&[ComponentSpec::pairs(T_PORT, &[Pair::numeric(OP_EQ, 40000).end()]).unwrap()]);
        let rule = entry_of(&fs);
        assert!(unmarked(&rule, &base_pkt()));
        let mut udp = base_pkt();
        udp.protocol = PROTO_UDP;
        udp.src_port = 40000;
        assert!(unmarked(&rule, &udp));
        let mut icmp = base_pkt();
        icmp.protocol = PROTO_ICMP;
        assert!(!unmarked(&rule, &icmp));
    }

    #[test]
    fn non_first_fragment_never_matches_l4_components() {
        let fs = fs_of(&[ComponentSpec::pairs(
            T_DST_PORT,
            &[Pair {
                op: OP_EQ | OP_END,
                value: 25,
            }],
        )
        .unwrap()]);
        let rule = entry_of(&fs);
        let mut frag = base_pkt();
        frag.frag_bits |= FRAG_ISF;
        assert!(!unmarked(&rule, &frag));
        let mut no_l4 = base_pkt();
        no_l4.l4_ok = false;
        assert!(!unmarked(&rule, &no_l4));
    }

    #[test]
    fn icmp_components_gate_on_protocol_and_family() {
        let fs = fs_of(&[ComponentSpec::pairs(
            T_ICMP_TYPE,
            &[Pair {
                op: OP_EQ | OP_END,
                value: 8,
            }],
        )
        .unwrap()]);
        let rule = entry_of(&fs);
        let mut icmp = base_pkt();
        icmp.protocol = PROTO_ICMP;
        icmp.icmp_type = 8;
        icmp.l4_ok = true;
        assert!(unmarked(&rule, &icmp));
        let mut tcp = base_pkt();
        tcp.icmp_type = 8;
        assert!(!unmarked(&rule, &tcp));
        let mut v6_icmp = base_pkt();
        v6_icmp.family = Family::Ipv6;
        v6_icmp.protocol = PROTO_ICMPV6;
        v6_icmp.icmp_type = 128;
        // an IPv4 ICMP rule never matches an IPv6 packet, whatever the type
        assert!(!unmarked(&rule, &v6_icmp));
        let v6_rule = entry_of(&fs_of_family(
            Family::Ipv6,
            &[ComponentSpec::pairs(
                T_ICMP_TYPE,
                &[Pair {
                    op: OP_EQ | OP_END,
                    value: 8,
                }],
            )
            .unwrap()],
        ));
        let mut v6_ok = v6_icmp;
        v6_ok.icmp_type = 8;
        assert!(unmarked(&v6_rule, &v6_ok));
    }

    // RFC 8955 §4.2.2.6: a source-port (type 6) rule compares the packet's
    // source port only; the same value on the destination port must not
    // satisfy it, and non-TCP/UDP transports stay ineligible.
    #[test]
    fn src_port_rule_matches_source_not_destination() {
        let fs = fs_of(&[
            ComponentSpec::pairs(T_SRC_PORT, &[Pair::numeric(OP_EQ, 40000).end()]).unwrap(),
        ]);
        let rule = entry_of(&fs);
        assert!(unmarked(&rule, &base_pkt()));
        // ports swapped: the rule value on the destination port alone is
        // not enough for type 6
        let mut swapped = base_pkt();
        swapped.src_port = 25;
        swapped.dst_port = 40000;
        assert!(!unmarked(&rule, &swapped));
        let mut udp = base_pkt();
        udp.protocol = PROTO_UDP;
        assert!(unmarked(&rule, &udp));
        let mut icmp = base_pkt();
        icmp.protocol = PROTO_ICMP;
        assert!(!unmarked(&rule, &icmp));
    }

    // RFC 8955 §4.2.2.8: an icmp-code (type 8) rule is gated on the ICMP
    // protocol of the rule's family, on the code value itself, and on
    // first-fragment/l4_ok validity, like the icmp-type rule above.
    #[test]
    fn icmp_code_components_gate_on_protocol_and_validity() {
        let fs = fs_of(&[ComponentSpec::pairs(
            T_ICMP_CODE,
            &[Pair {
                op: OP_EQ | OP_END,
                value: 3,
            }],
        )
        .unwrap()]);
        let rule = entry_of(&fs);
        let mut icmp = base_pkt();
        icmp.protocol = PROTO_ICMP;
        icmp.icmp_code = 3;
        assert!(unmarked(&rule, &icmp));
        // a different code never matches
        let mut other_code = icmp;
        other_code.icmp_code = 0;
        assert!(!unmarked(&rule, &other_code));
        // a non-ICMP protocol never matches, whatever its code field holds
        let mut tcp = base_pkt();
        tcp.icmp_code = 3;
        assert!(!unmarked(&rule, &tcp));
        // a non-first fragment and a packet without a located transport
        // header never match
        let mut frag = icmp;
        frag.frag_bits |= FRAG_ISF;
        assert!(!unmarked(&rule, &frag));
        let mut no_l4 = icmp;
        no_l4.l4_ok = false;
        assert!(!unmarked(&rule, &no_l4));
        // an IPv4 ICMP rule never matches an IPv6 packet, and an IPv6 rule
        // gates on ICMPv6 instead
        let mut v6_icmp = base_pkt();
        v6_icmp.family = Family::Ipv6;
        v6_icmp.protocol = PROTO_ICMPV6;
        v6_icmp.icmp_code = 3;
        assert!(!unmarked(&rule, &v6_icmp));
        let v6_rule = entry_of(&fs_of_family(
            Family::Ipv6,
            &[ComponentSpec::pairs(
                T_ICMP_CODE,
                &[Pair {
                    op: OP_EQ | OP_END,
                    value: 3,
                }],
            )
            .unwrap()],
        ));
        assert!(unmarked(&v6_rule, &v6_icmp));
    }

    // A short IPv6 prefix (len <= 32) must still match IPv6 packets: the
    // family comes from the rule, not from the prefix length.
    #[test]
    fn v6_short_prefix_matches() {
        let fs = fs_of_family(
            Family::Ipv6,
            &[ComponentSpec::prefix(
                T_DST_PREFIX,
                PrefixSpec {
                    len: 32,
                    offset: 0,
                    pattern: [0x20, 0x01, 0x0d, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    pattern_len: 4,
                },
            )],
        );
        let rule = entry_of(&fs);
        let mut v6 = base_pkt();
        v6.family = Family::Ipv6;
        v6.dst_addr[0..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xbb]);
        assert!(unmarked(&rule, &v6));
        v6.dst_addr[3] = 0xbc;
        assert!(!unmarked(&rule, &v6));
    }

    // A rule learned for IPv4 traffic never applies to IPv6 packets, even
    // when every one of its components is family-agnostic (RFC 8955 and
    // RFC 8956 rules live in separate per-AFI tables).
    #[test]
    fn v4_rule_never_matches_v6_packet() {
        let rule = entry_of(&fs_of(&[ComponentSpec::pairs(
            T_PACKET_LENGTH,
            &[Pair {
                op: OP_GT | OP_END,
                value: 0,
            }],
        )
        .unwrap()]));
        let mut v6 = base_pkt();
        v6.family = Family::Ipv6;
        assert!(!unmarked(&rule, &v6));
    }

    // RFC 8955 §4.2.2.4: the port component matches when EITHER side
    // satisfies the pair list as a whole — an AND-bound value must hold on
    // one port, not be split across destination and source.
    #[test]
    fn port_and_bound_value_must_hold_on_one_side() {
        let fs = fs_of(&[ComponentSpec::pairs(
            T_PORT,
            &[
                Pair::numeric(OP_EQ, 80),
                Pair::numeric(OP_AND | OP_EQ, 8080).end(),
            ],
        )
        .unwrap()]);
        let rule = entry_of(&fs);
        // dst 80 + src 8080: each side alone fails the AND-bound list (80
        // fails ==8080, 8080 fails ==80), so no match - a per-pair OR would
        // match this packet by mixing the two ports
        let mut split = base_pkt();
        split.dst_port = 80;
        split.src_port = 8080;
        assert!(!unmarked(&rule, &split));
        // an AND list of identical values is satisfiable on one side
        let same = fs_of(&[ComponentSpec::pairs(
            T_PORT,
            &[
                Pair::numeric(OP_EQ, 80),
                Pair::numeric(OP_AND | OP_EQ, 80).end(),
            ],
        )
        .unwrap()]);
        let mut one_side = base_pkt();
        one_side.dst_port = 9;
        one_side.src_port = 80;
        assert!(unmarked(&entry_of(&same), &one_side));
        // single-value port still matches either side
        let single =
            fs_of(&[ComponentSpec::pairs(T_PORT, &[Pair::numeric(OP_EQ, 40000).end()]).unwrap()]);
        assert!(unmarked(&entry_of(&single), &base_pkt()));
        let mut udp = base_pkt();
        udp.protocol = PROTO_UDP;
        udp.src_port = 40000;
        udp.dst_port = 9;
        assert!(unmarked(&entry_of(&single), &udp));
    }

    // RFC 8955 §4.2.2.9: 1-octet mask matches byte 14; 2-octet mask matches
    // bytes 13-14 with data offset treated as 0 — so the 2-octet form sees
    // the reserved nibble of byte 13, which a flags-only view would hide.
    #[test]
    fn tcp_flags_one_and_two_octet_masks() {
        let one = fs_of(&[ComponentSpec::pairs(
            T_TCP_FLAGS,
            &[Pair {
                op: OP_MATCH | OP_END,
                value: 0x12,
            }],
        )
        .unwrap()]);
        assert!(unmarked(&entry_of(&one), &base_pkt()));
        let two = fs_of(&[ComponentSpec::pairs(
            T_TCP_FLAGS,
            &[Pair {
                op: OP_MATCH | (1 << OP_LEN_SHIFT) | OP_END,
                value: 0x0012,
            }],
        )
        .unwrap()]);
        assert!(unmarked(&entry_of(&two), &base_pkt()));
        let syn_only = fs_of(&[ComponentSpec::pairs(
            T_TCP_FLAGS,
            &[Pair {
                op: OP_MATCH | OP_END,
                value: 0x02,
            }],
        )
        .unwrap()]);
        assert!(unmarked(&entry_of(&syn_only), &base_pkt()));
        let not_syn = fs_of(&[ComponentSpec::pairs(
            T_TCP_FLAGS,
            &[Pair {
                op: OP_MATCH | OP_NOT | OP_END,
                value: 0x02,
            }],
        )
        .unwrap()]);
        assert!(!unmarked(&entry_of(&not_syn), &base_pkt()));
        // The 2-octet form compares the full bytes-13-14 view (data offset
        // zeroed): a mask on the reserved nibble matches a packet that sets
        // those bits, and never matches a reserved-clear packet.
        let reserved = fs_of(&[ComponentSpec::pairs(
            T_TCP_FLAGS,
            &[Pair {
                op: OP_MATCH | (1 << OP_LEN_SHIFT) | OP_END,
                value: 0x0200,
            }],
        )
        .unwrap()]);
        let mut res_pkt = base_pkt();
        res_pkt.tcp_flags16 = 0x0200 | 0x12;
        assert!(unmarked(&entry_of(&reserved), &res_pkt));
        assert!(!unmarked(&entry_of(&reserved), &base_pkt()));
    }

    #[test]
    fn fragment_bitmask_semantics() {
        let fs = fs_of(&[ComponentSpec::pairs(
            T_FRAGMENT,
            &[Pair {
                op: OP_MATCH | OP_END,
                value: FRAG_DF as u64,
            }],
        )
        .unwrap()]);
        let rule = entry_of(&fs);
        assert!(unmarked(&rule, &base_pkt()));
        let mut no_df = base_pkt();
        no_df.frag_bits = 0;
        assert!(!unmarked(&rule, &no_df));
        // a component asserting "is a fragment" on a non-fragmented packet
        let isf = fs_of(&[ComponentSpec::pairs(
            T_FRAGMENT,
            &[Pair {
                op: OP_MATCH | OP_END,
                value: FRAG_ISF as u64,
            }],
        )
        .unwrap()]);
        assert!(!unmarked(&entry_of(&isf), &base_pkt()));
    }

    // RFC 8955 §4.2.2.12 Figure 4 names four bits, and the parser derives FF
    // and LF from the MF/offset pair the same way for both families (parse.rs:
    // offset 0 with MF set is FF, a non-zero offset with MF clear is LF, and
    // every non-first fragment also carries IsF). The mask-normalization tests
    // above cover DF only and S19 drives IsF alone, so this pins the two bits a
    // fragmenting sender actually produces: FF selects the first fragment and
    // nothing else, LF selects the last fragment and nothing else, and a middle
    // fragment (IsF without LF) is the shape that separates LF from IsF.
    #[test]
    fn fragment_first_and_last_bitmask_semantics() {
        fn frag_rule(family: Family, bit: u8) -> FsRuleEntry {
            entry_of(&fs_of_family(
                family,
                &[ComponentSpec::pairs(
                    T_FRAGMENT,
                    &[Pair {
                        op: OP_MATCH | OP_END,
                        value: u64::from(bit),
                    }],
                )
                .unwrap()],
            ))
        }
        fn shaped(family: Family, frag_bits: u8) -> PacketView {
            let mut pkt = base_pkt();
            pkt.family = family;
            pkt.frag_bits = frag_bits;
            pkt
        }
        for family in [Family::Ipv4, Family::Ipv6] {
            // What each packet shape carries. An IPv4 datagram that is not a
            // fragment is exactly DF and a fragment never is (RFC 791 makes DF
            // and MF mutually exclusive); IPv6 has no DF bit at all (RFC 8956
            // §3.6 ignores bit 0), so a whole IPv6 datagram carries none.
            let whole = if family == Family::Ipv4 { FRAG_DF } else { 0 };
            let shapes = [
                ("first fragment", FRAG_FF),
                ("middle fragment", FRAG_ISF),
                ("last fragment", FRAG_ISF | FRAG_LF),
                ("whole datagram", whole),
            ];
            let ff = frag_rule(family, FRAG_FF);
            let lf = frag_rule(family, FRAG_LF);
            let isf = frag_rule(family, FRAG_ISF);
            // One row per mask, one column per shape.
            let want_ff = [true, false, false, false];
            let want_lf = [false, false, true, false];
            let want_isf = [false, true, true, false];
            for (column, (shape, bits)) in shapes.iter().enumerate() {
                let pkt = shaped(family, *bits);
                assert_eq!(
                    unmarked(&ff, &pkt),
                    want_ff[column],
                    "{family:?} FF on {shape}"
                );
                assert_eq!(
                    unmarked(&lf, &pkt),
                    want_lf[column],
                    "{family:?} LF on {shape}"
                );
                assert_eq!(
                    unmarked(&isf, &pkt),
                    want_isf[column],
                    "{family:?} IsF on {shape}"
                );
            }
            // The two fragment-selector bits are disjoint: a first fragment is
            // never also "don't fragment".
            assert!(
                !unmarked(&frag_rule(family, FRAG_DF), &shaped(family, FRAG_FF)),
                "{family:?} a DF rule must not select the first fragment"
            );
        }
    }

    // The S14 VM scenario's wire bytes: a dst-port AND-bit range installed
    // from raw NLRI must match the middle of the range and nothing else.
    #[test]
    fn wire_and_bit_port_range_matches_only_inside() {
        let framed = [0x07, 0x05, 0x13, 0x1c, 0xb6, 0xd5, 0x1c, 0xc0];
        let (fs, consumed) = parse_nlri_frame(&framed, Family::Ipv4).unwrap();
        assert_eq!(consumed, framed.len());
        let entry = rule_from_flowspec(&fs, &[]).unwrap();
        let mut inside = base_pkt();
        inside.dst_port = 7355;
        assert!(unmarked(&entry, &inside));
        let mut below = base_pkt();
        below.dst_port = 7300;
        assert!(!unmarked(&entry, &below));
        let mut above = base_pkt();
        above.dst_port = 7390;
        assert!(!unmarked(&entry, &above));
    }

    // The S18 VM scenario's wire bytes: a tcp-flags any-of/all-of mask must
    // discriminate by the flags byte, not match every packet.
    #[test]
    fn wire_tcp_flags_mask_discriminates() {
        let framed = [0x03, 0x09, 0x81, 0x10];
        let (fs, consumed) = parse_nlri_frame(&framed, Family::Ipv4).unwrap();
        assert_eq!(consumed, framed.len());
        let entry = rule_from_flowspec(&fs, &[]).unwrap();
        let syn = base_pkt();
        assert_eq!(syn.tcp_flags16, 0x0012);
        assert!(unmarked(&entry, &syn), "0x12 has the ACK bit");
        let mut syn_only = base_pkt();
        syn_only.tcp_flags16 = 0x0002;
        assert!(!unmarked(&entry, &syn_only));
    }

    // Candidate (a) of the same-walk DSCP design: a mark that landed earlier
    // in the walk replaces the parse-time TOS for a dscp-match evaluated
    // later in the same walk, because the deferred packet write is what the
    // packet will carry. The mark rides in as an argument, so the walk stays
    // read-only over the parsed view.
    #[test]
    fn marked_dscp_matches_later_in_the_same_walk() {
        let rule = dscp_rule(46);
        let pkt = base_pkt();
        assert_eq!(pkt.dscp, 0, "the parse-time TOS is unmarked");
        assert!(!unmarked(&rule, &pkt));
        assert!(rule_matches(
            &rule,
            &pkt,
            MarkedDscp {
                active: true,
                dscp: 46,
            }
        ));
        // The marked value is compared in the 6-bit DS field, exactly as
        // parse::apply_dscp masks the byte it writes.
        assert!(rule_matches(
            &rule,
            &pkt,
            MarkedDscp {
                active: true,
                dscp: 46 | 0x40,
            }
        ));
    }

    // The mark's own value decides: neither the packet's parse-time TOS nor
    // the rule's other values stand in for it.
    #[test]
    fn a_different_marked_dscp_decides_the_match() {
        let marked_46 = dscp_rule(46);
        let marked_10 = dscp_rule(10);
        let mut pkt = base_pkt();
        pkt.dscp = 46;
        assert!(unmarked(&marked_46, &pkt));
        assert!(!rule_matches(
            &marked_46,
            &pkt,
            MarkedDscp {
                active: true,
                dscp: 10,
            }
        ));
        assert!(rule_matches(
            &marked_10,
            &pkt,
            MarkedDscp {
                active: true,
                dscp: 10,
            }
        ));
    }

    // No mark has landed: the parse-time TOS is the compared value, and an
    // inactive mark's dscp byte is ignored rather than defaulted into place.
    #[test]
    fn no_mark_baseline_reads_the_parse_time_tos() {
        let rule = dscp_rule(46);
        let mut pkt = base_pkt();
        pkt.dscp = 46;
        assert!(unmarked(&rule, &pkt));
        assert!(rule_matches(
            &rule,
            &pkt,
            MarkedDscp {
                active: false,
                dscp: 10,
            }
        ));
        assert!(!rule_matches(
            &rule,
            &base_pkt(),
            MarkedDscp {
                active: false,
                dscp: 46,
            }
        ));
    }

    #[test]
    fn packet_length_dscp_flow_label() {
        let len = fs_of(&[ComponentSpec::pairs(
            T_PACKET_LENGTH,
            &[Pair {
                op: OP_GT | OP_END,
                value: 1400,
            }],
        )
        .unwrap()]);
        assert!(unmarked(&entry_of(&len), &base_pkt()));
        let dscp = fs_of(&[ComponentSpec::pairs(
            T_DSCP,
            &[Pair {
                op: OP_EQ | OP_END,
                value: 46,
            }],
        )
        .unwrap()]);
        let mut marked = base_pkt();
        assert!(!unmarked(&entry_of(&dscp), &marked));
        marked.dscp = 46;
        assert!(unmarked(&entry_of(&dscp), &marked));
        let mut v6 = base_pkt();
        v6.family = Family::Ipv6;
        v6.flow_label = 0x12345;
        let fl = fs_of_family(
            Family::Ipv6,
            &[ComponentSpec::pairs(
                T_FLOW_LABEL,
                &[Pair {
                    op: OP_EQ | (2 << OP_LEN_SHIFT) | OP_END,
                    value: 0x12345,
                }],
            )
            .unwrap()],
        );
        assert!(unmarked(&entry_of(&fl), &v6));
        assert!(!unmarked(&entry_of(&fl), &base_pkt()));
    }

    // Pair fold inside the data-plane entry form: AND binds tighter than OR.
    #[test]
    fn entry_pair_fold_and_over_or() {
        let fs = fs_of(&[ComponentSpec::pairs(
            T_DST_PORT,
            &[
                Pair {
                    op: OP_EQ,
                    value: 80,
                },
                Pair::numeric(OP_AND | OP_EQ, 8080),
                Pair {
                    op: OP_EQ | OP_END,
                    value: 25,
                },
            ],
        )
        .unwrap()]);
        let rule = entry_of(&fs);
        // dst 25: group1 (25==80 AND 25==8080) false, OR (25==25) true
        assert!(unmarked(&rule, &base_pkt()));
        // dst 80: (true AND false) OR false => false
        let mut p80 = base_pkt();
        p80.dst_port = 80;
        assert!(!unmarked(&rule, &p80));
    }

    #[test]
    fn disabled_entry_never_matches() {
        let fs = fs_of(&[ComponentSpec::pairs(
            T_PACKET_LENGTH,
            &[Pair {
                op: OP_LT | OP_GT | OP_EQ | OP_END,
                value: 0,
            }],
        )
        .unwrap()]);
        let mut rule = entry_of(&fs);
        assert!(unmarked(&rule, &base_pkt()));
        rule.enabled = 0;
        assert!(!unmarked(&rule, &base_pkt()));
    }

    // Empty rule (match-all) matches everything.
    #[test]
    fn empty_rule_matches_all() {
        let rule = rule_from_flowspec(&Flowspec::empty(Family::Ipv4), &[]).unwrap();
        assert!(unmarked(&rule, &base_pkt()));
    }

    #[test]
    fn v6_offset_prefix_matching() {
        let mut v6 = base_pkt();
        v6.family = Family::Ipv6;
        v6.dst_addr = {
            let mut a = [0u8; 16];
            a[0..8].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78]);
            a
        };
        // match bits [64, 96) = 0x1234_5678's first 32 bits pattern
        let fs = Flowspec {
            family: Family::Ipv6,
            components: {
                let mut c = [ComponentSpec::prefix(
                    0,
                    PrefixSpec {
                        len: 0,
                        offset: 0,
                        pattern: [0; 16],
                        pattern_len: 0,
                    },
                ); MAX_COMPONENTS];
                c[0] = ComponentSpec::prefix(
                    T_DST_PREFIX,
                    PrefixSpec {
                        len: 64,
                        offset: 32,
                        pattern: [0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        pattern_len: 4,
                    },
                );
                c
            },
            count: 1,
        };
        let rule = entry_of(&fs);
        assert!(unmarked(&rule, &v6));
        let mut other = v6;
        other.dst_addr[4] = 0xaa;
        assert!(!unmarked(&rule, &other));
    }

    fn v6_pkt(dst: [u8; 4], protocol: u8) -> PacketView {
        let mut pkt = base_pkt();
        pkt.family = Family::Ipv6;
        pkt.dst_addr[0..4].copy_from_slice(&dst);
        pkt.protocol = protocol;
        pkt.l4_ok = false;
        pkt.proto_ok = false;
        pkt
    }

    // RFC 8956 §7: the IPv6 next-header (type 3) component is not enforced
    // when the upper-layer header cannot be located, so the group is skipped
    // and the remaining components still decide the match.
    #[test]
    fn v6_type3_group_skipped_when_transport_unknown() {
        let rule = entry_of(&fs_of_family(
            Family::Ipv6,
            &[
                ComponentSpec::prefix(
                    T_DST_PREFIX,
                    PrefixSpec {
                        len: 32,
                        offset: 0,
                        pattern: [0xfd, 0x00, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        pattern_len: 4,
                    },
                ),
                ComponentSpec::pairs(
                    T_IP_PROTOCOL,
                    &[Pair::numeric(OP_EQ, u64::from(PROTO_UDP)).end()],
                )
                .unwrap(),
            ],
        ));
        let pkt = v6_pkt([0xfd, 0x00, 0x01, 0x00], PROTO_UDP);
        assert!(
            unmarked(&rule, &pkt),
            "a prefix + type-3 rule must still match when the transport is unknown"
        );
        // the prefix component is still enforced
        assert!(!unmarked(
            &rule,
            &v6_pkt([0xfd, 0x00, 0x02, 0x00], PROTO_UDP)
        ));
        // when the transport IS known, type 3 is enforced normally
        let mut tcp = v6_pkt([0xfd, 0x00, 0x01, 0x00], PROTO_TCP);
        tcp.proto_ok = true;
        tcp.l4_ok = true;
        assert!(!unmarked(&rule, &tcp));
        let mut udp = tcp;
        udp.protocol = PROTO_UDP;
        assert!(unmarked(&rule, &udp));
    }

    // The RFC-literal consequence of the skip: a type-3-only rule matches a
    // packet whose transport cannot be located, because the skipped group is
    // satisfied. Pin it so the semantics stay documented and intentional.
    #[test]
    fn v6_type3_only_rule_matches_when_transport_unknown() {
        let rule = entry_of(&fs_of_family(
            Family::Ipv6,
            &[ComponentSpec::pairs(
                T_IP_PROTOCOL,
                &[Pair::numeric(OP_EQ, u64::from(PROTO_UDP)).end()],
            )
            .unwrap()],
        ));
        assert!(unmarked(&rule, &v6_pkt([0, 0, 0, 0], PROTO_UDP)));
        let mut known = v6_pkt([0, 0, 0, 0], PROTO_TCP);
        known.proto_ok = true;
        known.l4_ok = true;
        assert!(!unmarked(&rule, &known));
        let mut udp = known;
        udp.protocol = PROTO_UDP;
        assert!(unmarked(&rule, &udp));
    }
}
