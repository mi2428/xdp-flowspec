//! Wire types, operators and precedence for BGP FlowSpec (RFC 8955 / RFC 8956).
//!
//! All semantics here are taken from the RFC texts bundled at docs/rfc/.
//! Key sections: RFC 8955 §4.2 (NLRI encoding), §4.2.1 (operators, Table 1),
//! §5.1 (ordering), §7 (actions, Table 8), §8 (the RD-framed VPN NLRI);
//! RFC 8956 §3 (IPv6 components), §4 (ordering with prefix offset).

use core::cmp::Ordering;

/// Component slots per Flowspec (RFC 8955 §4.2 caps only the wire format;
/// this budget is set by the BPF verifier: the match walk's explored states
/// grow with the flattened slot count, and 16 slots exceeded its 1M-insn
/// complexity limit on kernel 7.2.11 even with MAX_RULES=2). Rules needing
/// more slots fail at install time with TooManyPairEntries, so the control
/// plane reports the limit instead of silently dropping matches.
pub const MAX_COMPONENTS: usize = 4;
/// Maximum number of `{op, value}` pairs in one component.
pub const MAX_PAIRS: usize = 8;

/// numeric_op / bitmask_op bit layout (RFC 8955 §4.2.1). Numeric: e a len 0
/// lt gt eq; bitmask: e a len 0 0 not m (not = bit 1, m = bit 0).
pub const OP_END: u8 = 0x80;
/// AND operator bit (0x40): binds this pair to the previous one
/// (RFC 8955 §4.2.1.1).
pub const OP_AND: u8 = 0x40;
/// Two-bit operand-length field mask (bits 4-5).
pub const OP_LEN_MASK: u8 = 0x30;
/// Operand-length field shift: the value width is `1 << len` octets.
pub const OP_LEN_SHIFT: u8 = 4;
/// Reserved operator bit (RFC 8955 §4.2.1.1: "0: MUST be set to 0 on NLRI
/// encoding and MUST be ignored during decoding").
pub const OP_RESERVED: u8 = 0x08;
/// The second reserved zero bit of `bitmask_op` (the `lt` position of
/// `numeric_op`, 0x04): MUST be 0 on encoding and ignored on decoding, so
/// bitmask components reject it during canonicalization — a set bit is a
/// numeric comparison the bitmask-only types 9 and 12 cannot carry.
pub const OP_BITMASK_RESERVED: u8 = 0x04;
/// Bitmask NOT bit (0x02): inverts the match result (RFC 8955 §4.2.1.2).
pub const OP_NOT: u8 = 0x02;
/// Numeric less-than bit (0x04), RFC 8955 §4.2.1.1 Table 1.
pub const OP_LT: u8 = 0x04;
/// Numeric greater-than bit (0x02), RFC 8955 §4.2.1.1 Table 1.
pub const OP_GT: u8 = 0x02;
/// Numeric equal bit (0x01), RFC 8955 §4.2.1.1 Table 1.
pub const OP_EQ: u8 = 0x01;
/// Bitmask match bit (0x01): require `(data & value) == value`
/// (RFC 8955 §4.2.1.2).
pub const OP_MATCH: u8 = 0x01;

/// Component types (RFC 8955 §4.2.2, RFC 8956 §3).
pub const T_DST_PREFIX: u8 = 1;
/// Type 2: source prefix (RFC 8955 §4.2.2.2).
pub const T_SRC_PREFIX: u8 = 2;
/// Type 3: IP protocol / IPv6 next header (RFC 8955 §4.2.2.3,
/// RFC 8956 §3.3).
pub const T_IP_PROTOCOL: u8 = 3;
/// Type 4: port, matching either side (RFC 8955 §4.2.2.4).
pub const T_PORT: u8 = 4;
/// Type 5: destination port (RFC 8955 §4.2.2.5).
pub const T_DST_PORT: u8 = 5;
/// Type 6: source port (RFC 8955 §4.2.2.6).
pub const T_SRC_PORT: u8 = 6;
/// Type 7: ICMP type (RFC 8955 §4.2.2.7).
pub const T_ICMP_TYPE: u8 = 7;
/// Type 8: ICMP code (RFC 8955 §4.2.2.8).
pub const T_ICMP_CODE: u8 = 8;
/// Type 9: TCP flags (RFC 8955 §4.2.2.9).
pub const T_TCP_FLAGS: u8 = 9;
/// Type 10: total packet length (RFC 8955 §4.2.2.10).
pub const T_PACKET_LENGTH: u8 = 10;
/// Type 11: DSCP (RFC 8955 §4.2.2.11).
pub const T_DSCP: u8 = 11;
/// Type 12: fragment bitmask (RFC 8955 §4.2.2.12).
pub const T_FRAGMENT: u8 = 12;
/// Type 13: IPv6 flow label (RFC 8956 §3.7).
pub const T_FLOW_LABEL: u8 = 13;

/// Action extended community sub-types (RFC 8955 §7, Table 8).
pub const ACT_TRAFFIC_RATE: u8 = 0x06;
/// Sub-type 0x0c: traffic rate in packets per second (RFC 8955 §7.2).
pub const ACT_TRAFFIC_RATE_PKTS: u8 = 0x0c;
/// Sub-type 0x07: traffic-action bits (RFC 8955 §7.3).
pub const ACT_TRAFFIC_ACTION: u8 = 0x07;
/// Sub-type 0x08: route-target redirect (RFC 8955 §7.4).
pub const ACT_REDIRECT: u8 = 0x08;
/// Sub-type 0x09: DSCP marking (RFC 8955 §7.5).
pub const ACT_MARKING: u8 = 0x09;

/// traffic-action flags (RFC 8955 §7.3): bit 47 = Terminal, bit 46 = Sample.
/// When Terminal is SET the engine keeps evaluating subsequent Flow Specs;
/// when it is CLEAR, evaluation stops at this Flow Spec.
pub const TA_TERMINAL: u8 = 0x01;
/// Sample (S) bit: enables sampling and logging (RFC 8955 §7.3).
pub const TA_SAMPLE: u8 = 0x02;

/// rt-redirect-ipv6 sub-type (RFC 8956 §6.1): an IPv6-Address-Specific
/// Extended Community with type value 0x000d, encoded like the RFC 5701
/// IPv6-Address-Specific Route Target (20 octets on the wire).
pub const ACT_REDIRECT_IPV6_HI: u8 = 0x00;
/// Low octet 0x0d of type value 0x000d (RFC 8956 §6.1).
pub const ACT_REDIRECT_IPV6_LO: u8 = 0x0d;

/// Fragment bitmask operand bits (RFC 8955 §4.2.2.12, Figure 4).
pub const FRAG_DF: u8 = 0x01;
/// IsF: the packet is a fragment other than the first (offset non-zero).
pub const FRAG_ISF: u8 = 0x02;
/// FF: first fragment (offset 0 with MF set).
pub const FRAG_FF: u8 = 0x04;
/// LF: last fragment (offset non-zero with MF clear).
pub const FRAG_LF: u8 = 0x08;

/// TCP protocol number.
pub const PROTO_TCP: u8 = 6;
/// UDP protocol number.
pub const PROTO_UDP: u8 = 17;
/// ICMP protocol number.
pub const PROTO_ICMP: u8 = 1;
/// ICMPv6 protocol number.
pub const PROTO_ICMPV6: u8 = 58;

/// Address family a Flow Spec is encoded for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Family {
    /// IPv4 (AFI 1).
    #[default]
    Ipv4,
    /// IPv6 (AFI 2).
    Ipv6,
}

/// NLRI/action codec error, one variant per rejected encoding rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NlriError {
    /// A component or value ends before its declared length.
    Truncated,
    /// Component or action type/sub-type not defined by RFC 8955/8956.
    UnknownType(u8),
    /// Component types are not in strictly increasing order (RFC 8955 §4.2).
    TypeOrder,
    /// A component type appears more than once.
    DuplicateType(u8),
    /// More components than [`MAX_COMPONENTS`].
    TooManyComponents,
    /// More pairs than [`MAX_PAIRS`] in one component.
    TooManyPairs,
    /// Operator value longer than 8 octets.
    ValueTooLong,
    /// A value violates the encoding constraints.
    BadValue,
    /// A traffic rate above zero but below one per second: the data plane's
    /// integer rate model cannot express it, and its nearest neighbour is the
    /// discard-all meaning of rate 0. Rate 0 itself is legal (RFC 8955 §7.1) and
    /// stays the way to ask for a discard.
    RateBelowOne,
    /// Bad outer length framing.
    BadFraming,
    /// An empty NLRI (RFC 8955 §4.2 requires one or more components).
    Empty,
    /// A Route Distinguisher type outside 0/1/2 (RFC 4364 §4.2 defines three).
    UnknownRdType(u16),
}

impl NlriError {
    /// Human-readable description, without the offending type number.
    pub fn as_str(&self) -> &'static str {
        match self {
            NlriError::Truncated => "truncated NLRI",
            NlriError::UnknownType(_) => "unknown component type",
            NlriError::TypeOrder => "component types out of strict order",
            NlriError::DuplicateType(_) => "duplicate component type",
            NlriError::TooManyComponents => "too many components",
            NlriError::TooManyPairs => "too many {op, value} pairs in a component",
            NlriError::ValueTooLong => "operator value longer than 8 octets",
            NlriError::BadValue => "a value violates the encoding constraints",
            NlriError::RateBelowOne => {
                "a traffic rate between 0 and 1 per second is not expressible; use rate 0 to discard"
            }
            NlriError::BadFraming => "bad outer length framing",
            NlriError::Empty => "empty NLRI",
            NlriError::UnknownRdType(_) => "unknown route distinguisher type",
        }
    }
}

impl core::fmt::Display for NlriError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            NlriError::UnknownType(t) => write!(f, "unknown component type {}", t),
            NlriError::DuplicateType(t) => write!(f, "duplicate component type {}", t),
            NlriError::UnknownRdType(t) => write!(f, "unknown route distinguisher type {}", t),
            other => f.write_str(other.as_str()),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for NlriError {}

/// Prefix component operand (types 1 and 2). For IPv4 `offset` is always 0
/// and the pattern is the high `len` bits of the address. For IPv6 the
/// pattern covers bits [offset, len) of the address (RFC 8956 §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrefixSpec {
    /// Prefix length in bits.
    pub len: u8,
    /// IPv6 prefix offset in bits (always 0 for IPv4, RFC 8956 §3.1).
    pub offset: u8,
    /// Pattern bits, MSB-first, covering bits [offset, len).
    pub pattern: [u8; 16],
    /// Number of significant bytes at the start of `pattern`.
    pub pattern_len: usize,
}

/// One `{operator, value}` pair inside a non-prefix component
/// (RFC 8955 §4.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pair {
    /// Raw operator octet (end/and/len/lt/gt/eq or end/and/len/not/match).
    pub op: u8,
    /// Value as read big-endian from the wire, zero-extended to u64.
    pub value: u64,
}

impl Pair {
    /// The minimal operand length in octets that carries `value` (1/2/4/8,
    /// RFC 8955 §4.2.1.1): a value zero-extends into any wider operand, so
    /// the shortest width that fits re-decodes to the same value. The wire
    /// decode uses this to canonicalize an over-wide operand, so one policy
    /// keeps one identity no matter which width a peer encoded it in.
    pub fn minimal_len_bits(value: u64) -> u8 {
        if value <= 0xff {
            0
        } else if value <= 0xffff {
            1
        } else if value <= 0xffff_ffff {
            2
        } else {
            3
        }
    }

    /// Build a numeric pair with the operator len bits chosen to fit `value`
    /// (1/2/4/8 octets, RFC 8955 §4.2.1.1). `op_flags` carries lt/gt/eq (and
    /// OP_END when the caller builds the last pair itself).
    pub fn numeric(op_flags: u8, value: u64) -> Pair {
        Pair {
            op: op_flags | (Self::minimal_len_bits(value) << OP_LEN_SHIFT),
            value,
        }
    }

    /// Build a bitmask pair (1-octet for masks <= 0xff, else 2 octets;
    /// fragment masks MUST be 1 octet per §4.2.2.12).
    pub fn mask(op_flags: u8, mask: u64) -> Pair {
        let len_bits = if mask <= 0xff { 0 } else { 1 };
        Pair {
            op: op_flags | (len_bits << OP_LEN_SHIFT),
            value: mask,
        }
    }

    /// Build a numeric pair with an explicit operand width. Use this where a
    /// fixed `len` field is required or recommended — notably the RFC 8956
    /// §3.7 flow label, which SHOULD be encoded as 4 octets. `op_flags` must
    /// not carry len bits (they are replaced); `len_octets` must be 1, 2, 4
    /// or 8, and the build fails with [`NlriError::BadValue`] for any other
    /// width or with [`NlriError::ValueTooLong`] when `value` does not fit.
    pub fn numeric_exact(op_flags: u8, value: u64, len_octets: usize) -> Result<Pair, NlriError> {
        let len_bits = match len_octets {
            1 => 0u8,
            2 => 1,
            4 => 2,
            8 => 3,
            _ => return Err(NlriError::BadValue),
        };
        if len_octets < 8 && value >> (8 * len_octets) != 0 {
            return Err(NlriError::ValueTooLong);
        }
        Ok(Pair {
            op: (op_flags & !OP_LEN_MASK) | (len_bits << OP_LEN_SHIFT),
            value,
        })
    }

    /// Set the end-of-list bit (last pair of a component).
    pub fn end(mut self) -> Pair {
        self.op |= OP_END;
        self
    }
}

/// One semantic component: a type plus either a prefix operand (types 1/2)
/// or a list of {op, value} pairs (RFC 8955 §4.2: a component type appears
/// at most once; multiple match values are expressed as pairs within it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComponentSpec {
    /// Component type number (one of the `T_*` constants).
    pub typ: u8,
    /// Prefix operand, meaningful only for the prefix types.
    pub prefix: PrefixSpec,
    /// Pair list; only the first `pair_count` entries are meaningful.
    pub pairs: [Pair; MAX_PAIRS],
    /// Number of used entries in `pairs`.
    pub pair_count: usize,
}

impl ComponentSpec {
    /// Build a prefix component (types 1/2) around `prefix`.
    pub fn prefix(typ: u8, prefix: PrefixSpec) -> Self {
        ComponentSpec {
            typ,
            prefix,
            pairs: [Pair { op: 0, value: 0 }; MAX_PAIRS],
            pair_count: 0,
        }
    }

    /// Build a pair component from `pairs`, canonicalising the operator
    /// octets (dropping reserved bits and a leading AND) and rejecting more
    /// than [`MAX_PAIRS`] entries. A type that encodes bitmask_op only
    /// (TCP flags, fragment) also rejects a set numeric `lt` bit, which its
    /// operator format leaves reserved.
    pub fn pairs(typ: u8, pairs: &[Pair]) -> Result<Self, NlriError> {
        if pairs.len() > MAX_PAIRS {
            return Err(NlriError::TooManyPairs);
        }
        let mut out = [Pair { op: 0, value: 0 }; MAX_PAIRS];
        out[..pairs.len()].copy_from_slice(pairs);
        // Canonical operator bytes: the reserved bit is dropped ("MUST be
        // ignored during decoding", §4.2.1.1/§4.2.1.2) and the first pair
        // never carries the AND bit, so stored entries, re-encoded NLRI and
        // the memcmp ordering all stay normalized. Types 9 and 12 are
        // bitmask_op-only (§4.2.2.9/§4.2.2.12), so a set `lt` position there
        // is a numeric operator they cannot carry and is rejected rather
        // than reinterpreted by the bitmask matcher.
        for (i, pair) in out[..pairs.len()].iter_mut().enumerate() {
            pair.op &= !OP_RESERVED;
            if (typ == T_TCP_FLAGS || typ == T_FRAGMENT) && pair.op & OP_BITMASK_RESERVED != 0 {
                return Err(NlriError::BadValue);
            }
            if i == 0 {
                pair.op &= !OP_AND;
            }
        }
        Ok(ComponentSpec {
            typ,
            prefix: PrefixSpec {
                len: 0,
                offset: 0,
                pattern: [0; 16],
                pattern_len: 0,
            },
            pairs: out,
            pair_count: pairs.len(),
        })
    }

    /// True when the component carries a prefix operand (types 1 and 2).
    pub fn is_prefix(&self) -> bool {
        self.typ == T_DST_PREFIX || self.typ == T_SRC_PREFIX
    }

    /// Operator value length in octets for a pair (1 << len bits).
    pub fn pair_value_len(op: u8) -> usize {
        1usize << ((op & OP_LEN_MASK) >> OP_LEN_SHIFT)
    }
}

/// A decoded Flow Specification: strictly type-ordered components
/// (RFC 8955 §4.2) with the family they were parsed under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flowspec {
    /// Address family the NLRI was decoded under.
    pub family: Family,
    /// Components in strict type order; only the first `count` are
    /// meaningful.
    pub components: [ComponentSpec; MAX_COMPONENTS],
    /// Number of used entries in `components`.
    pub count: usize,
}

impl Flowspec {
    /// Create an empty (component-less) Flow Spec for `family`.
    pub fn empty(family: Family) -> Self {
        Flowspec {
            family,
            components: [ComponentSpec::prefix(
                0,
                PrefixSpec {
                    len: 0,
                    offset: 0,
                    pattern: [0; 16],
                    pattern_len: 0,
                },
            ); MAX_COMPONENTS],
            count: 0,
        }
    }

    /// Append a component in caller-supplied order; fails with
    /// [`NlriError::TooManyComponents`] past [`MAX_COMPONENTS`].
    pub fn push(&mut self, comp: ComponentSpec) -> Result<(), NlriError> {
        if self.count >= MAX_COMPONENTS {
            return Err(NlriError::TooManyComponents);
        }
        self.components[self.count] = comp;
        self.count += 1;
        Ok(())
    }

    /// Iterate the used components in type order.
    pub fn iter(&self) -> impl Iterator<Item = &ComponentSpec> {
        self.components[..self.count].iter()
    }
}

/// A VPN Flow Specification (AFI 1 or 2, SAFI 134): the RFC 8955 §8 NLRI
/// adds an 8-octet Route Distinguisher ahead of the §4.2 components.
///
/// This is deliberately not a [`Family`]: the RD is not an address family but
/// the VPN scope the rule applies in, and no data-plane rule can carry that
/// scope (the FS-FIB entry keys one global table). The two-family entry points
/// therefore never decode these bytes, and a VPN rule is only reachable
/// through this type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VpnFlowspec {
    /// The VPN scope the components apply in (RFC 8955 §8).
    pub rd: Rd,
    /// The §4.2 components, decoded under their address family.
    pub flowspec: Flowspec,
}

/// Route Distinguisher length in octets (RFC 8955 §8 Figure 7).
pub const RD_LEN: usize = 8;

/// The 8-octet Route Distinguisher that prefixes a VPN Flow Specification
/// NLRI (RFC 8955 §8).
///
/// The encoding is the RFC 4364 §4.2 one: a 2-octet type field followed by
/// the type's administrator and assigned fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rd {
    /// Type 0: 2-octet AS number and a 4-octet assigned value.
    As2 {
        /// 2-octet AS number.
        asn: u16,
        /// 4-octet assigned value.
        assigned: u32,
    },
    /// Type 1: 4-octet IPv4 address and a 2-octet assigned value.
    Ipv4 {
        /// 4-octet administrator address.
        addr: [u8; 4],
        /// 2-octet assigned value.
        assigned: u16,
    },
    /// Type 2: 4-octet AS number and a 2-octet assigned value.
    As4 {
        /// 4-octet AS number.
        asn: u32,
        /// 2-octet assigned value.
        assigned: u16,
    },
}

impl Rd {
    /// Decode the RD at the start of `bytes`. Any type other than 0, 1 and 2
    /// is rejected: RFC 8955 §8 defers the encoding to RFC 4364 §4.2, which
    /// defines exactly these three.
    pub fn parse(bytes: &[u8]) -> Result<Rd, NlriError> {
        if bytes.len() < RD_LEN {
            return Err(NlriError::Truncated);
        }
        let typ = u16::from_be_bytes([bytes[0], bytes[1]]);
        Ok(match typ {
            0 => Rd::As2 {
                asn: u16::from_be_bytes([bytes[2], bytes[3]]),
                assigned: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            },
            1 => Rd::Ipv4 {
                addr: [bytes[2], bytes[3], bytes[4], bytes[5]],
                assigned: u16::from_be_bytes([bytes[6], bytes[7]]),
            },
            2 => Rd::As4 {
                asn: u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]),
                assigned: u16::from_be_bytes([bytes[6], bytes[7]]),
            },
            other => return Err(NlriError::UnknownRdType(other)),
        })
    }

    /// Encode the RD into the first [`RD_LEN`] octets of `out`.
    pub fn write(&self, out: &mut [u8]) -> Result<(), NlriError> {
        if out.len() < RD_LEN {
            return Err(NlriError::Truncated);
        }
        out[..2].copy_from_slice(
            &match self {
                Rd::As2 { .. } => 0u16,
                Rd::Ipv4 { .. } => 1,
                Rd::As4 { .. } => 2,
            }
            .to_be_bytes(),
        );
        match *self {
            Rd::As2 { asn, assigned } => {
                out[2..4].copy_from_slice(&asn.to_be_bytes());
                out[4..8].copy_from_slice(&assigned.to_be_bytes());
            }
            Rd::Ipv4 { addr, assigned } => {
                out[2..6].copy_from_slice(&addr);
                out[6..8].copy_from_slice(&assigned.to_be_bytes());
            }
            Rd::As4 { asn, assigned } => {
                out[2..6].copy_from_slice(&asn.to_be_bytes());
                out[6..8].copy_from_slice(&assigned.to_be_bytes());
            }
        }
        Ok(())
    }
}

impl core::fmt::Display for Rd {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Rd::As2 { asn, assigned } => write!(f, "{asn}:{assigned}"),
            Rd::As4 { asn, assigned } => write!(f, "{asn}:{assigned}"),
            Rd::Ipv4 { addr, assigned } => {
                write!(f, "{}:{assigned}", core::net::Ipv4Addr::from(*addr))
            }
        }
    }
}

/// Structured traffic filtering action (RFC 8955 §7).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum FsAction {
    /// 0x8006, IEEE float bytes/sec; 0 means discard (§7.1).
    TrafficRate {
        /// Rate limit in bytes per second; 0 means discard.
        bytes_per_sec: f32,
    },
    /// 0x800c, IEEE float packets/sec; 0 means discard (§7.2).
    TrafficRatePackets {
        /// Rate limit in packets per second; 0 means discard.
        pps: f32,
    },
    /// 0x8007 sample/terminal bits (§7.3).
    TrafficAction {
        /// Terminal (T) bit: set keeps evaluating subsequent Flow Specs.
        terminal: bool,
        /// Sample (S) bit: enables sampling and logging.
        sample: bool,
    },
    /// 0x8008 / 0x8108 / 0x8208 route-target redirect (§7.4).
    Redirect(RedirectTarget),
    /// 0x8009 DSCP remark (§7.5).
    Marking {
        /// DSCP value to remark.
        dscp: u8,
    },
}

/// Route-target encoding carried by the redirect action
/// (RFC 8955 §7.4, RFC 8956 §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedirectTarget {
    /// 0x8008: 2-octet AS + 4-octet local administrator value.
    As2 {
        /// 2-octet AS number.
        asn: u16,
        /// 4-octet local administrator value.
        local: u32,
    },
    /// 0x8108: 4-octet IPv4 address + 2-octet local value.
    Ipv4 {
        /// 4-octet IPv4 address.
        addr: [u8; 4],
        /// 2-octet local value.
        local: u16,
    },
    /// 0x8208: 4-octet AS + 2-octet local value.
    As4 {
        /// 4-octet AS number.
        asn: u32,
        /// 2-octet local value.
        local: u16,
    },
    /// 0x000d (RFC 8956 §6.1): 16-octet IPv6 address + 2-octet local value.
    Ipv6 {
        /// 16-octet IPv6 address.
        addr: [u8; 16],
        /// 2-octet local value.
        local: u16,
    },
}

/// Evaluate one numeric comparison pair per Table 1 (lt,gt,eq bit combos).
pub fn numeric_pair_matches(op: u8, data: u64, value: u64) -> bool {
    let lt = op & OP_LT != 0;
    let gt = op & OP_GT != 0;
    let eq = op & OP_EQ != 0;
    let (lt_r, gt_r, eq_r) = (data < value, data > value, data == value);
    (lt && lt_r) || (gt && gt_r) || (eq && eq_r)
}

/// Evaluate one bitmask pair per §4.2.1.2: match bit => (data & value) == value,
/// else (data & value) != 0; NOT bit inverts the result.
pub fn bitmask_pair_matches(op: u8, data: u64, value: u64) -> bool {
    let masked = data & value;
    let m = if op & OP_MATCH != 0 {
        masked == value
    } else {
        masked != 0
    };
    if op & OP_NOT != 0 {
        !m
    } else {
        m
    }
}

/// Fold a component's pair list: AND binds tighter than OR (RFC 8955 §4.2.1.1).
/// `matches` yields the per-pair result.
pub fn fold_pairs(pairs: &[Pair], mut matches: impl FnMut(&Pair) -> bool) -> bool {
    let mut acc = false;
    let mut group = true;
    for (i, p) in pairs.iter().enumerate() {
        let m = matches(p);
        if i == 0 {
            group = m;
        } else if p.op & OP_AND != 0 {
            group = group && m;
        } else {
            acc = acc || group;
            group = m;
        }
    }
    acc || group
}

fn memcmp_order(a: &[u8], b: &[u8]) -> Ordering {
    // RFC 8955 §5.1: compare as memcmp; with a common equal prefix the
    // LONGER string has higher precedence.
    let common = a.len().min(b.len());
    let c = a[..common].cmp(&b[..common]);
    if c != Ordering::Equal {
        return c;
    }
    b.len().cmp(&a.len())
}

fn bits_of(buf: &[u8], bit_index: usize) -> bool {
    // get-based: bit_index derives from map bytes and is not provably within
    // the buffer, so direct indexing would emit a panic tail that check_cfg
    // rejects in bpf2bpf subprograms. Bits past the end read as 0.
    match buf.get(bit_index / 8) {
        Some(&b) => b & (0x80 >> (bit_index % 8)) != 0,
        None => false,
    }
}

/// Prefix comparison for ordering (RFC 8955 §5.1, RFC 8956 §4): unequal IPv6
/// offsets first (lowest offset wins), then containment (more specific wins),
/// otherwise the lowest address/pattern value wins (memcmp on pattern bytes).
pub fn cmp_prefix(a: &PrefixSpec, b: &PrefixSpec) -> Ordering {
    if a.offset != b.offset {
        return a.offset.cmp(&b.offset);
    }
    let common_bits = (a.len.min(b.len) - a.offset) as usize;
    for i in 0..common_bits {
        let ab = bits_of(&a.pattern, i);
        let bb = bits_of(&b.pattern, i);
        if ab != bb {
            return ab.cmp(&bb);
        }
    }
    // Common bits equal: the more specific (longer) prefix has precedence.
    b.len.cmp(&a.len)
}

/// Encode a non-prefix component body (operator and value octets as on the
/// wire) for the memcmp-based ordering of RFC 8955 §5.1. Returns the written
/// length. `buf` must be at least 9 * MAX_PAIRS bytes.
pub fn encode_component_body(comp: &ComponentSpec, buf: &mut [u8]) -> usize {
    let mut n = 0;
    for p in comp.pairs[..comp.pair_count].iter() {
        buf[n] = p.op;
        n += 1;
        let vl = ComponentSpec::pair_value_len(p.op);
        for i in 0..vl {
            buf[n + i] = (p.value >> (8 * (vl - 1 - i))) as u8;
        }
        n += vl;
    }
    n
}

/// Total order of two Flow Specs per RFC 8955 §5.1 (+ RFC 8956 §4 offset
/// rule). `Less` means `a` has higher precedence (is evaluated first).
/// Lists are strictly type-ordered, so positional comparison applies; a
/// missing component at the first divergence loses (its "type" is +inf).
pub fn cmp_precedence(a: &Flowspec, b: &Flowspec) -> Ordering {
    if a.family != b.family {
        return a.family.cmp(&b.family);
    }
    let mut ord = Ordering::Equal;
    let mut body_a = [0u8; 9 * MAX_PAIRS];
    let mut body_b = [0u8; 9 * MAX_PAIRS];
    let n = a.count.max(b.count);
    for i in 0..n {
        let in_a = i < a.count;
        let in_b = i < b.count;
        if in_a && !in_b {
            return Ordering::Less;
        }
        if !in_a && in_b {
            return Ordering::Greater;
        }
        let (ca, cb) = (&a.components[i], &b.components[i]);
        {
            if ca.typ != cb.typ {
                return ca.typ.cmp(&cb.typ);
            }
            ord = if ca.is_prefix() {
                cmp_prefix(&ca.prefix, &cb.prefix)
            } else {
                let la = encode_component_body(ca, &mut body_a);
                let lb = encode_component_body(cb, &mut body_b);
                memcmp_order(&body_a[..la], &body_b[..lb])
            };
            if ord != Ordering::Equal {
                return ord;
            }
        }
    }
    ord
}

/// True when `outer` contains `inner` (outer.len <= inner.len and the first
/// outer.len bits of both patterns agree).
pub fn prefix_contains(outer: &PrefixSpec, inner: &PrefixSpec) -> bool {
    if outer.len > inner.len {
        return false;
    }
    let bits = outer.len as usize;
    (0..bits).all(|i| bits_of(&outer.pattern, i) == bits_of(&inner.pattern, i))
}

/// Compare `addr` bits [start, end) against `pattern` bits [0, end-start).
pub fn prefix_bits_match(addr: &[u8; 16], start: u8, end: u8, pattern: &[u8; 16]) -> bool {
    // Compare addr bits [start, end) against pattern bits [0, end-start) with
    // constant shift/mask arithmetic (width <= 128, every shift < 128, so no
    // panic tail for check_cfg): a per-bit loop over map-derived start/end
    // made the verifier treat every iteration as a fresh state until its
    // 1M-insn limit. IPv4 prefixes (start 0, width <= 32) take a u32 path:
    // the u128 form's double-register shifts dominated the verifier's walk.
    // Both windows are LSB-aligned before comparing; bits past the width read
    // as 0 on both sides, and a window wholly past the address only matches
    // an all-zero pattern window.
    let width = (end as usize).saturating_sub(start as usize).min(128);
    if width == 0 {
        return true;
    }
    if start == 0 && width <= 32 {
        let mask = u32::MAX << (32 - width as u32);
        let a = u32::from_be_bytes([addr[0], addr[1], addr[2], addr[3]]);
        let p = u32::from_be_bytes([pattern[0], pattern[1], pattern[2], pattern[3]]);
        return (a & mask) == (p & mask);
    }
    let mask = if width >= 128 {
        u128::MAX
    } else {
        (1u128 << width) - 1
    };
    let hi = 128usize.saturating_sub(start as usize);
    let addr_window = if hi == 0 {
        0
    } else {
        (u128::from_be_bytes(*addr) >> hi.saturating_sub(width)) & mask
    };
    let pattern_window = (u128::from_be_bytes(*pattern) >> (128 - width)) & mask;
    addr_window == pattern_window
}

/// The RFC 1624 incremental IPv4 checksum update for a TOS-byte rewrite.
/// Only the TOS byte (the low half of the header's first 16-bit word)
/// changes, so the header sum shifts by `new_tos - old_tos` in ones-
/// complement arithmetic and every other word — IP options included —
/// cancels out: the old checksum already encodes their contribution.
/// `old_cksum` must be the header's current checksum field.
pub fn ipv4_checksum_delta(old_cksum: u16, old_tos: u8, new_tos: u8) -> u16 {
    let h = i32::from(!old_cksum) + i32::from(new_tos) - i32::from(old_tos);
    // The ones-complement sum can go slightly negative; -1 ≡ 0xfffe.
    let h = h + ((h < 0) as i32) * 0xffff;
    // h <= 0x100fe, so one end-around fold is exact.
    let h = (h & 0xffff) + (h >> 16);
    !(h as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_checksum_delta_matches_a_full_recompute() {
        // Reference: the RFC 1071 full checksum over a zeroed checksum field.
        fn full_checksum(header: &[u8]) -> u16 {
            let mut sum = 0u32;
            for i in (0..header.len()).step_by(2) {
                sum += u32::from(u16::from_be_bytes([header[i], header[i + 1]]));
            }
            while sum >> 16 != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            !(sum as u16)
        }
        // A 24-byte optioned header (IHL=6) with TOS 0 and a valid checksum.
        let mut header = vec![0u8; 24];
        header[0] = 0x46;
        header[9] = 17;
        header[20..24].copy_from_slice(&[0x01, 0x01, 0x01, 0x01]);
        let old_cksum = full_checksum(&header);
        let old_tos = header[1];
        for &new_tos in &[0u8, 1, 4, 0x80, 0xb8, 0xff] {
            let expected = {
                let mut h = header.clone();
                h[1] = new_tos;
                full_checksum(&h)
            };
            assert_eq!(
                ipv4_checksum_delta(old_cksum, old_tos, new_tos),
                expected,
                "new_tos={new_tos}"
            );
        }
        // An unchanged TOS leaves the checksum untouched (idempotent marks).
        assert_eq!(ipv4_checksum_delta(old_cksum, old_tos, old_tos), old_cksum);
        // Negative deltas (a mark that LOWERS the DSCP) take the -k + 0xffff
        // branch inside the delta: pin them against the full recompute too.
        let lowering = 0xb8u8;
        let lowering_cksum = {
            let mut h = header.clone();
            h[1] = lowering;
            full_checksum(&h)
        };
        for &new_tos in &[0u8, 4, 0x30, 0xb8] {
            let expected = {
                let mut h = header.clone();
                h[1] = new_tos;
                full_checksum(&h)
            };
            assert_eq!(
                ipv4_checksum_delta(lowering_cksum, lowering, new_tos),
                expected,
                "new_tos={new_tos}"
            );
        }
        // The delta stays linear for arbitrary (even wrong) old sums.
        for &cksum in &[0u16, 1, 0x8000, 0xffff] {
            let h = i32::from(!cksum) + 0x30;
            let h = h + ((h < 0) as i32) * 0xffff;
            let h = (h & 0xffff) + (h >> 16);
            assert_eq!(
                ipv4_checksum_delta(cksum, 0, 0x30),
                !(h as u16),
                "cksum={cksum:#06x}"
            );
        }
    }

    // RFC 8955 §4.2.1.1 Table 1: all eight lt/gt/eq combinations.
    #[test]
    fn numeric_table1_combinations() {
        let cases: &[(u8, u64, u64, bool)] = &[
            (0x00, 5, 9, false), // 0,0,0 => false
            (OP_EQ, 5, 5, true), // ==
            (OP_EQ, 5, 6, false),
            (OP_GT, 6, 5, true), // >
            (OP_GT, 5, 5, false),
            (OP_GT | OP_EQ, 5, 5, true), // >=
            (OP_GT | OP_EQ, 4, 5, false),
            (OP_LT, 4, 5, true), // <
            (OP_LT, 5, 5, false),
            (OP_LT | OP_EQ, 5, 5, true), // <=
            (OP_LT | OP_EQ, 6, 5, false),
            (OP_LT | OP_GT, 5, 6, true), // !=
            (OP_LT | OP_GT, 6, 6, false),
            (OP_LT | OP_GT | OP_EQ, 42, 99, true), // 1,1,1 => true
        ];
        for &(op, data, value, want) in cases {
            assert_eq!(
                numeric_pair_matches(op, data, value),
                want,
                "op={:#x} data={} value={}",
                op,
                data,
                value
            );
        }
    }

    #[test]
    fn bitmask_match_and_not() {
        // match bit set: (data & value) == value
        assert!(bitmask_pair_matches(OP_MATCH, 0b1010, 0b0010));
        assert!(!bitmask_pair_matches(OP_MATCH, 0b1000, 0b0010));
        // match bit clear: any bit in common
        assert!(!bitmask_pair_matches(0, 0b1000, 0b0010));
        assert!(bitmask_pair_matches(0, 0b1010, 0b0010));
        // NOT inverts: with no bit in common, NOT(any-bit-set) = true
        assert!(bitmask_pair_matches(OP_MATCH | OP_NOT, 0b1000, 0b0010));
        assert!(bitmask_pair_matches(OP_NOT, 0b0000, 0b0010));
        assert!(!bitmask_pair_matches(OP_NOT, 0b1010, 0b0010));
    }

    // RFC 8955 §4.2.2.9/§4.2.2.12 define types 9 and 12 as bitmask_op-only, so
    // bit 0x04 — numeric_op's `lt` and bitmask_op's second reserved-zero bit —
    // cannot belong to a conforming pair. The evaluator reads these types with
    // the bitmask matcher, which has no `lt` at all, so accepting the bit would
    // silently turn a numeric comparison into a different mask test; the
    // decode refuses it instead. Bits 0x02 and 0x01 are not refused: bitmask_op
    // defines those same positions as NOT and M, so their bytes are legal
    // bitmask encodings and a numeric intent cannot be told from them.
    #[test]
    fn bitmask_components_refuse_the_numeric_lt_bit() {
        for typ in [T_TCP_FLAGS, T_FRAGMENT] {
            for op in [0x04u8, 0x05, 0x06, 0x07, 0x84, 0x85, 0xc5, 0x97] {
                assert_eq!(
                    ComponentSpec::pairs(typ, &[Pair { op, value: 0x02 }]).unwrap_err(),
                    NlriError::BadValue,
                    "typ={typ} op={op:#04x} must be refused, not reinterpreted"
                );
            }
        }
        // the same operator octets reach the same verdict through the wire
        // decode of a one-pair fragment and a one-pair TCP flags component
        for framed in [
            &[0x03u8, 0x0c, 0x84, 0x02][..],
            &[0x03, 0x09, 0x84, 0x02][..],
            &[0x04, 0x09, 0x97, 0x02, 0x01][..],
        ] {
            assert_eq!(
                crate::nlri::parse_nlri_frame(framed, Family::Ipv4).unwrap_err(),
                NlriError::BadValue,
                "framed={framed:02x?}"
            );
        }
    }

    // The bitmask_op shapes RFC 8955 §4.2.1.2 defines still decode for types 9
    // and 12 — any-of (m=0), match-all (m=1) and both NOT forms — and the
    // matcher keeps reading them as the sender wrote them.
    #[test]
    fn bitmask_components_still_decode_bitmask_shapes() {
        use crate::nlri::parse_nlri_frame;
        // {type 12, op, mask 0x02}: every not/m combination, with END set
        for (op, data, want) in [
            (0x80u8, 0x02u8, true), // m=0: any bit of the mask set
            (0x80, 0x01, false),
            (0x81, 0x02, true), // m=1: every mask bit set
            (0x81, 0x03, true),
            (0x81, 0x01, false),
            (0x82, 0x01, true), // NOT of m=0
            (0x82, 0x02, false),
            (0x83, 0x01, true), // NOT of m=1
            (0x83, 0x03, false),
        ] {
            let framed = [0x03, 0x0c, op, 0x02];
            let (fs, consumed) = parse_nlri_frame(&framed, Family::Ipv4).unwrap();
            assert_eq!(consumed, framed.len());
            let pair = fs.components[0].pairs[0];
            assert_eq!(pair.op, op, "op={op:#04x}");
            assert_eq!(pair.value, 0x02);
            assert_eq!(
                bitmask_pair_matches(pair.op, u64::from(data), pair.value),
                want,
                "op={op:#04x} data={data:#04x}"
            );
        }
        // the two-octet TCP flag form (len=01) stays available
        let framed = [0x04, 0x09, 0x91, 0x01, 0x02];
        let (fs, consumed) = parse_nlri_frame(&framed, Family::Ipv4).unwrap();
        assert_eq!(consumed, framed.len());
        assert_eq!(fs.components[0].pairs[0].op, 0x91);
        assert_eq!(ComponentSpec::pair_value_len(0x91), 2);
        // an AND-joined second pair keeps its join bit (the first pair has no
        // END, the last one carries it with the join)
        let framed = [0x05, 0x09, 0x01, 0x02, 0xc1, 0x10];
        let (fs, consumed) = parse_nlri_frame(&framed, Family::Ipv4).unwrap();
        assert_eq!(consumed, framed.len());
        assert_eq!(fs.components[0].pair_count, 2);
        assert_eq!(fs.components[0].pairs[0].op, OP_MATCH);
        assert_eq!(fs.components[0].pairs[1].op, OP_END | OP_AND | OP_MATCH);
        // the reserved bit shared with numeric_op (0x08) is still ignored
        let framed = [0x03, 0x09, 0x88, 0x02];
        let (fs, consumed) = parse_nlri_frame(&framed, Family::Ipv4).unwrap();
        assert_eq!(consumed, framed.len());
        assert_eq!(fs.components[0].pairs[0].op, OP_END);
    }

    // RFC 8955 §4.2.1.1: "The AND operator has higher priority than OR".
    #[test]
    fn fold_pairs_and_binds_tighter_than_or() {
        let mk = |op: u8, v: u64| Pair { op, value: v };
        // p1 OR (p2 AND p3): value 1 OR (value 2 AND value 3)
        let pairs = [mk(OP_EQ, 1), mk(OP_AND | OP_EQ, 2), mk(OP_EQ, 3)];
        // data=2: first group: p1 (2==1)=false AND p2 (2==2)=true => false; OR p3 (2==3)=false => false
        assert!(!fold_pairs(&pairs, |p| numeric_pair_matches(
            p.op, 2, p.value
        )));
        // data=3: group false OR p3 true => true
        assert!(fold_pairs(&pairs, |p| numeric_pair_matches(
            p.op, 3, p.value
        )));
        // data=1: p1 true AND p2 (1==2) false => false, OR false => false (AND binds!)
        assert!(!fold_pairs(&pairs, |p| numeric_pair_matches(
            p.op, 1, p.value
        )));
        // without the AND bit: 1 OR 2 OR 3 => data 1 matches
        let ors = [mk(OP_EQ, 1), mk(OP_EQ, 2), mk(OP_EQ, 3)];
        assert!(fold_pairs(&ors, |p| numeric_pair_matches(p.op, 1, p.value)));
    }

    // RFC 8955 §5.1: nested prefixes - more specific has higher precedence.
    #[test]
    fn precedence_nested_prefix_more_specific_wins() {
        let mk_fs = |comps: &[ComponentSpec]| {
            let mut fs = Flowspec::empty(Family::Ipv4);
            for c in comps {
                fs.push(*c).unwrap();
            }
            fs
        };
        let pfx = |_typ: u8, len: u8, hi: u8| PrefixSpec {
            len,
            offset: 0,
            pattern: [hi, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            pattern_len: (len as usize).div_ceil(8),
        };
        let a = mk_fs(&[ComponentSpec::prefix(
            T_DST_PREFIX,
            pfx(T_DST_PREFIX, 8, 10),
        )]);
        let b = mk_fs(&[ComponentSpec::prefix(
            T_DST_PREFIX,
            pfx(T_DST_PREFIX, 16, 10),
        )]);
        // b (10.x/16) is more specific than a (10/8) => b first
        assert_eq!(cmp_precedence(&a, &b), Ordering::Greater);
        assert_eq!(cmp_precedence(&b, &a), Ordering::Less);
    }

    // RFC 8955 §5.1: non-nested prefixes - lowest IP value wins.
    #[test]
    fn precedence_prefix_lowest_ip_value() {
        let pfx = |len: u8, p0: u8, p1: u8| PrefixSpec {
            len,
            offset: 0,
            pattern: [p0, p1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            pattern_len: (len as usize).div_ceil(8),
        };
        let lo = ComponentSpec::prefix(T_DST_PREFIX, pfx(16, 10, 0));
        let hi = ComponentSpec::prefix(T_DST_PREFIX, pfx(16, 10, 1));
        assert_eq!(cmp_prefix(&lo.prefix, &hi.prefix), Ordering::Less);
        assert_eq!(cmp_prefix(&hi.prefix, &lo.prefix), Ordering::Greater);
    }

    // RFC 8955 §5.1: type divergence - lower numeric type wins.
    #[test]
    fn precedence_lower_type_wins() {
        let proto = |v: u64| {
            ComponentSpec::pairs(
                T_IP_PROTOCOL,
                &[Pair {
                    op: OP_EQ,
                    value: v,
                }],
            )
            .unwrap()
        };
        let port = |v: u64| {
            ComponentSpec::pairs(
                T_PORT,
                &[Pair {
                    op: OP_EQ,
                    value: v,
                }],
            )
            .unwrap()
        };
        let mut a = Flowspec::empty(Family::Ipv4);
        a.push(proto(6)).unwrap();
        let mut b = Flowspec::empty(Family::Ipv4);
        b.push(port(25)).unwrap();
        assert_eq!(cmp_precedence(&a, &b), Ordering::Less);
        assert_eq!(cmp_precedence(&b, &a), Ordering::Greater);
    }

    // RFC 8955 §5.1: at a divergence the FS that still HAS the (lower) type
    // wins over the FS that ran out of components.
    #[test]
    fn precedence_longer_list_wins_on_common_prefix() {
        let dst = |len: u8| {
            ComponentSpec::prefix(
                T_DST_PREFIX,
                PrefixSpec {
                    len,
                    offset: 0,
                    pattern: [192, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    pattern_len: 3,
                },
            )
        };
        let proto = ComponentSpec::pairs(
            T_IP_PROTOCOL,
            &[Pair {
                op: OP_EQ,
                value: 6,
            }],
        )
        .unwrap();
        let mut a = Flowspec::empty(Family::Ipv4);
        a.push(dst(24)).unwrap();
        a.push(proto).unwrap();
        let mut b = Flowspec::empty(Family::Ipv4);
        b.push(dst(24)).unwrap();
        assert_eq!(cmp_precedence(&a, &b), Ordering::Less);
        assert_eq!(cmp_precedence(&b, &a), Ordering::Greater);
    }

    // RFC 8955 §5.1 memcmp rule: common prefix equal => longer wins.
    #[test]
    fn precedence_memcmp_longer_value_wins() {
        let ports = |vals: &[u64]| {
            let pairs: Vec<Pair> = vals
                .iter()
                .map(|&v| Pair {
                    op: OP_EQ,
                    value: v,
                })
                .collect();
            ComponentSpec::pairs(T_PORT, &pairs).unwrap()
        };
        let a = ports(&[80]);
        let b = ports(&[80, 8080]);
        let mut fa = Flowspec::empty(Family::Ipv4);
        fa.push(a).unwrap();
        let mut fb = Flowspec::empty(Family::Ipv4);
        fb.push(b).unwrap();
        assert_eq!(cmp_precedence(&fa, &fb), Ordering::Greater);
        // memcmp ordering for differing first bytes: lower wins
        let c = ports(&[22]);
        let mut fc = Flowspec::empty(Family::Ipv4);
        fc.push(c).unwrap();
        assert_eq!(cmp_precedence(&fc, &fa), Ordering::Less);
    }

    // RFC 8956 §4: unequal IPv6 prefix offsets - the lowest offset wins.
    #[test]
    fn precedence_v6_lower_offset_wins() {
        let p6 = |len: u8, off: u8| PrefixSpec {
            len,
            offset: off,
            pattern: [0xaa, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            pattern_len: ((len - off) as usize).div_ceil(8),
        };
        let a = ComponentSpec::prefix(T_DST_PREFIX, p6(96, 32));
        let b = ComponentSpec::prefix(T_DST_PREFIX, p6(96, 64));
        assert_eq!(cmp_prefix(&a.prefix, &b.prefix), Ordering::Less);
        assert_eq!(cmp_prefix(&b.prefix, &a.prefix), Ordering::Greater);
    }

    #[test]
    fn prefix_matching_bit_ranges() {
        let mut addr = [0u8; 16];
        addr[0] = 0b1010_0000;
        let mut pattern = [0u8; 16];
        pattern[0] = 0b1010_0000;
        assert!(prefix_bits_match(&addr, 0, 4, &pattern));
        // pattern bit 4 set, addr bit 4 clear
        pattern[0] = 0b1010_1000;
        assert!(!prefix_bits_match(&addr, 0, 5, &pattern));
        // bits [4, 8) of 0b1010_0000 are zero
        pattern[0] = 0b0000_0000;
        assert!(prefix_bits_match(&addr, 4, 8, &pattern));
        assert!(!prefix_bits_match(&addr, 0, 8, &pattern));
    }

    #[test]
    fn prefix_containment() {
        let outer = PrefixSpec {
            len: 8,
            offset: 0,
            pattern: [10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            pattern_len: 1,
        };
        let inner = PrefixSpec {
            len: 24,
            offset: 0,
            pattern: [10, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            pattern_len: 3,
        };
        assert!(prefix_contains(&outer, &inner));
        assert!(!prefix_contains(&inner, &outer));
    }

    // RFC 8956 §3.7: a flow-label value SHOULD be encoded as 4 octets
    // (len=10); numeric_exact forces the width and rejects a value that does
    // not fit it.
    #[test]
    fn numeric_exact_forces_the_operand_width() {
        use crate::nlri::write_nlri;
        let p = Pair::numeric_exact(OP_EQ, 5, 4).unwrap().end();
        assert_eq!(p.op, OP_END | (2 << OP_LEN_SHIFT) | OP_EQ);
        let mut fs = Flowspec::empty(Family::Ipv6);
        fs.push(ComponentSpec::pairs(T_FLOW_LABEL, &[p]).unwrap())
            .unwrap();
        let mut out = [0u8; 32];
        let n = write_nlri(&fs, &mut out).unwrap();
        assert_eq!(&out[..n], &[0x0d, 0xa1, 0x00, 0x00, 0x00, 0x05]);
        assert!(Pair::numeric_exact(OP_EQ, 0x1_0000_0000, 4).is_err());
        assert!(Pair::numeric_exact(OP_EQ, 1, 3).is_err());
    }
}
