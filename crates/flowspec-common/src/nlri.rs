//! NLRI codec for IPv4 (RFC 8955 §4) and IPv6 (RFC 8956 §3) Flow Specs, the
//! RD-framed VPN form (RFC 8955 §8, AFI 1/2 SAFI 134), plus the
//! extended-community action codec (RFC 8955 §7, Table 8).
//!
//! Decoding is strict: truncation, unknown types, type-order violations and
//! duplicate types are rejected (RFC 8955 §4.2: "Components MUST follow
//! strict type ordering by increasing numerical order. A given component
//! type MAY (exactly once) be present").

use crate::wire::*;

const OUTER_LEN_SINGLE_MAX: usize = 239;
const OUTER_LEN_EXT_FLAG: u8 = 0xf0;

fn read_be(buf: &[u8], n: usize) -> Option<u64> {
    if buf.len() < n {
        return None;
    }
    let mut v = 0u64;
    for &b in &buf[..n] {
        v = (v << 8) | b as u64;
    }
    Some(v)
}

fn prefix_pattern_len(len: u8, offset: u8) -> usize {
    ((len - offset) as usize).div_ceil(8)
}

fn parse_prefix(typ: u8, body: &[u8], family: Family) -> Result<(ComponentSpec, usize), NlriError> {
    if body.is_empty() {
        return Err(NlriError::Truncated);
    }
    let len = body[0];
    let max_bits = match family {
        Family::Ipv4 => 32u8,
        Family::Ipv6 => 128u8,
    };
    if len > max_bits {
        return Err(NlriError::Truncated);
    }
    let mut pos = 1usize;
    let mut offset = 0u8;
    if family == Family::Ipv6 {
        if body.len() < 2 {
            return Err(NlriError::Truncated);
        }
        offset = body[1];
        pos = 2;
        // RFC 8956 §3.1: length = 0 with offset = 0 matches every address;
        // otherwise offset < length is a MUST (offset == length would
        // otherwise smuggle in a zero-width match-all wildcard).
        if offset >= len && !(len == 0 && offset == 0) {
            return Err(NlriError::Truncated);
        }
    }
    let plen = prefix_pattern_len(len, offset);
    if body.len() < pos + plen {
        return Err(NlriError::Truncated);
    }
    let mut pattern = [0u8; 16];
    pattern[..plen].copy_from_slice(&body[pos..pos + plen]);
    if plen > 0 {
        // The bits of the final partial octet above the prefix length MUST be
        // zero on encoding (RFC 8955 §4.2.2.1 for IPv4, RFC 8956 §3.1 for the
        // IPv6 offset form) and are ignored on decoding. Zero them here so a
        // decoded prefix re-encodes to the canonical bytes whatever the peer
        // sent: one policy then has one identity in the store's byte-equality
        // duplicate check, matching the matcher, which never reads those
        // bits (the trie key masks them the same way).
        let used = usize::from(len - offset);
        let rem = used % 8;
        if rem != 0 {
            pattern[plen - 1] &= 0xffu8 << (8 - rem);
        }
    }
    let spec = PrefixSpec {
        len,
        offset,
        pattern,
        pattern_len: plen,
    };
    Ok((ComponentSpec::prefix(typ, spec), pos + plen))
}

fn parse_pairs(
    body: &[u8],
    max_pairs: usize,
) -> Result<([Pair; MAX_PAIRS], usize, usize), NlriError> {
    let mut pairs = [Pair { op: 0, value: 0 }; MAX_PAIRS];
    let mut count = 0usize;
    let mut pos = 0usize;
    loop {
        if pos >= body.len() {
            return Err(NlriError::Truncated);
        }
        let op = body[pos];
        pos += 1;
        let vl = ComponentSpec::pair_value_len(op);
        if vl > 8 {
            return Err(NlriError::ValueTooLong);
        }
        let value = read_be(&body[pos..], vl).ok_or(NlriError::Truncated)?;
        pos += vl;
        if count >= max_pairs || count >= MAX_PAIRS {
            return Err(NlriError::TooManyPairs);
        }
        pairs[count] = Pair { op, value };
        count += 1;
        if op & OP_END != 0 {
            break;
        }
    }
    Ok((pairs, count, pos))
}

fn numeric_component(typ: u8, body: &[u8]) -> Result<(ComponentSpec, usize), NlriError> {
    let (pairs, count, consumed) = parse_pairs(body, MAX_PAIRS)?;
    let mut comp = ComponentSpec::pairs(typ, &pairs[..count])?;
    let last = comp.pair_count - 1;
    comp.pairs[last].op |= OP_END;
    Ok((comp, consumed))
}

/// Per-type operator width and value constraints from the RFC encoding MUSTs:
/// DSCP is a single-octet 6-bit value (§4.2.2.11), TCP flags use 1- or
/// 2-octet bitmasks (§4.2.2.9), the fragment bitmask is a single octet whose
/// undefined bits are ignored (§4.2.2.12, RFC 8956 §3.6: no DF for IPv6),
/// and the flow label is IPv6-only (RFC 8956 §3.7).
fn validate_pair_constraints(
    typ: u8,
    comp: &ComponentSpec,
    family: Family,
) -> Result<(), NlriError> {
    for pair in comp.pairs[..comp.pair_count].iter() {
        let vl = ComponentSpec::pair_value_len(pair.op);
        match typ {
            // single-octet operands (§4.2.2.11 DSCP, §4.2.2.12 fragment)
            T_DSCP | T_FRAGMENT if vl != 1 => return Err(NlriError::ValueTooLong),
            // 1- or 2-octet bitmasks (§4.2.2.9 TCP flags)
            T_TCP_FLAGS if vl > 2 => return Err(NlriError::ValueTooLong),
            // RFC 8956 §3.7: the flow label is a 20-bit header field. Decode
            // keeps accepting any operand width (the 4-octet form is only a
            // SHOULD) but never a value above 20 bits.
            T_FLOW_LABEL if pair.value > 0x000f_ffff => return Err(NlriError::BadValue),
            _ => {}
        }
    }
    if typ == T_FLOW_LABEL && family == Family::Ipv4 {
        return Err(NlriError::UnknownType(T_FLOW_LABEL));
    }
    Ok(())
}

/// Apply the RFC decode rules that transform (not reject) an operand: DSCP
/// values beyond the 6 code points are treated as 0 (§4.2.2.11), and the
/// fragment bitmask's undefined bits are ignored (§4.2.2.12 Figure 4; the
/// IPv6 operand has no DF bit, RFC 8956 §3.6 Figure 1) — except that a mask
/// left empty is rejected as malformed for either family.
fn normalize_pair_values(
    typ: u8,
    comp: &mut ComponentSpec,
    family: Family,
) -> Result<(), NlriError> {
    for pair in comp.pairs[..comp.pair_count].iter_mut() {
        match typ {
            T_DSCP => pair.value &= 0x3f,
            T_FRAGMENT => {
                pair.value &= match family {
                    Family::Ipv4 => u64::from(FRAG_DF | FRAG_ISF | FRAG_FF | FRAG_LF),
                    Family::Ipv6 => u64::from(FRAG_ISF | FRAG_FF | FRAG_LF),
                };
                // Reserved bits are ignored on decode — 4-7 for IPv4
                // (§4.2.2.12 Figure 4) and bit 0 for IPv6 (§3.6 Figure 1) —
                // but a mask left empty names no fragment class, so m=1
                // would match every packet and m=0 none. That is malformed
                // rather than an always-true component, and the JSON ingest
                // path refuses the same operands.
                if pair.value == 0 {
                    return Err(NlriError::BadValue);
                }
            }
            _ => {}
        }
        // Canonical operand width: one policy must have one identity, and a
        // peer may encode a value in any width that holds it (gobgpd v4.11.0
        // preserves the width it received, 0.8.0 T080-21). Shrink every pair
        // to the shortest operand that carries its value; the value
        // zero-extends, so the matcher's comparison is unchanged while the
        // re-encode and the store's byte-equality duplicate check see one
        // form. The flow label is the exception: its SHOULD encoding is 4
        // octets (RFC 8956 §3.7), so the canonical width is 4 in both
        // directions and a narrower operand widens to it.
        let len_bits = match typ {
            T_FLOW_LABEL => 2u8,
            _ => Pair::minimal_len_bits(pair.value),
        };
        pair.op = (pair.op & !OP_LEN_MASK) | (len_bits << OP_LEN_SHIFT);
    }
    Ok(())
}

fn parse_component(
    typ: u8,
    body: &[u8],
    family: Family,
) -> Result<(ComponentSpec, usize), NlriError> {
    match typ {
        T_DST_PREFIX | T_SRC_PREFIX => parse_prefix(typ, body, family),
        T_IP_PROTOCOL | T_PORT | T_DST_PORT | T_SRC_PORT | T_ICMP_TYPE | T_ICMP_CODE
        | T_PACKET_LENGTH | T_DSCP | T_FLOW_LABEL => {
            let (mut comp, consumed) = numeric_component(typ, body)?;
            validate_pair_constraints(typ, &comp, family)?;
            normalize_pair_values(typ, &mut comp, family)?;
            Ok((comp, consumed))
        }
        T_TCP_FLAGS | T_FRAGMENT => {
            let (mut comp, consumed) = numeric_component(typ, body)?;
            validate_pair_constraints(typ, &comp, family)?;
            normalize_pair_values(typ, &mut comp, family)?;
            Ok((comp, consumed))
        }
        other => Err(NlriError::UnknownType(other)),
    }
}

/// Parse an NLRI value (no outer length prefix) into a Flowspec. An empty
/// value is malformed: RFC 8955 §4.2 encodes the NLRI as one or more
/// components, and an empty rule would match every packet.
pub fn parse_nlri(bytes: &[u8], family: Family) -> Result<Flowspec, NlriError> {
    if bytes.is_empty() {
        return Err(NlriError::Empty);
    }
    let mut fs = Flowspec::empty(family);
    let mut pos = 0usize;
    let mut last_type = 0u8;
    while pos < bytes.len() {
        let typ = bytes[pos];
        pos += 1;
        if typ == 0 || typ > T_FLOW_LABEL {
            return Err(NlriError::UnknownType(typ));
        }
        if typ <= last_type {
            if typ == last_type {
                return Err(NlriError::DuplicateType(typ));
            }
            return Err(NlriError::TypeOrder);
        }
        last_type = typ;
        let (comp, consumed) = parse_component(typ, &bytes[pos..], family)?;
        fs.push(comp)?;
        pos += consumed;
    }
    Ok(fs)
}

/// Parse a framed NLRI: <length (1 octet, or 2 octets 0xfnnn)>, value.
/// Returns the Flowspec and the total number of bytes consumed.
pub fn parse_nlri_frame(bytes: &[u8], family: Family) -> Result<(Flowspec, usize), NlriError> {
    let (vlen, hdr) = frame_len(bytes)?;
    if bytes.len() < hdr + vlen {
        return Err(NlriError::BadFraming);
    }
    let fs = parse_nlri(&bytes[hdr..hdr + vlen], family)?;
    Ok((fs, hdr + vlen))
}

/// Read the RFC 8955 §4.1 outer length: 1 octet below 240, else 2 octets
/// whose low nibble of the first octet is the high length nibble.
/// Returns (value length, header length).
fn frame_len(bytes: &[u8]) -> Result<(usize, usize), NlriError> {
    if bytes.is_empty() {
        return Err(NlriError::BadFraming);
    }
    if bytes[0] >= OUTER_LEN_EXT_FLAG {
        if bytes.len() < 2 {
            return Err(NlriError::BadFraming);
        }
        let lo = bytes[0] as usize & 0x0f;
        Ok(((lo << 8) | bytes[1] as usize, 2usize))
    } else {
        Ok((bytes[0] as usize, 1usize))
    }
}

fn write_be(out: &mut [u8], v: u64, n: usize) -> usize {
    for (i, slot) in out[..n].iter_mut().enumerate() {
        let shift = 8 * (n - 1 - i);
        *slot = (v >> shift) as u8;
    }
    n
}

/// Serialize an NLRI value (no outer length) into `out`; returns the length.
pub fn write_nlri(fs: &Flowspec, out: &mut [u8]) -> Result<usize, NlriError> {
    let mut n = 0usize;
    let mut last_type = 0u8;
    for comp in fs.iter() {
        if comp.typ == 0 {
            break;
        }
        if comp.typ <= last_type {
            return Err(NlriError::TypeOrder);
        }
        last_type = comp.typ;
        if n >= out.len() {
            return Err(NlriError::Truncated);
        }
        out[n] = comp.typ;
        n += 1;
        if comp.is_prefix() {
            let p = &comp.prefix;
            if n >= out.len() {
                return Err(NlriError::Truncated);
            }
            out[n] = p.len;
            n += 1;
            if fs.family == Family::Ipv6 {
                if n >= out.len() {
                    return Err(NlriError::Truncated);
                }
                out[n] = p.offset;
                n += 1;
            }
            let plen = p.pattern_len;
            if n + plen > out.len() {
                return Err(NlriError::Truncated);
            }
            out[n..n + plen].copy_from_slice(&p.pattern[..plen]);
            n += plen;
        } else {
            if comp.pair_count == 0 {
                return Err(NlriError::Empty);
            }
            for p in comp.pairs[..comp.pair_count].iter() {
                let vl = ComponentSpec::pair_value_len(p.op);
                // A 1/2/4-octet operand must fit its width; 8 octets hold
                // every u64 (and `>> 64` would panic in debug builds).
                if vl < 8 && p.value >> (8 * vl) != 0 {
                    return Err(NlriError::ValueTooLong);
                }
                if n + 1 + vl > out.len() {
                    return Err(NlriError::Truncated);
                }
                out[n] = p.op;
                n += 1;
                n += write_be(&mut out[n..], p.value, vl);
            }
        }
    }
    Ok(n)
}

/// Write the RFC 8955 §4.1 outer length for a `vlen`-octet value whose bytes
/// start at `out[2]`, compacting one octet away when the single-octet form
/// fits. Returns the framed length.
fn write_frame(vlen: usize, out: &mut [u8]) -> usize {
    if vlen <= OUTER_LEN_SINGLE_MAX {
        out[0] = vlen as u8;
        out.copy_within(2..2 + vlen, 1);
        1 + vlen
    } else {
        out[0] = OUTER_LEN_EXT_FLAG | ((vlen >> 8) as u8 & 0x0f);
        out[1] = (vlen & 0xff) as u8;
        2 + vlen
    }
}

/// Serialize a framed NLRI (outer 1/2-octet length per RFC 8955 §4.1).
pub fn write_nlri_frame(fs: &Flowspec, out: &mut [u8]) -> Result<usize, NlriError> {
    let vlen = write_nlri(fs, &mut out[2..])?;
    Ok(write_frame(vlen, out))
}

/// Parse a framed VPN NLRI (RFC 8955 §8): the outer length covers the
/// 8-octet Route Distinguisher AND the §4.2 Flow Specification value, and the
/// components decode under `family` (AFI 1 with [`Family::Ipv4`], AFI 2 with
/// [`Family::Ipv6`] per RFC 8956 §2).
///
/// Returns the VPN Flow Spec and the total number of bytes consumed. The
/// value after the RD is decoded with the same strictness as [`parse_nlri`],
/// so an RD-only NLRI is rejected: a component-less rule matches every packet
/// in the VPN.
pub fn parse_vpn_nlri_frame(
    bytes: &[u8],
    family: Family,
) -> Result<(VpnFlowspec, usize), NlriError> {
    let (vlen, hdr) = frame_len(bytes)?;
    if bytes.len() < hdr + vlen {
        return Err(NlriError::BadFraming);
    }
    let value = &bytes[hdr..hdr + vlen];
    // Rd::parse rejects a value shorter than the 8-octet RD, so the slice
    // below is always in bounds.
    let rd = Rd::parse(value)?;
    let flowspec = parse_nlri(&value[RD_LEN..], family)?;
    Ok((VpnFlowspec { rd, flowspec }, hdr + vlen))
}

/// Serialize a framed VPN NLRI: the RD then the §4.2 components, with the
/// §4.1 outer length covering both (RFC 8955 §8 Figure 7).
pub fn write_vpn_nlri_frame(vpn: &VpnFlowspec, out: &mut [u8]) -> Result<usize, NlriError> {
    if out.len() < 2 + RD_LEN {
        return Err(NlriError::Truncated);
    }
    vpn.rd.write(&mut out[2..2 + RD_LEN])?;
    let body = write_nlri(&vpn.flowspec, &mut out[2 + RD_LEN..])?;
    Ok(write_frame(RD_LEN + body, out))
}

/// Encode one structured action as a transitive extended community
/// (RFC 8955 §7 Table 8; RFC 8956 §6.1 for the 20-octet IPv6 redirect).
/// Returns the number of bytes written (8, or 20 for the IPv6 redirect) or
/// an error for values that MUST NOT be encoded (negative rates, DSCP > 63).
pub fn write_action_ec(action: &FsAction, out: &mut [u8]) -> Result<usize, NlriError> {
    let need = match action {
        FsAction::Redirect(RedirectTarget::Ipv6 { .. }) => 20,
        _ => 8,
    };
    if out.len() < need {
        return Err(NlriError::Truncated);
    }
    out[0] = 0x80;
    match *action {
        FsAction::TrafficRate { bytes_per_sec } => {
            if bytes_per_sec < 0.0 {
                return Err(NlriError::ValueTooLong);
            }
            out[1] = ACT_TRAFFIC_RATE;
            out[2..4].copy_from_slice(&0u16.to_be_bytes());
            out[4..8].copy_from_slice(&bytes_per_sec.to_bits().to_be_bytes());
        }
        FsAction::TrafficRatePackets { pps } => {
            if pps < 0.0 {
                return Err(NlriError::ValueTooLong);
            }
            out[1] = ACT_TRAFFIC_RATE_PKTS;
            out[2..4].copy_from_slice(&0u16.to_be_bytes());
            out[4..8].copy_from_slice(&pps.to_bits().to_be_bytes());
        }
        FsAction::TrafficAction { terminal, sample } => {
            out[1] = ACT_TRAFFIC_ACTION;
            out[2..7].copy_from_slice(&[0u8; 5]);
            let mut flags = 0u8;
            if terminal {
                flags |= TA_TERMINAL;
            }
            if sample {
                flags |= TA_SAMPLE;
            }
            out[7] = flags;
        }
        FsAction::Redirect(target) => match target {
            RedirectTarget::As2 { asn, local } => {
                out[1] = ACT_REDIRECT;
                out[2..4].copy_from_slice(&asn.to_be_bytes());
                out[4..8].copy_from_slice(&local.to_be_bytes());
            }
            RedirectTarget::Ipv4 { addr, local } => {
                out[0] = 0x81;
                out[1] = ACT_REDIRECT;
                out[2..6].copy_from_slice(&addr);
                out[6..8].copy_from_slice(&local.to_be_bytes());
            }
            RedirectTarget::As4 { asn, local } => {
                out[0] = 0x82;
                out[1] = ACT_REDIRECT;
                out[2..6].copy_from_slice(&asn.to_be_bytes());
                out[6..8].copy_from_slice(&local.to_be_bytes());
            }
            RedirectTarget::Ipv6 { addr, local } => {
                out[0] = ACT_REDIRECT_IPV6_HI;
                out[1] = ACT_REDIRECT_IPV6_LO;
                out[2..18].copy_from_slice(&addr[..]);
                out[18..20].copy_from_slice(&local.to_be_bytes());
            }
        },
        FsAction::Marking { dscp } => {
            if dscp > 63 {
                return Err(NlriError::ValueTooLong);
            }
            out[1] = ACT_MARKING;
            out[2..7].copy_from_slice(&[0u8; 5]);
            out[7] = dscp & 0x3f;
        }
    }
    Ok(need)
}

fn decode_rate(bits: u32) -> Result<f32, NlriError> {
    // RFC 8955 §7.1/§7.2: negative values decode to zero (discard-all). A
    // non-finite rate is not a rate at all: it is rejected so a single
    // malformed extended community cannot turn a rule into a silent
    // discard-all (the engine's own decode maps such bits to zero as a last
    // line of defence for direct map writes).
    let rate = f32::from_bits(bits);
    if !rate.is_finite() {
        return Err(NlriError::BadValue);
    }
    if rate < 0.0 {
        return Ok(0.0);
    }
    // A positive rate below one unit per second cannot be expressed in the
    // data plane's integer token model: `engine::rate_to_u64` decodes it to 0
    // and 0 means discard-all, so accepting it would turn the slowest limit an
    // operator can ask for into a blackhole. RFC 8955 §7.1 assigns all-drop to
    // a rate of 0 alone, and the JSON ingest path rejects the same values
    // (`bytes_per_sec < 1.0`), so the two paths must agree (0.7.0 dp F6).
    if rate > 0.0 && rate < 1.0 {
        return Err(NlriError::RateBelowOne);
    }
    Ok(rate)
}

/// Decode an extended community into a structured action (RFC 8955 §7, and
/// RFC 8956 §6.1 for the 20-octet rt-redirect-ipv6): negative rates decode to 0
/// (discard-all per §7.1/§7.2), a positive rate below 1 per second is rejected
/// (the data plane's integer model would turn it into discard-all), and unknown
/// types and malformed lengths are rejected too.
pub fn parse_action_ec(bytes: &[u8]) -> Result<FsAction, NlriError> {
    if bytes.len() != 8 && bytes.len() != 20 {
        return Err(NlriError::BadFraming);
    }
    let hi = bytes[0];
    let sub = bytes[1];
    let eight = bytes.len() == 8;
    if eight && hi != 0x80 && hi != 0x81 && hi != 0x82 {
        return Err(NlriError::UnknownType(hi));
    }
    if !eight && (hi != ACT_REDIRECT_IPV6_HI || sub != ACT_REDIRECT_IPV6_LO) {
        return Err(NlriError::UnknownType(hi));
    }
    match (hi, sub) {
        (0x80, ACT_TRAFFIC_RATE) => Ok(FsAction::TrafficRate {
            bytes_per_sec: decode_rate(u32::from_be_bytes([
                bytes[4], bytes[5], bytes[6], bytes[7],
            ]))?,
        }),
        (0x80, ACT_TRAFFIC_RATE_PKTS) => Ok(FsAction::TrafficRatePackets {
            pps: decode_rate(u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]))?,
        }),
        (0x80, ACT_TRAFFIC_ACTION) => Ok(FsAction::TrafficAction {
            terminal: bytes[7] & TA_TERMINAL != 0,
            sample: bytes[7] & TA_SAMPLE != 0,
        }),
        (0x80, ACT_REDIRECT) => Ok(FsAction::Redirect(RedirectTarget::As2 {
            asn: u16::from_be_bytes([bytes[2], bytes[3]]),
            local: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        })),
        (0x81, ACT_REDIRECT) => Ok(FsAction::Redirect(RedirectTarget::Ipv4 {
            addr: [bytes[2], bytes[3], bytes[4], bytes[5]],
            local: u16::from_be_bytes([bytes[6], bytes[7]]),
        })),
        (0x82, ACT_REDIRECT) => Ok(FsAction::Redirect(RedirectTarget::As4 {
            asn: u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]),
            local: u16::from_be_bytes([bytes[6], bytes[7]]),
        })),
        (ACT_REDIRECT_IPV6_HI, ACT_REDIRECT_IPV6_LO) => {
            if bytes.len() != 20 {
                return Err(NlriError::BadFraming);
            }
            Ok(FsAction::Redirect(RedirectTarget::Ipv6 {
                addr: bytes[2..18].try_into().map_err(|_| NlriError::BadFraming)?,
                local: u16::from_be_bytes([bytes[18], bytes[19]]),
            }))
        }
        (0x80, ACT_MARKING) => Ok(FsAction::Marking {
            dscp: bytes[7] & 0x3f,
        }),
        _ => Err(NlriError::UnknownType(sub)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 8955 §4.3.1 Table 2: "all packets to 192.0.2.0/24 and TCP port 25"
    // encodes byte-exactly as 0b 01 18 c0 00 02 03 81 06 04 81 19 (0b = the
    // outer length prefix, §4.1). parse_nlri takes the VALUE part only.
    #[test]
    fn rfc8955_example1_bytes() {
        let framed = [
            0x0b, 0x01, 0x18, 0xc0, 0x00, 0x02, 0x03, 0x81, 0x06, 0x04, 0x81, 0x19,
        ];
        let (fs, consumed) = parse_nlri_frame(&framed, Family::Ipv4).unwrap();
        assert_eq!(consumed, framed.len());
        assert_eq!(fs.count, 3);
        assert_eq!(fs.components[0].typ, T_DST_PREFIX);
        assert_eq!(fs.components[0].prefix.len, 24);
        assert_eq!(&fs.components[0].prefix.pattern[..3], &[0xc0, 0x00, 0x02]);
        assert_eq!(fs.components[1].typ, T_IP_PROTOCOL);
        assert_eq!(fs.components[1].pairs[0].value, 6);
        assert_eq!(fs.components[2].typ, T_PORT);
        assert_eq!(fs.components[2].pairs[0].value, 0x19);
        let mut out = [0u8; 64];
        let n = write_nlri_frame(&fs, &mut out).unwrap();
        assert_eq!(&out[..n], &framed[..]);
    }

    // RFC 8955 §4.1: 239 encodes as 0xef, 240 as 0xf0f0.
    #[test]
    fn outer_length_framing() {
        let mut fs = Flowspec::empty(Family::Ipv4);
        let comp = ComponentSpec::pairs(
            T_PACKET_LENGTH,
            &[Pair {
                op: OP_EQ | OP_END,
                value: 100,
            }],
        )
        .unwrap();
        fs.push(comp).unwrap();
        let mut out = [0u8; 300];
        let n = write_nlri_frame(&fs, &mut out).unwrap();
        assert_eq!(n, 1 + 3);
        let (back, consumed) = parse_nlri_frame(&out[..n], Family::Ipv4).unwrap();
        assert_eq!(consumed, n);
        assert_eq!(back, fs);
    }

    // RFC 8956 §3.8.1 Table 1: from ::1234:5678:9a00:0/64-104 to
    // 2001:db8::/32, proto tcp => 12 01 20 00 20 01 0d bb 02 68 40 12 34 56
    // 78 9a 03 81 06. (Note: the RFC example uses 01 0d bb; we reproduce the
    // example with the value the RFC itself wrote, 2001:0dbb per Table 1.)
    #[test]
    fn rfc8956_example1_bytes() {
        let framed = [
            0x12, 0x01, 0x20, 0x00, 0x20, 0x01, 0x0d, 0xbb, 0x02, 0x68, 0x40, 0x12, 0x34, 0x56,
            0x78, 0x9a, 0x03, 0x81, 0x06,
        ];
        let (fs, consumed) = parse_nlri_frame(&framed, Family::Ipv6).unwrap();
        assert_eq!(consumed, framed.len());
        assert_eq!(fs.count, 3);
        let d = &fs.components[0].prefix;
        assert_eq!((d.len, d.offset), (32, 0));
        assert_eq!(&d.pattern[..4], &[0x20, 0x01, 0x0d, 0xbb]);
        let s = &fs.components[1].prefix;
        assert_eq!((s.len, s.offset), (104, 64));
        assert_eq!(&s.pattern[..5], &[0x12, 0x34, 0x56, 0x78, 0x9a]);
        assert_eq!(fs.components[2].pairs[0].value, 6);
        let mut out = [0u8; 64];
        let n = write_nlri_frame(&fs, &mut out).unwrap();
        assert_eq!(&out[..n], &framed[..]);
    }

    // RFC 8956 §3.8.2 Table 3: from ::1234:5678:9a00:0/65-104 to
    // 2001:db8::/32 => 0f 01 20 00 20 01 0d b8 02 68 41 24 68 ac f1 34.
    #[test]
    fn rfc8956_example2_offset_prefix() {
        let framed = [
            0x0f, 0x01, 0x20, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x02, 0x68, 0x41, 0x24, 0x68, 0xac,
            0xf1, 0x34,
        ];
        let (fs, consumed) = parse_nlri_frame(&framed, Family::Ipv6).unwrap();
        assert_eq!(consumed, framed.len());
        let d = &fs.components[0].prefix;
        assert_eq!((d.len, d.offset, d.pattern_len), (32, 0, 4));
        let s = &fs.components[1].prefix;
        assert_eq!((s.len, s.offset), (104, 65));
        assert_eq!(s.pattern_len, 39usize.div_ceil(8));
        let mut out = [0u8; 64];
        let n = write_nlri_frame(&fs, &mut out).unwrap();
        assert_eq!(&out[..n], &framed[..]);
    }

    #[test]
    fn roundtrip_all_v4_component_types() {
        // MAX_COMPONENTS (4) caps one Flowspec, so the full type coverage is
        // round-tripped in four type-ordered chunks; every chunk also
        // exercises multi-component framing and the strict type order.
        let chunk1 = [
            ComponentSpec::prefix(
                T_DST_PREFIX,
                PrefixSpec {
                    len: 24,
                    offset: 0,
                    pattern: [10, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    pattern_len: 3,
                },
            ),
            ComponentSpec::prefix(
                T_SRC_PREFIX,
                PrefixSpec {
                    len: 16,
                    offset: 0,
                    pattern: [192, 168, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    pattern_len: 2,
                },
            ),
            ComponentSpec::pairs(
                T_IP_PROTOCOL,
                &[Pair {
                    op: OP_EQ | OP_END,
                    value: 6,
                }],
            )
            .unwrap(),
            ComponentSpec::pairs(T_PORT, &[Pair::numeric(OP_GT, 1023).end()]).unwrap(),
        ];
        let chunk2 = [
            ComponentSpec::pairs(
                T_DST_PORT,
                &[
                    Pair {
                        op: OP_EQ,
                        value: 80,
                    },
                    Pair::numeric(OP_EQ, 443).end(),
                ],
            )
            .unwrap(),
            ComponentSpec::pairs(T_SRC_PORT, &[Pair::numeric(OP_EQ, 40000).end()]).unwrap(),
            ComponentSpec::pairs(
                T_ICMP_TYPE,
                &[Pair {
                    op: OP_EQ | OP_END,
                    value: 8,
                }],
            )
            .unwrap(),
            ComponentSpec::pairs(
                T_ICMP_CODE,
                &[Pair {
                    op: OP_EQ | OP_END,
                    value: 3,
                }],
            )
            .unwrap(),
        ];
        let chunk3 = [
            ComponentSpec::pairs(
                T_TCP_FLAGS,
                &[Pair {
                    op: OP_MATCH | OP_END,
                    value: 0x02,
                }],
            )
            .unwrap(),
            ComponentSpec::pairs(T_PACKET_LENGTH, &[Pair::numeric(OP_LT | OP_EQ, 1500).end()])
                .unwrap(),
            ComponentSpec::pairs(
                T_DSCP,
                &[Pair {
                    op: OP_EQ | OP_END,
                    value: 46,
                }],
            )
            .unwrap(),
        ];
        let chunk4 = [ComponentSpec::pairs(
            T_FRAGMENT,
            &[Pair {
                op: OP_MATCH | OP_END,
                value: FRAG_ISF as u64,
            }],
        )
        .unwrap()];
        for chunk in [&chunk1[..], &chunk2[..], &chunk3[..], &chunk4[..]] {
            let mut fs = Flowspec::empty(Family::Ipv4);
            for c in chunk {
                fs.push(*c).unwrap();
            }
            let mut out = [0u8; 128];
            let n = write_nlri(&fs, &mut out).unwrap();
            let back = parse_nlri(&out[..n], Family::Ipv4).unwrap();
            assert_eq!(back, fs);
        }
    }

    #[test]
    fn roundtrip_v6_flow_label_and_offset() {
        let mut fs = Flowspec::empty(Family::Ipv6);
        fs.push(ComponentSpec::prefix(
            T_DST_PREFIX,
            PrefixSpec {
                len: 64,
                offset: 16,
                pattern: [
                    0x12, 0x34, 0x56, 0x78, 0x9a, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
                ],
                pattern_len: 6,
            },
        ))
        .unwrap();
        fs.push(
            ComponentSpec::pairs(
                T_FLOW_LABEL,
                &[Pair {
                    op: OP_EQ | (2 << OP_LEN_SHIFT) | OP_END,
                    value: 0x000b8,
                }],
            )
            .unwrap(),
        )
        .unwrap();
        let mut out = [0u8; 64];
        let n = write_nlri(&fs, &mut out).unwrap();
        let back = parse_nlri(&out[..n], Family::Ipv6).unwrap();
        assert_eq!(back, fs);
        let fl = &back.components[1];
        assert_eq!(ComponentSpec::pair_value_len(fl.pairs[0].op), 4);
    }

    // RFC 8955 §8 Figure 7: the outer length covers the 8-octet Route
    // Distinguisher plus the Flow Specification value, and the RD uses the
    // RFC 4364 §4.2 types 0/1/2. The components are the RFC 8955 §4.3.1
    // value (dst 192.0.2.0/24, tcp, dst port 25), so the frame length is
    // 8 + 11 = 19 (0x13).
    #[test]
    fn vpn_roundtrip_all_rd_types() {
        let components = [
            0x01, 0x18, 0xc0, 0x00, 0x02, 0x03, 0x81, 0x06, 0x04, 0x81, 0x19,
        ];
        let cases: [(Rd, [u8; 8]); 3] = [
            (
                Rd::As2 {
                    asn: 65000,
                    assigned: 1,
                },
                [0x00, 0x00, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x01],
            ),
            (
                Rd::Ipv4 {
                    addr: [10, 0, 0, 1],
                    assigned: 7,
                },
                [0x00, 0x01, 0x0a, 0x00, 0x00, 0x01, 0x00, 0x07],
            ),
            (
                Rd::As4 {
                    asn: 4_200_000_000,
                    assigned: 9,
                },
                [0x00, 0x02, 0xfa, 0x56, 0xea, 0x00, 0x00, 0x09],
            ),
        ];
        for (rd, rd_bytes) in cases {
            let mut framed = vec![0x13u8];
            framed.extend_from_slice(&rd_bytes);
            framed.extend_from_slice(&components);
            let (vpn, consumed) = parse_vpn_nlri_frame(&framed, Family::Ipv4).unwrap();
            assert_eq!(consumed, framed.len());
            assert_eq!(vpn.rd, rd);
            assert_eq!(vpn.flowspec.count, 3);
            assert_eq!(vpn.flowspec.components[0].prefix.len, 24);
            assert_eq!(vpn.flowspec.components[2].pairs[0].value, 0x19);
            // the RD type octet is not a component type, so the two-family
            // entry point rejects these bytes instead of misreading the RD
            assert!(
                parse_nlri_frame(&framed, Family::Ipv4).is_err(),
                "a SAFI-134 frame must not decode as SAFI 133"
            );
            let mut out = [0u8; 64];
            let n = write_vpn_nlri_frame(&vpn, &mut out).unwrap();
            assert_eq!(&out[..n], &framed[..]);
        }
        // the display form is the RFC 4364 spelling of each type
        assert_eq!(
            Rd::As2 {
                asn: 65000,
                assigned: 1
            }
            .to_string(),
            "65000:1"
        );
        assert_eq!(
            Rd::Ipv4 {
                addr: [10, 0, 0, 1],
                assigned: 7
            }
            .to_string(),
            "10.0.0.1:7"
        );
    }

    // RFC 8955 §8 frames an RD in front of the §4.2 value, so every
    // malformed case the SAFI-133 decoder rejects stays rejected here, and an
    // RD the RFC 4364 §4.2 types do not define is rejected before the
    // components are read.
    #[test]
    fn vpn_malformed_rejected() {
        // RD type 3 is not defined by RFC 4364 §4.2
        let unknown_rd = [0x09, 0x00, 0x03, 0, 0, 0, 0, 0, 0, 0x03];
        assert_eq!(
            parse_vpn_nlri_frame(&unknown_rd, Family::Ipv4).unwrap_err(),
            NlriError::UnknownRdType(3)
        );
        // a length below the 8-octet RD
        let short_rd = [0x07, 0x00, 0x00, 0xfd, 0xe8, 0x00, 0x00, 0x00];
        assert_eq!(
            parse_vpn_nlri_frame(&short_rd, Family::Ipv4).unwrap_err(),
            NlriError::Truncated
        );
        // an RD with no components would match every packet in the VPN
        let rd_only = [0x08, 0x00, 0x00, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x01];
        assert_eq!(
            parse_vpn_nlri_frame(&rd_only, Family::Ipv4).unwrap_err(),
            NlriError::Empty
        );
        // a component cut inside its own encoding
        let cut = [
            0x0a, 0x00, 0x00, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x01, 0x01, 0x18,
        ];
        assert_eq!(
            parse_vpn_nlri_frame(&cut, Family::Ipv4).unwrap_err(),
            NlriError::Truncated
        );
        // the outer length pointing past the buffer
        let overrun = [0x13, 0x00, 0x00, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x01];
        assert_eq!(
            parse_vpn_nlri_frame(&overrun, Family::Ipv4).unwrap_err(),
            NlriError::BadFraming
        );
    }

    // RFC 8955 §8 keeps the §4.1 framing, so a value longer than 239 octets
    // takes the two-octet 0xfnnn form with the RD counted inside it.
    #[test]
    fn vpn_extended_length_framing() {
        let wide = Pair {
            op: (3 << OP_LEN_SHIFT) | OP_EQ,
            value: 0x0102_0304_0506_0708,
        };
        let mut vpn = VpnFlowspec {
            rd: Rd::As4 {
                asn: 4_200_000_000,
                assigned: 9,
            },
            flowspec: Flowspec::empty(Family::Ipv4),
        };
        // 4 components x 8 pairs x 9 octets = 292 value octets, plus the RD,
        // with the end-of-list bit only on each component's last pair
        let mut pairs = [wide; 8];
        pairs[7].op |= OP_END;
        for typ in [T_PORT, T_DST_PORT, T_SRC_PORT, T_PACKET_LENGTH] {
            vpn.flowspec
                .push(ComponentSpec::pairs(typ, &pairs).unwrap())
                .unwrap();
        }
        let mut out = [0u8; 320];
        let n = write_vpn_nlri_frame(&vpn, &mut out).unwrap();
        assert_eq!(n, 2 + 8 + 292);
        assert_eq!(&out[..2], &[0xf1, 0x2c]);
        let (back, consumed) = parse_vpn_nlri_frame(&out[..n], Family::Ipv4).unwrap();
        assert_eq!(consumed, n);
        assert_eq!(back, vpn);
    }

    #[test]
    fn malformed_truncated_rejected() {
        // the VALUE part of the RFC §4.3.1 example; cuts INSIDE a component's
        // own encoding must be rejected. Cuts at component boundaries (5, 8)
        // are valid shorter NLRIs, as is the empty NLRI (match-all).
        let full = [
            0x01, 0x18, 0xc0, 0x00, 0x02, 0x03, 0x81, 0x06, 0x04, 0x81, 0x19,
        ];
        for cut in 1..full.len() {
            if cut == 5 || cut == 8 {
                assert!(
                    parse_nlri(&full[..cut], Family::Ipv4).is_ok(),
                    "cut={}",
                    cut
                );
                continue;
            }
            assert!(
                parse_nlri(&full[..cut], Family::Ipv4).is_err(),
                "cut={} accepted",
                cut
            );
        }
        // an empty NLRI is malformed: RFC 8955 §4.2 encodes one or more
        // components, and a component-less rule would match every packet
        assert!(parse_nlri(&[], Family::Ipv4).is_err());
    }

    #[test]
    fn malformed_unknown_and_out_of_order_rejected() {
        assert_eq!(
            parse_nlri(&[0x63, 0x40, 0x05], Family::Ipv4).unwrap_err(),
            NlriError::UnknownType(0x63)
        );
        // port (4) before protocol (3) violates strict type ordering
        assert_eq!(
            parse_nlri(&[0x03, 0x81, 0x19, 0x02, 0x81, 0x06], Family::Ipv4).unwrap_err(),
            NlriError::TypeOrder
        );
        // duplicate type: protocol appears twice
        let dup = [0x03, 0x81, 0x06, 0x03, 0x81, 0x11];
        assert_eq!(
            parse_nlri(&dup, Family::Ipv4).unwrap_err(),
            NlriError::DuplicateType(3)
        );
    }

    #[test]
    fn malformed_pair_without_end_rejected() {
        // a pair list that runs off the end of the NLRI without an
        // end-of-list operator is truncated
        let no_end = [0x03, 0x01, 0x06];
        assert_eq!(
            parse_nlri(&no_end, Family::Ipv4).unwrap_err(),
            NlriError::Truncated
        );
    }

    #[test]
    fn action_ec_roundtrip_all_types() {
        let actions = [
            FsAction::TrafficRate {
                bytes_per_sec: 125_000.0,
            },
            FsAction::TrafficRate { bytes_per_sec: 0.0 },
            FsAction::TrafficRatePackets { pps: 100.5 },
            FsAction::TrafficAction {
                terminal: true,
                sample: true,
            },
            FsAction::Redirect(RedirectTarget::As2 {
                asn: 65001,
                local: 42,
            }),
            FsAction::Redirect(RedirectTarget::Ipv4 {
                addr: [10, 0, 0, 1],
                local: 7,
            }),
            FsAction::Redirect(RedirectTarget::As4 {
                asn: 4200000000,
                local: 9,
            }),
            FsAction::Redirect(RedirectTarget::Ipv6 {
                addr: [
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
                ],
                local: 11,
            }),
            FsAction::Marking { dscp: 46 },
        ];
        let mut buf = [0u8; 24];
        for a in actions.iter() {
            let len = write_action_ec(a, &mut buf).unwrap();
            assert_eq!(&parse_action_ec(&buf[..len]).unwrap(), a, "roundtrip {a:?}");
        }
        assert!(write_action_ec(&FsAction::Marking { dscp: 64 }, &mut buf).is_err());
        assert!(write_action_ec(
            &FsAction::TrafficRate {
                bytes_per_sec: -1.0
            },
            &mut buf
        )
        .is_err());
    }

    #[test]
    fn negative_rate_decodes_to_zero_discard() {
        // RFC 8955 §7.1: "On decoding, negative values MUST be treated as
        // zero (discard all traffic)." Non-finite rates (NaN, infinity) are
        // not positive rates either, and the data plane's decode maps them
        // to zero, so the rule store decodes them the same way.
        let mut buf = [0u8; 8];
        buf[0] = 0x80;
        buf[1] = ACT_TRAFFIC_RATE;
        buf[4..8].copy_from_slice(&(-2.0f32).to_bits().to_be_bytes());
        assert_eq!(
            parse_action_ec(&buf).unwrap(),
            FsAction::TrafficRate { bytes_per_sec: 0.0 }
        );
        // a non-finite rate is not a rate: it is rejected rather than turned
        // into a silent discard-all
        buf[4..8].copy_from_slice(&f32::NAN.to_bits().to_be_bytes());
        assert_eq!(parse_action_ec(&buf).unwrap_err(), NlriError::BadValue);
        buf[4..8].copy_from_slice(&f32::INFINITY.to_bits().to_be_bytes());
        assert_eq!(parse_action_ec(&buf).unwrap_err(), NlriError::BadValue);
        // A positive rate below 1 per second is rejected: the data plane's
        // integer model decodes it to 0, which means discard-all, so accepting
        // it would turn the slowest advertised limit into a blackhole. Rate 0
        // itself keeps its RFC 8955 §7.1 discard-all meaning.
        for sub_rate in [0.5f32, 0.999_999, f32::MIN_POSITIVE] {
            buf[4..8].copy_from_slice(&sub_rate.to_bits().to_be_bytes());
            assert_eq!(
                parse_action_ec(&buf).unwrap_err(),
                NlriError::RateBelowOne,
                "the rate {sub_rate} must be rejected, not turned into a discard"
            );
        }
        buf[4..8].copy_from_slice(&1.0f32.to_bits().to_be_bytes());
        assert_eq!(
            parse_action_ec(&buf).unwrap(),
            FsAction::TrafficRate { bytes_per_sec: 1.0 }
        );
        buf[4..8].copy_from_slice(&0.0f32.to_bits().to_be_bytes());
        assert_eq!(
            parse_action_ec(&buf).unwrap(),
            FsAction::TrafficRate { bytes_per_sec: 0.0 }
        );
        // the packet-rate form shares the same decode, so it shares the bound
        buf[1] = ACT_TRAFFIC_RATE_PKTS;
        buf[4..8].copy_from_slice(&0.5f32.to_bits().to_be_bytes());
        assert_eq!(parse_action_ec(&buf).unwrap_err(), NlriError::RateBelowOne);
    }

    // RFC 8955 §4.2.2.11/§4.2.2.12 and RFC 8956 §3.6/§3.7: per-type operand
    // constraints enforced on the wire decode.
    #[test]
    fn type_specific_operand_constraints() {
        // DSCP must be single-octet; upper bits are treated as 0
        let dscp_wide = [0x0b, 0x91, 0x2e]; // op len=2 (4 octets)
        assert!(parse_nlri(&dscp_wide, Family::Ipv4).is_err());
        let dscp_high = [0x0b, 0x81, 0xae]; // 0xAE = DSCP 46 | upper bits
        let fs = parse_nlri(&dscp_high, Family::Ipv4).unwrap();
        assert_eq!(fs.components[0].pairs[0].value, 46);
        // TCP flags accept 1- and 2-octet masks only
        let flags_wide = [0x09, 0xb1, 0x02, 0, 0]; // op len=2 (4 octets)
        assert!(parse_nlri(&flags_wide, Family::Ipv4).is_err());
        // the fragment bitmask must be a single octet
        let frag_wide = [0x0c, 0x91, 0x02, 0, 0];
        assert!(parse_nlri(&frag_wide, Family::Ipv4).is_err());
        // IPv4 fragment masks: reserved bits are ignored on decode
        let frag_reserved = [0x0c, 0x81, 0x1f];
        let fs = parse_nlri(&frag_reserved, Family::Ipv4).unwrap();
        assert_eq!(fs.components[0].pairs[0].value, 0x0f);
        // an IPv6 fragment mask has no DF bit: bit 0 is ignored on decode
        let frag_v6 = [0x0c, 0x81, 0x1f];
        let fs = parse_nlri(&frag_v6, Family::Ipv6).unwrap();
        assert_eq!(fs.components[0].pairs[0].value, 0x0e);
        // the flow label is IPv6-only (RFC 8956 §3.7); its value is 20 bits,
        // encoded in the 4-octet numeric form
        let flow = [0x0d, 0xa1, 0x00, 0x01, 0x23, 0x45];
        assert!(parse_nlri(&flow, Family::Ipv4).is_err());
        assert!(parse_nlri(&flow, Family::Ipv6).is_ok());
        // the reserved operator bit is dropped on decode
        let reserved_bit = [0x03, 0x89, 0x06]; // op 0x89 = END | 0x08 | EQ
        let fs = parse_nlri(&reserved_bit, Family::Ipv4).unwrap();
        assert_eq!(fs.components[0].pairs[0].op, OP_EQ | OP_END);
        // a leading AND bit is dropped on decode
        let leading_and = [0x03, 0xc1, 0x06]; // op 0xc1 = END | AND | EQ
        let fs = parse_nlri(&leading_and, Family::Ipv4).unwrap();
        assert_eq!(fs.components[0].pairs[0].op, OP_EQ | OP_END);
    }

    #[test]
    fn malformed_ec_lengths_rejected() {
        let mut buf = [0u8; 24];
        buf[0] = 0x80;
        buf[1] = ACT_TRAFFIC_RATE;
        assert!(parse_action_ec(&buf[..7]).is_err());
        assert!(parse_action_ec(&buf[..12]).is_err());
        // a 20-octet community that is not rt-redirect-ipv6 is rejected
        let mut v6 = [0u8; 20];
        v6[0] = 0x00;
        v6[1] = 0x99;
        assert!(parse_action_ec(&v6).is_err());
        let mut short8 = [0u8; 8];
        short8[0] = ACT_REDIRECT_IPV6_HI;
        short8[1] = ACT_REDIRECT_IPV6_LO;
        assert!(parse_action_ec(&short8).is_err());
    }

    // RFC 8955 §4.2.1.1: len=11 encodes an 8-octet operand, and re-encoding
    // it must not shift a u64 by 64 (debug panic / release mis-check). The
    // width canonicalization keeps a genuinely 8-octet value 8 octets wide
    // and shrinks a zero-padded narrow value to its minimal form.
    #[test]
    fn eight_octet_operand_roundtrip() {
        let framed = [
            0x0a, 0x0a, 0xb1, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        ];
        let (fs, consumed) = parse_nlri_frame(&framed, Family::Ipv4).unwrap();
        assert_eq!(consumed, framed.len());
        let pair = fs.components[0].pairs[0];
        assert_eq!(ComponentSpec::pair_value_len(pair.op), 8);
        assert_eq!(pair.value, 0x0102_0304_0506_0708);
        let mut out = [0u8; 32];
        let n = write_nlri_frame(&fs, &mut out).unwrap();
        assert_eq!(&out[..n], &framed[..]);

        // a value the 8-octet operand zero-pads collapses to the minimal
        // width, so the padded and the narrow advertisement are one identity
        let padded = [0x0a, 0x0a, 0xb1, 0, 0, 0, 0, 0, 0, 0, 0x01];
        let (fs, _) = parse_nlri_frame(&padded, Family::Ipv4).unwrap();
        let pair = fs.components[0].pairs[0];
        assert_eq!(ComponentSpec::pair_value_len(pair.op), 1);
        assert_eq!(pair.value, 1);
        let mut out = [0u8; 32];
        let n = write_nlri_frame(&fs, &mut out).unwrap();
        assert_eq!(&out[..n], &[0x03, 0x0a, 0x81, 0x01]);
    }

    // RFC 8955 §4.2.2.9/§4.2.2.12: types 9 and 12 take bitmask_op only, so the
    // second reserved-zero bit (0x04, numeric_op's lt) marks a numeric
    // comparison this component cannot carry. Reinterpreting it as a mask test
    // would change the meaning the peer encoded, so decode refuses it.
    #[test]
    fn bitmask_lt_position_is_rejected() {
        let framed = [0x03, 0x09, 0x84, 0x02];
        assert_eq!(
            parse_nlri_frame(&framed, Family::Ipv4).unwrap_err(),
            NlriError::BadValue
        );
        // the same bit on the fragment component, and combined with the NOT
        // bit so only 0x04 separates it from a legal bitmask op
        for framed in [[0x03, 0x0c, 0x84, 0x02], [0x03, 0x0c, 0x86, 0x02]] {
            assert_eq!(
                parse_nlri_frame(&framed, Family::Ipv4).unwrap_err(),
                NlriError::BadValue,
                "framed={framed:02x?}"
            );
        }
        // the bitmask NOT+M shape with the same operand still decodes
        let (fs, _) = parse_nlri_frame(&[0x03, 0x0c, 0x83, 0x02], Family::Ipv4).unwrap();
        assert_eq!(fs.components[0].pairs[0].op, OP_END | OP_NOT | OP_MATCH);
        assert_eq!(fs.components[0].pairs[0].value, 0x02);
    }

    // RFC 8956 §3.1: padding bits MUST be 0 on encoding and are ignored on
    // decoding, so non-zero padding is cleaned up on re-encode.
    #[test]
    fn v6_prefix_padding_bits_are_cleared() {
        let framed = [0x08, 0x01, 0x21, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0xff];
        let (fs, consumed) = parse_nlri_frame(&framed, Family::Ipv6).unwrap();
        assert_eq!(consumed, framed.len());
        let p = &fs.components[0].prefix;
        assert_eq!((p.len, p.offset, p.pattern_len), (33, 0, 5));
        assert_eq!(&p.pattern[..5], &[0x20, 0x01, 0x0d, 0xb8, 0x80]);
        let mut out = [0u8; 16];
        let n = write_nlri_frame(&fs, &mut out).unwrap();
        assert_eq!(
            &out[..n],
            &[0x08, 0x01, 0x21, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x80]
        );
        // RFC 8956 §3.8.2 Table 3 source prefix with its trailing padding bit
        // set: decode clears it and re-encode reproduces the RFC bytes.
        let dirty = [0x08, 0x02, 0x68, 0x41, 0x24, 0x68, 0xac, 0xf1, 0x35];
        let (fs, _) = parse_nlri_frame(&dirty, Family::Ipv6).unwrap();
        assert_eq!(
            &fs.components[0].prefix.pattern[..5],
            &[0x24, 0x68, 0xac, 0xf1, 0x34]
        );
        let mut out = [0u8; 16];
        let n = write_nlri_frame(&fs, &mut out).unwrap();
        assert_eq!(
            &out[..n],
            &[0x08, 0x02, 0x68, 0x41, 0x24, 0x68, 0xac, 0xf1, 0x34]
        );
        // IPv4 prefixes take the same cleanup: the /20's junk low nibble is
        // masked off, so the dirty form decodes to the clean one.
        let v4 = [0x05, 0x01, 0x14, 0xc0, 0x00, 0x0f];
        let (fs, _) = parse_nlri_frame(&v4, Family::Ipv4).unwrap();
        assert_eq!(fs.components[0].prefix.pattern[2], 0x00);
        let mut out = [0u8; 16];
        let n = write_nlri_frame(&fs, &mut out).unwrap();
        assert_eq!(&out[..n], &[0x05, 0x01, 0x14, 0xc0, 0x00, 0x00]);
    }

    // Finding F080-10: one policy must have one identity. A prefix advertised
    // with junk in the bits above its length and an operand wider than its
    // value needs must decode to the same Flowspec as the clean form, so the
    // store's byte-equality duplicate check sees one policy where the peer
    // (and gobgpd, which preserves operand widths — 0.8.0 T080-21) may have
    // sent two.
    #[test]
    fn non_canonical_wire_forms_decode_to_the_canonical_entry() {
        // the audit's example: dst 192.0.2.15 with the /20's low nibble set
        // (0x2f) next to the clean encoding of the same /20 (0x20), tcp,
        // port 25
        let junk = [
            0x0b, 0x01, 0x14, 0xc0, 0x00, 0x2f, 0x03, 0x81, 0x06, 0x04, 0x81, 0x19,
        ];
        let clean = [
            0x0b, 0x01, 0x14, 0xc0, 0x00, 0x20, 0x03, 0x81, 0x06, 0x04, 0x81, 0x19,
        ];
        let (fs_junk, _) = parse_nlri_frame(&junk, Family::Ipv4).unwrap();
        let (fs_clean, _) = parse_nlri_frame(&clean, Family::Ipv4).unwrap();
        assert_eq!(fs_junk, fs_clean);
        let mut out = [0u8; 32];
        let n = write_nlri_frame(&fs_junk, &mut out).unwrap();
        assert_eq!(&out[..n], &clean[..]);

        // dst port 80 in the 2-octet operand form equals the 1-octet form
        let wide = [0x04, 0x05, 0x91, 0x00, 0x50];
        let narrow = [0x03, 0x05, 0x81, 0x50];
        let (fs_wide, _) = parse_nlri_frame(&wide, Family::Ipv4).unwrap();
        let (fs_narrow, _) = parse_nlri_frame(&narrow, Family::Ipv4).unwrap();
        assert_eq!(fs_wide, fs_narrow);

        // the 4-octet encoding of port 80 equals the 1-octet form
        let four_octet = [0x06, 0x04, 0xa1, 0x00, 0x00, 0x00, 0x50];
        let (fs_four, _) = parse_nlri_frame(&four_octet, Family::Ipv4).unwrap();
        let narrow_port = [0x03, 0x04, 0x81, 0x50];
        let (fs_narrow_port, _) = parse_nlri_frame(&narrow_port, Family::Ipv4).unwrap();
        assert_eq!(fs_four, fs_narrow_port);

        // the flow label keeps the SHOULD 4-octet width (RFC 8956 §3.7), so
        // a narrow operand widens to the same identity
        let narrow_fl = [0x03, 0x0d, 0x81, 0x2a];
        let (fs_fl, _) = parse_nlri_frame(&narrow_fl, Family::Ipv6).unwrap();
        let mut out = [0u8; 16];
        let n = write_nlri_frame(&fs_fl, &mut out).unwrap();
        assert_eq!(&out[..n], &[0x06, 0x0d, 0xa1, 0x00, 0x00, 0x00, 0x2a]);
    }

    // RFC 8956 §3.6 Figure 1: bit 0 is reserved. A mask that normalizes to 0
    // is malformed instead of an always-true component.
    #[test]
    fn v6_fragment_mask_normalization() {
        let only_df = [0x03, 0x0c, 0x81, 0x01];
        assert_eq!(
            parse_nlri_frame(&only_df, Family::Ipv6).unwrap_err(),
            NlriError::BadValue
        );
        // the same operand still means DF under IPv4
        let (fs, _) = parse_nlri_frame(&only_df, Family::Ipv4).unwrap();
        assert_eq!(fs.components[0].pairs[0].value, u64::from(FRAG_DF));
        // a composite mask keeps its non-reserved bits
        let composite = [0x03, 0x0c, 0x81, 0x05];
        let (fs, _) = parse_nlri_frame(&composite, Family::Ipv6).unwrap();
        assert_eq!(fs.components[0].pairs[0].value, u64::from(FRAG_FF));
    }

    // RFC 8955 §4.2.2.12 Figure 4 reserves bits 4-7 of the IPv4 fragment
    // mask, so an operand built only from them normalizes to an empty mask:
    // m=1 then matches every packet and m=0 matches none. Both are refused
    // for IPv4 exactly as for IPv6, matching the JSON ingest rules.
    #[test]
    fn v4_fragment_mask_normalization() {
        // m=1 over an empty mask matches every packet of the family
        let only_reserved = [0x03, 0x0c, 0x81, 0x10];
        assert_eq!(
            parse_nlri_frame(&only_reserved, Family::Ipv4).unwrap_err(),
            NlriError::BadValue
        );
        // m=0 over an empty mask matches no packet
        let empty_not_match = [0x03, 0x0c, 0x80, 0x00];
        assert_eq!(
            parse_nlri_frame(&empty_not_match, Family::Ipv4).unwrap_err(),
            NlriError::BadValue
        );
        // the same operands stay refused under IPv6
        assert_eq!(
            parse_nlri_frame(&only_reserved, Family::Ipv6).unwrap_err(),
            NlriError::BadValue
        );
        assert_eq!(
            parse_nlri_frame(&empty_not_match, Family::Ipv6).unwrap_err(),
            NlriError::BadValue
        );
        // every bit the IPv4 operand can express still decodes
        for (operand, want) in [
            (0x01u8, FRAG_DF),
            (0x02, FRAG_ISF),
            (0x04, FRAG_FF),
            (0x08, FRAG_LF),
            (0x0f, FRAG_DF | FRAG_ISF | FRAG_FF | FRAG_LF),
        ] {
            let framed = [0x03, 0x0c, 0x81, operand];
            let (fs, _) = parse_nlri_frame(&framed, Family::Ipv4).unwrap();
            assert_eq!(fs.components[0].pairs[0].value, u64::from(want));
        }
    }

    // RFC 8956 §3.7: the flow label is a 20-bit field; decode keeps accepting
    // any operand width but rejects a value above 20 bits.
    #[test]
    fn flow_label_value_is_limited_to_20_bits() {
        let wide = [0x06, 0x0d, 0xa1, 0x00, 0x10, 0x00, 0x00];
        assert_eq!(
            parse_nlri_frame(&wide, Family::Ipv6).unwrap_err(),
            NlriError::BadValue
        );
        let wider = [0x0a, 0x0d, 0xb1, 0, 0, 0, 1, 0, 0, 0, 0];
        assert_eq!(
            parse_nlri_frame(&wider, Family::Ipv6).unwrap_err(),
            NlriError::BadValue
        );
        let max = [0x06, 0x0d, 0xa1, 0x00, 0x0f, 0xff, 0xff];
        let (fs, _) = parse_nlri_frame(&max, Family::Ipv6).unwrap();
        assert_eq!(fs.components[0].pairs[0].value, 0x000f_ffff);
    }

    // RFC 8956 §3.1: "length MUST be in the range offset < length < 129 or
    // the component is malformed"; only length=0 with offset=0 is exempt.
    #[test]
    fn v6_prefix_offset_equal_length_rejected() {
        assert_eq!(
            parse_nlri(&[0x01, 0x20, 0x20], Family::Ipv6).unwrap_err(),
            NlriError::Truncated
        );
        assert_eq!(
            parse_nlri(&[0x01, 0x20, 0x21], Family::Ipv6).unwrap_err(),
            NlriError::Truncated
        );
        let fs = parse_nlri(&[0x01, 0x00, 0x00], Family::Ipv6).unwrap();
        assert_eq!(fs.components[0].prefix.len, 0);
        assert_eq!(fs.components[0].prefix.pattern_len, 0);
    }
}
