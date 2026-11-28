//! Cross-check the RFC 8955 §7 action codec against the acceptance domain of
//! the two decoders that carry FlowSpec actions in production.
//!
//! `write_action_ec`/`parse_action_ec` (`flowspec_common::nlri`) have no
//! production caller: the adapter builds actions from gobgpd's structured API
//! (`crates/flowspec-gobgp/src/convert/action.rs`) and the agent validates the
//! JSON form (`crates/flowspec-agent/src/action.rs`).
//! Nothing ties either decoder to the wire format the codec advertises, so the
//! three can drift apart silently.
//! These tests hold the codec to their shared acceptance domain: an action
//! either decoder can produce must encode to the community number RFC 8955 §7
//! Table 8 assigns and parse back to the same action, and a value both
//! decoders refuse must not survive the codec either.
//!
//! Every case names the decoder that sets it, so a change on either side has
//! to come back here.
//! The JSON half of the rate boundary is already pinned in the agent's own
//! tests (`crates/flowspec-agent/src/convert/tests.rs`,
//! `rejects_rate_limits_that_quantize_to_a_discard` and its packets twin), so
//! a move on either side breaks a test: that one when the validator's boundary
//! moves, this one when the codec's does.

use flowspec_common::nlri::{parse_action_ec, write_action_ec};
use flowspec_common::wire::{FsAction, NlriError, RedirectTarget};

/// Encode one action into its extended community, panicking on a refusal.
fn encode(action: FsAction) -> Vec<u8> {
    let mut buf = [0u8; 20];
    let len = write_action_ec(&action, &mut buf)
        .unwrap_or_else(|err| panic!("{action:?} must encode, got {err:?}"));
    buf[..len].to_vec()
}

/// One action's whole trip through the codec: the encoder's refusal, or the
/// decoder's when the bytes it just wrote are not acceptable to it.
fn codec_verdict(action: FsAction) -> Result<FsAction, NlriError> {
    let mut buf = [0u8; 20];
    let len = write_action_ec(&action, &mut buf)?;
    parse_action_ec(&buf[..len])
}

// RFC 8955 §7 Table 8 assigns one community number to each action, and the
// structured decoder reads those same numbers off gobgpd's extcom variants
// (`action_from_extcom`), so the bytes below are what a peer, the adapter,
// and the JSON form all have to agree on.
// The IPv6 redirect is the 20-octet rt-redirect-ipv6 of RFC 8956 §6.1, which
// gobgpd carries in a separate ip6-extcom attribute that `actions_from_pattrs`
// folds in.
#[test]
fn every_accepted_action_encodes_to_its_rfc_community_and_decodes_back() {
    let cases: &[(&str, FsAction, &[u8])] = &[
        (
            // `action_from_json`'s "discard" arm maps {"kind":"discard"} to a
            // zero rate, the RFC 8955 §7.1 all-drop rate; the informational
            // 2-octet id stays 0.
            "discard, the agent's rate 0.0",
            FsAction::TrafficRate { bytes_per_sec: 0.0 },
            &[0x80, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        ),
        (
            // Its "rate-limit" arm refuses bytes_per_sec < 1.0, so 1.0 is the
            // floor a rule can carry and must still be a legal 0x8006 float.
            "rate-limit at the 1.0 B/s floor",
            FsAction::TrafficRate { bytes_per_sec: 1.0 },
            &[0x80, 0x06, 0x00, 0x00, 0x3f, 0x80, 0x00, 0x00],
        ),
        (
            "rate-limit 100.5 B/s, fractional and finite",
            FsAction::TrafficRate {
                bytes_per_sec: 100.5,
            },
            &[0x80, 0x06, 0x00, 0x00, 0x42, 0xc9, 0x00, 0x00],
        ),
        (
            "rate-limit f32::MAX, the largest finite rate the agent accepts",
            FsAction::TrafficRate {
                bytes_per_sec: f32::MAX,
            },
            &[0x80, 0x06, 0x00, 0x00, 0x7f, 0x7f, 0xff, 0xff],
        ),
        (
            // Its "rate-limit-packets" arm refuses pps < 1.0, the same floor
            // as bytes.
            "rate-limit-packets at the 1.0 pps floor",
            FsAction::TrafficRatePackets { pps: 1.0 },
            &[0x80, 0x0c, 0x00, 0x00, 0x3f, 0x80, 0x00, 0x00],
        ),
        (
            // 0x800c is the community gobgpd surfaces as an unknown extcom and
            // the adapter refuses rather than install an actionless (fail-open)
            // rule (the `TRAFFIC_RATE_PACKETS_EC` arm of `action_from_extcom`).
            // The JSON-only form still has to encode and read it here, or
            // neither side has a reference.
            "rate-limit-packets 100.5 pps (the 0x800c community)",
            FsAction::TrafficRatePackets { pps: 100.5 },
            &[0x80, 0x0c, 0x00, 0x00, 0x42, 0xc9, 0x00, 0x00],
        ),
        (
            // Its "traffic-action" arm defaults both flags to false, so the
            // all-zero form is an accepted action and not a missing one.
            "traffic-action with neither bit",
            FsAction::TrafficAction {
                terminal: false,
                sample: false,
            },
            &[0x80, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        ),
        (
            "traffic-action terminal (T, RFC 8955 §7.3)",
            FsAction::TrafficAction {
                terminal: true,
                sample: false,
            },
            &[0x80, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
        ),
        (
            "traffic-action sample (S, RFC 8955 §7.3)",
            FsAction::TrafficAction {
                terminal: false,
                sample: true,
            },
            &[0x80, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02],
        ),
        (
            "traffic-action terminal and sample",
            FsAction::TrafficAction {
                terminal: true,
                sample: true,
            },
            &[0x80, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03],
        ),
        (
            // Its "redirect" arm can only name a redirect id, which it sets as
            // the local administrator with AS 0; that is the shape the JSON
            // form installs and the REDIR map keys on.
            "redirect id in the agent's AS:nn shape",
            FsAction::Redirect(RedirectTarget::As2 { asn: 0, local: 42 }),
            &[0x80, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a],
        ),
        (
            // `action_from_extcom` maps the two-octet-AS extcom verbatim.
            "redirect AS:nn from the structured extcom",
            FsAction::Redirect(RedirectTarget::As2 {
                asn: 65001,
                local: 42,
            }),
            &[0x80, 0x08, 0xfd, 0xe9, 0x00, 0x00, 0x00, 0x2a],
        ),
        (
            // The JSON redirect id is a u32; of the four target forms only the
            // AS:nn one carries a full 32-bit local administrator (RFC 8955
            // §7.4), so an id above u16::MAX has to survive here.
            "redirect id above u16::MAX in the AS:nn shape",
            FsAction::Redirect(RedirectTarget::As2 {
                asn: 0,
                local: 0x00ff_ffff,
            }),
            &[0x80, 0x08, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff],
        ),
        (
            // `action_from_extcom` maps the four-octet-IPv4 extcom.
            "redirect IPv4:nn from the structured extcom",
            FsAction::Redirect(RedirectTarget::Ipv4 {
                addr: [10, 0, 0, 1],
                local: 7,
            }),
            &[0x81, 0x08, 10, 0, 0, 1, 0, 0x07],
        ),
        (
            // `action_from_extcom` maps the four-octet-AS extcom.
            "redirect AS4:nn from the structured extcom",
            FsAction::Redirect(RedirectTarget::As4 {
                asn: 4_200_000_000,
                local: 9,
            }),
            &[0x82, 0x08, 0xfa, 0x56, 0xea, 0x00, 0x00, 0x09],
        ),
        (
            // The `RedirectIpv6AddressSpecific` arm maps the ip6-extcom
            // attribute's rt-redirect-ipv6 (RFC 8956 §6.1): type 0x000d,
            // 16-octet address, 2-octet local administrator.
            "redirect IPv6:nn, the 20-octet RFC 8956 §6.1 form",
            FsAction::Redirect(RedirectTarget::Ipv6 {
                addr: [
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
                ],
                local: 11,
            }),
            &[
                0x00, 0x0d, // type 0x000d
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, // 2001:db8::1
                0x00, 0x0b, // local administrator
            ],
        ),
        (
            // Its "mark" arm accepts 0..=63, the six bits RFC 8955 §7.5
            // defines.
            "mark dscp 0",
            FsAction::Marking { dscp: 0 },
            &[0x80, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        ),
        (
            "mark dscp 46 (EF)",
            FsAction::Marking { dscp: 46 },
            &[0x80, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2e],
        ),
        (
            "mark dscp 63, the top of the field",
            FsAction::Marking { dscp: 63 },
            &[0x80, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3f],
        ),
    ];
    for &(label, action, bytes) in cases {
        assert_eq!(encode(action), bytes, "encoded community for {label}");
        assert_eq!(
            parse_action_ec(bytes).unwrap_or_else(|err| panic!("{label}: {err:?}")),
            action,
            "decoded action for {label}"
        );
    }
}

// The refusal boundary the decoders share. The agent refuses these before an
// action exists, and a peer must not be able to install through the wire what
// the JSON API rejects, so the codec has to refuse the same values.
#[test]
fn the_values_either_decoder_refuses_do_not_survive_the_byte_codec() {
    // Below one unit per second: the data plane's integer token model decodes
    // any sub-1 rate to 0, and 0 is all-drop, so both paths refuse it instead
    // of turning the slowest advertised limit into a blackhole
    // (the agent's two rate arms; `decode_rate` in nlri.rs).
    for sub_rate in [0.5, 0.999_999, f32::MIN_POSITIVE] {
        assert_eq!(
            codec_verdict(FsAction::TrafficRate {
                bytes_per_sec: sub_rate
            }),
            Err(NlriError::RateBelowOne),
            "a bytes/sec rate of {sub_rate} must not decode as an action"
        );
        assert_eq!(
            codec_verdict(FsAction::TrafficRatePackets { pps: sub_rate }),
            Err(NlriError::RateBelowOne),
            "a packets/sec rate of {sub_rate} must not decode as an action"
        );
    }
    // The two sides have to part company at exactly the same value: 1.0 is a
    // legal rate (asserted by the round-trip above) and its immediate
    // predecessor in f32 is not.
    let below_one = f32::from_bits(1.0f32.to_bits() - 1);
    assert_eq!(
        codec_verdict(FsAction::TrafficRate {
            bytes_per_sec: below_one
        }),
        Err(NlriError::RateBelowOne),
        "the largest f32 below 1.0 must be refused, as the JSON path refuses it"
    );
    // Rate 0 is not in this list: RFC 8955 §7.1 makes it the discard, and both
    // decoders agree on it — the JSON path spells it {"kind":"discard"} and
    // the codec round-trips the zero rate in the table above.

    // On encoding a rate MUST NOT be negative (RFC 8955 §7.1/§7.2), and the
    // agent refuses everything that is not a finite rate of at least 1.0
    // (its "rate-limit" arm), so an action it accepts can never carry one.
    for negative in [-0.5, -1.0, f32::NEG_INFINITY] {
        assert_eq!(
            codec_verdict(FsAction::TrafficRate {
                bytes_per_sec: negative
            }),
            Err(NlriError::ValueTooLong),
            "the encoder must refuse the negative bytes/sec rate {negative}"
        );
        assert_eq!(
            codec_verdict(FsAction::TrafficRatePackets { pps: negative }),
            Err(NlriError::ValueTooLong),
            "the encoder must refuse the negative packets/sec rate {negative}"
        );
    }
    // A non-finite rate is not a rate: the agent refuses it up front
    // (its "rate-limit" arm) and the decoder refuses the bits, so it cannot
    // become a silent discard-all either way.
    for not_a_rate in [f32::INFINITY, f32::NAN] {
        assert_eq!(
            codec_verdict(FsAction::TrafficRate {
                bytes_per_sec: not_a_rate
            }),
            Err(NlriError::BadValue),
            "the codec must refuse {not_a_rate} as a bytes/sec rate"
        );
        assert_eq!(
            codec_verdict(FsAction::TrafficRatePackets { pps: not_a_rate }),
            Err(NlriError::BadValue),
            "the codec must refuse {not_a_rate} as a packets/sec rate"
        );
    }

    // DSCP lives in six bits (RFC 8955 §7.5) and the agent refuses dscp > 63
    // (its "mark" arm); folding the high bits down would silently remark a
    // different codepoint, so the encoder refuses instead.
    for dscp in [64, 255] {
        assert_eq!(
            codec_verdict(FsAction::Marking { dscp }),
            Err(NlriError::ValueTooLong),
            "the encoder must refuse dscp {dscp}"
        );
    }
}

// Two fields the RFC leaves free, and the decoders must read them the same way:
// gobgpd hands the adapter parsed values (so it never sees them), while the
// byte codec sees them raw. If the codec ever interpreted either, a route from
// a peer and the same route through gobgpd would install different actions.
#[test]
fn fields_the_rfc_leaves_free_do_not_change_the_decoded_action() {
    // RFC 8955 §7.1: the 2-octet id of traffic-rate-bytes "is purely
    // informational and SHOULD NOT be interpreted by the implementation", so a
    // peer may put its AS there; the action is the float alone.
    let with_id = [0x80, 0x06, 0xfd, 0xe8, 0x42, 0xc9, 0x00, 0x00];
    let rate = FsAction::TrafficRate {
        bytes_per_sec: 100.5,
    };
    assert_eq!(parse_action_ec(&with_id), Ok(rate));
    // Re-encoding normalizes the informational id to 0, as the encoder always
    // wrote it, so the canonical form is the one the JSON path produces.
    assert_eq!(
        encode(rate),
        [0x80, 0x06, 0x00, 0x00, 0x42, 0xc9, 0x00, 0x00]
    );

    // RFC 8955 §7.5: the reserved bits of the marking community "MUST be
    // ignored during decoding", which is why `action_from_extcom`'s
    // `TrafficRemark` arm masks with 0x3f instead of rejecting the community.
    let dirty_dscp = [0x80, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0xae];
    assert_eq!(
        parse_action_ec(&dirty_dscp),
        Ok(FsAction::Marking { dscp: 46 })
    );

    // RFC 8955 §7.3 defines only the 2 least significant bits of the last
    // octet, so the undefined ones must not leak into the action either.
    let dirty_flags = [0x80, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfd];
    assert_eq!(
        parse_action_ec(&dirty_flags),
        Ok(FsAction::TrafficAction {
            terminal: true,
            sample: false,
        })
    );
}
