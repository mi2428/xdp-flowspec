//! Token-bucket rate policy, the single model behind every rate action.
//!
//! The eBPF data plane keeps one bucket per rule slot and CPU: `tokens` holds
//! the byte (or packet) budget and `last_ns` holds the REFILL HORIZON, the
//! instant up to which credit has been granted.
//! A packet charges its cost and is dropped when the bucket cannot pay.
//! The arithmetic lives here, next to the contract constants, so the host
//! tests exercise exactly the code the verifier loads.
//!
//! Refill is fractional: a packet credits `floor(elapsed_ns * per_sec / 1e9)`
//! tokens for the time since the horizon, so a rule refills continuously
//! instead of in whole-second steps.
//! Crediting whole seconds only (the 0.4.0 model) made a flow that never went
//! quiet for a full second refill nothing, and a flow that crossed a second
//! boundary get its whole second's worth at once.
//! The horizon then advances by exactly the time the credit buys
//! ([`refill_span_ns`]), which leaves the sub-token remainder — less than one
//! token's worth of elapsed time — in the horizon instead of discarding it:
//! a rule slower than its own packet rate accumulates credit across packets
//! instead of starving, and no accumulator field is needed beside the two the
//! bucket already has.
//!
//! Every product stays inside 64 bits on purpose: a 128-bit product lowers to
//! the `__multi3` helper, which does not exist in the eBPF runtime.
//! Elapsed time is therefore split into whole seconds (`per_sec * seconds`)
//! and a sub-second remainder (`remainder * per_sec / NS_PER_SEC`), and the
//! published ceiling [`MAX_RATE`] is the largest rate for which both products
//! fit `u64` — see its doc for the derivation.

/// Nanoseconds in one second: the refill denominator.
pub const NS_PER_SEC: u64 = 1_000_000_000;

/// Largest per-second rate the fractional refill carries exactly, in bytes or
/// packets per second.
///
/// The horizon step multiplies credited tokens by [`NS_PER_SEC`], and the
/// sub-second term multiplies a remainder below [`NS_PER_SEC`] by the rate, so
/// the rate must satisfy `rate * NS_PER_SEC <= u64::MAX`.
/// That bound gives `u64::MAX / 1e9 = 18_446_744_073`, about 147.6 Gbit/s of
/// bytes per second; the whole-second term is looser (`(NS_PER_SEC - 1) * rate`
/// still fits at 18_446_744_092), so this is the binding one.
/// A rate above the ceiling is policed as the ceiling: one burst's worth is
/// then over 18 GB, which no link this data plane attaches to can deliver, so
/// the clamp is unobservable.
pub const MAX_RATE: u64 = u64::MAX / NS_PER_SEC;

/// Smallest byte-rate burst, in octets: one standard Ethernet frame.
///
/// The bucket is clamped to the burst and cannot pay a charge larger than it,
/// so the floor must cover the largest single charge the model expects to
/// admit — one 1500-octet frame (RFC 894 §2's maximum IP datagram on an
/// Ethernet, and the MTU a rule is written for).
/// A frame longer than both the configured rate and this floor is never
/// admitted on that rule, because credit beyond the burst is discarded; a
/// rule policing jumbo frames therefore configures a rate at least as large as
/// the frame length.
/// The floor used to be 64 KiB, which had to hold a whole refill period of a
/// slow rule's traffic; sub-second refill removes that job, which is why one
/// frame is the whole floor now.
pub const MIN_BYTE_BURST: u64 = 1_500;

/// Smallest charge a byte-rate action records, in octets.
///
/// The cost is the packet length with this floor, so tiny frames cannot ride a
/// byte rate by staying below it.
pub const MIN_BYTE_COST: u64 = 64;

/// Smallest packet-rate burst, in packets: one packet must be admissible on a
/// fresh bucket at any configured rate.
pub const MIN_PACKET_BURST: u64 = 1;

// A bucket cannot pay a charge above its burst, so a floor below the minimum
// charge would leave every frame unpayable on a slow rule.
const _: () = assert!(MIN_BYTE_BURST >= MIN_BYTE_COST);

/// Tokens an elapsed interval credits: `min(burst, floor(elapsed_ns * per_sec
/// / NS_PER_SEC))`, folded into whole seconds plus a sub-second remainder so
/// neither product needs a 128-bit intermediate.
///
/// `per_sec` is clamped to [`MAX_RATE`] and the second count to
/// `NS_PER_SEC - 1` (31 years of idle time), the two bounds that keep every
/// multiply inside `u64`; the second cap shrinks the credit only for a rule so
/// slow that its burst takes longer than 31 years to fill.
/// A caller advances the horizon by [`refill_span_ns`] of the returned tokens.
#[inline]
pub fn refill_tokens(elapsed_ns: u64, per_sec: u64, burst: u64) -> u64 {
    if per_sec == 0 || elapsed_ns == 0 || burst == 0 {
        return 0;
    }
    let per_sec = per_sec.min(MAX_RATE);
    // Whole seconds first: `(NS_PER_SEC - 1) * MAX_RATE` fits `u64`, so the
    // second count is capped there and a bucket idle for longer is credited
    // as 31 years.
    let seconds = (elapsed_ns / NS_PER_SEC).min(NS_PER_SEC - 1);
    let whole = (per_sec * seconds).min(burst);
    if whole >= burst {
        return burst;
    }
    // Bounded for the same reason: `remainder < NS_PER_SEC`, so the product
    // stays below `MAX_RATE * NS_PER_SEC <= u64::MAX`. With `whole < burst`
    // the sum is at most `per_sec * NS_PER_SEC`, so the add cannot wrap.
    let remainder = elapsed_ns % NS_PER_SEC;
    (whole + remainder * per_sec / NS_PER_SEC).min(burst)
}

/// The horizon step a credit buys: `tokens * NS_PER_SEC / per_sec`, the time
/// whose refill is exactly `tokens` rounded down.
///
/// Advancing the horizon by this instead of to the current instant keeps the
/// remainder — less than one token's worth of time — pending, so the next
/// packet's credit starts from it.
/// For tokens from [`refill_tokens`] the step never exceeds the elapsed time
/// they were computed from, and `tokens` is clamped to [`MAX_RATE`] so the
/// multiply fits `u64`.
#[inline]
pub fn refill_span_ns(tokens: u64, per_sec: u64) -> u64 {
    if per_sec == 0 {
        return 0;
    }
    let per_sec = per_sec.min(MAX_RATE);
    tokens.min(MAX_RATE) * NS_PER_SEC / per_sec
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bucket the data plane keeps per rule slot and CPU.
    struct Bucket {
        tokens: u64,
        last_ns: u64,
    }

    impl Bucket {
        /// A bucket drained at `now_ns`: the tests start from empty so the
        /// burst cannot hide what the refill does.
        fn drained(now_ns: u64) -> Self {
            Bucket {
                tokens: 0,
                last_ns: now_ns,
            }
        }

        /// The arithmetic of the data plane's `take_tokens` without the map
        /// access: credit, clamp, horizon step, then charge or drop.
        fn charge(&mut self, now_ns: u64, per_sec: u64, burst: u64, cost: u64) -> bool {
            let elapsed = now_ns - self.last_ns;
            let credit = refill_tokens(elapsed, per_sec, burst);
            let step = refill_span_ns(credit, per_sec);
            assert!(step <= elapsed, "horizon ran past now: {step} > {elapsed}");
            self.tokens = (self.tokens + credit).min(burst);
            self.last_ns += step;
            if self.tokens >= cost {
                self.tokens -= cost;
                true
            } else {
                false
            }
        }
    }

    /// `refill_tokens` is the widened product, exactly: the reference uses the
    /// 128-bit multiply the data path cannot afford, so any folding error
    /// shows up as a mismatch.
    #[test]
    fn credit_equals_the_widened_product() {
        let cases = [
            (0u64, 1u64, 1500u64),
            (1, 1, 1500),
            (999_999_999, 1, 1500),
            (999_999_999, 999, 1_000_000),
            (500_000_000, 999, 1500),
            (1_000_000_000, 700, 1500),
            (1_500_000_000, 700, 1500),
            (3_000_000_000, 65_536, 65_536),
            (u64::MAX / 2, MAX_RATE, MAX_RATE),
            (NS_PER_SEC * (NS_PER_SEC - 1), 1000, 1500),
        ];
        for (elapsed, per_sec, burst) in cases {
            let want = (u128::from(elapsed) * u128::from(per_sec) / u128::from(NS_PER_SEC))
                .min(u128::from(burst)) as u64;
            assert_eq!(
                refill_tokens(elapsed, per_sec, burst),
                want,
                "elapsed={elapsed} rate={per_sec} burst={burst}"
            );
        }
    }

    /// A whole-second multiple, a sub-second slice and a fraction of the
    /// remainder all add up to the same credit as one equal interval: the
    /// refill has no step at the second boundary any more.
    #[test]
    fn sub_second_intervals_accumulate_without_a_step() {
        // 1000 B/s in 100 ms slices: 100 tokens each, exactly.
        let mut bucket = Bucket::drained(0);
        let mut credit = 0;
        for slice in 0..10 {
            let now = slice * 100_000_000;
            let before = bucket.tokens;
            assert!(bucket.charge(now + 100_000_000, 1000, MIN_BYTE_BURST, 1));
            credit += bucket.tokens - before + 1;
        }
        assert_eq!(credit, 1000, "100 ms slices lost credit across 1 s");

        // The same second in one call credits the same 1000 tokens.
        let mut whole = Bucket::drained(0);
        assert_eq!(refill_tokens(NS_PER_SEC, 1000, MIN_BYTE_BURST), 1000);
        assert!(whole.charge(NS_PER_SEC, 1000, MIN_BYTE_BURST, 1));
        assert_eq!(whole.tokens, 999);
    }

    /// A pace that does not divide the token interval must still deliver the
    /// configured rate: 7 B/s charged every 100 ms delivers 14 bytes in 2 s,
    /// where a bucket that discarded the remainder per packet delivered 0.
    #[test]
    fn fractional_remainder_is_carried_not_discarded() {
        let mut bucket = Bucket::drained(0);
        let mut delivered = 0;
        for packet in 1..=20u64 {
            if bucket.charge(packet * 100_000_000, 7, MIN_BYTE_BURST, 1) {
                delivered += 1;
            }
        }
        assert_eq!(delivered, 14, "7 B/s for 2 s must deliver 14 bytes");
    }

    /// A rule slower than its packet rate keeps accumulating credit: 1 B/s
    /// charged every 100 ms pays its first byte after a second, not never.
    #[test]
    fn slow_rule_does_not_starve() {
        let mut bucket = Bucket::drained(0);
        let mut arrival = None;
        let mut delivered = 0;
        for packet in 1..=25u64 {
            let now = packet * 100_000_000;
            if bucket.charge(now, 1, MIN_BYTE_BURST, 1) {
                delivered += 1;
                arrival.get_or_insert(now);
            }
        }
        assert_eq!(arrival, Some(NS_PER_SEC), "first byte must land at 1 s");
        assert_eq!(delivered, 2, "1 B/s for 2.5 s must deliver 2 bytes");
    }

    /// The floor is one frame: a fresh bucket at any rate admits exactly one
    /// frame of that size, and the floor covers the minimum charge.
    #[test]
    fn burst_floor_is_one_frame_and_pays_one_frame() {
        assert_eq!(MIN_BYTE_BURST, 1_500);
        assert_eq!(MIN_PACKET_BURST, 1);

        // A 1 B/s rule still admits one full frame from its burst, then has
        // to earn the next one at 1 B/s.
        let burst = 1u64.max(MIN_BYTE_BURST);
        let mut bucket = Bucket {
            tokens: burst,
            last_ns: 1,
        };
        assert!(bucket.charge(NS_PER_SEC, 1, burst, MIN_BYTE_BURST));
        assert_eq!(bucket.tokens, 0);
        assert!(!bucket.charge(2 * NS_PER_SEC, 1, burst, MIN_BYTE_BURST));

        // A frame above both the rate and the floor can never be paid, which
        // is the documented jumbo boundary: the charge exceeds the burst and
        // credit beyond the burst is discarded.
        let mut jumbo = Bucket {
            tokens: burst,
            last_ns: 1,
        };
        assert!(!jumbo.charge(60 * NS_PER_SEC, 1, burst, 9_000));
    }

    /// The ceiling is the binding product: one second of the ceiling rate fits
    /// `u64`, one byte per second more does not.
    #[test]
    fn supported_ceiling_is_the_binding_product() {
        assert_eq!(MAX_RATE, u64::MAX / NS_PER_SEC);
        assert!(u128::from(MAX_RATE) * u128::from(NS_PER_SEC) <= u128::from(u64::MAX));
        assert!(u128::from(MAX_RATE + 1) * u128::from(NS_PER_SEC) > u128::from(u64::MAX));
        // The whole-second term is looser than the ceiling: it still fits one
        // byte per second above it.
        assert!(u128::from(MAX_RATE + 1) * u128::from(NS_PER_SEC - 1) <= u128::from(u64::MAX));
        // The ceiling is also what the horizon step multiplies, so a full
        // burst at the ceiling rate steps exactly one second.
        assert_eq!(refill_span_ns(MAX_RATE, MAX_RATE), NS_PER_SEC);
        // Above the ceiling the rate is policed as the ceiling.
        assert_eq!(
            refill_tokens(NS_PER_SEC, MAX_RATE + 1000, u64::MAX),
            MAX_RATE
        );
    }

    /// A zero rate credits nothing and does not divide: the data plane drops a
    /// zero rate before it ever builds a bucket, but the model stays total.
    #[test]
    fn zero_rate_credits_nothing() {
        assert_eq!(refill_tokens(NS_PER_SEC, 0, MIN_BYTE_BURST), 0);
        assert_eq!(refill_span_ns(1_000_000, 0), 0);
        assert_eq!(refill_tokens(NS_PER_SEC, 1000, 0), 0);
    }

    // --- boundary audit (F080-07) -----------------------------------------
    //
    // The tests above prove the folding equals the widened product on ordinary
    // intervals. These pin the edges the shipped `take_tokens` relies on but
    // never exercises: the 31-year second cap, the whole-second shortcut that
    // skips the remainder, the two ceiling clamps in the horizon step, and the
    // f32 input boundary where the model's zero (discard-all) begins.

    /// The second count is capped at `NS_PER_SEC - 1` (31 years), and the cap
    /// is inclusive in the elapsed value: one nanosecond, one second and the
    /// largest representable instant past it credit the same tokens.
    ///
    /// The shipped burst is one second of the rate (`per_sec.max(1500)`), so a
    /// bucket in service is already full after one second and the cap is
    /// unreachable there. That is exactly why the model's doc calls the cap a
    /// bound on a burst that would take longer than 31 years to fill: it keeps
    /// the multiply inside `u64` for a bucket written around the model.
    #[test]
    fn the_elapsed_second_cap_is_inclusive_and_saturates() {
        let burst = u64::MAX;
        let cap = NS_PER_SEC * (NS_PER_SEC - 1);
        assert_eq!(refill_tokens(cap, 1, burst), NS_PER_SEC - 1);
        assert_eq!(refill_tokens(cap + 1, 1, burst), NS_PER_SEC - 1);
        assert_eq!(refill_tokens(cap + NS_PER_SEC, 1, burst), NS_PER_SEC - 1);
        assert_eq!(refill_tokens(u64::MAX, 1, burst), NS_PER_SEC - 1);
        // Below the cap the widened product still decides; the clamp is the
        // only place the folding differs from it.
        let below = cap - NS_PER_SEC;
        let want = (u128::from(below) / u128::from(NS_PER_SEC)) as u64;
        assert_eq!(refill_tokens(below, 1, burst), want);
    }

    /// The whole-second term saturating at the burst returns before the
    /// sub-second remainder is folded in, and that shortcut still equals the
    /// widened product: the fractional part of an interval the whole second
    /// already filled must not add a token past the burst.
    #[test]
    fn a_whole_second_that_reaches_the_burst_short_circuits() {
        // A 1 kB/s rule's burst is one second of it; 1.5 s idle from empty
        // fills the bucket in the whole-second term alone.
        let burst = 1_000u64;
        assert_eq!(refill_tokens(1_500_000_000, 1_000, burst), burst);
        let want =
            (1_500_000_000u128 * 1_000 / u128::from(NS_PER_SEC)).min(u128::from(burst)) as u64;
        assert_eq!(want, burst, "the fixture must reach the burst");
        // Just above the burst the remainder is what completes it: 1 s + 0.5 s
        // at 1000 B/s credits 1000, then 500, in a 1500-token bucket.
        assert_eq!(refill_tokens(1_000_000_000, 1_000, 1_500), 1_000);
        assert_eq!(refill_tokens(1_500_000_000, 1_000, 1_500), 1_500);
        assert_eq!(refill_tokens(1_500_000_000, 1_000, u64::MAX), 1_500);
    }

    /// The horizon step clamps both operands to [`MAX_RATE`], so a token count
    /// or a rate a bucket carries from outside the model cannot wrap the
    /// multiply (a 128-bit product would need the `__multi3` helper the eBPF
    /// runtime lacks).
    #[test]
    fn the_horizon_step_clamps_tokens_and_rate_at_the_ceiling() {
        // A full burst at the ceiling is exactly one second of time.
        assert_eq!(refill_span_ns(MAX_RATE, MAX_RATE), NS_PER_SEC);
        // Above the ceiling in either operand the step stays that second.
        assert_eq!(refill_span_ns(u64::MAX, MAX_RATE), NS_PER_SEC);
        assert_eq!(refill_span_ns(MAX_RATE, MAX_RATE + 1), NS_PER_SEC);
        assert_eq!(refill_span_ns(u64::MAX, MAX_RATE + 1), NS_PER_SEC);
        // The smallest rate is the longest step: one token buys one second.
        assert_eq!(refill_span_ns(1, 1), NS_PER_SEC);
        // No tokens and no rate buy no time, and neither divides.
        assert_eq!(refill_span_ns(0, 1), 0);
        assert_eq!(refill_span_ns(MAX_RATE, 0), 0);
        // The ceiling is the largest token count whose product is one u64.
        assert!(u128::from(MAX_RATE) * u128::from(NS_PER_SEC) <= u128::from(u64::MAX));
    }

    /// The two invariants the shipped `take_tokens` relies on hold across a
    /// matrix of elapse/rate/burst edges: a credit never exceeds its burst and
    /// the horizon step never runs past the elapsed time it was computed from,
    /// so `last_ns` can never pass `now` and stall the bucket.
    #[test]
    fn credit_is_bounded_by_the_burst_and_the_step_by_the_elapsed_time() {
        let rates = [1u64, 7, 1_000, 65_536, MAX_RATE / 3, MAX_RATE];
        let bursts = [1u64, 1_500, 65_536, MAX_RATE, u64::MAX];
        let elapsed = [
            1u64,
            999_999_999,
            NS_PER_SEC,
            1_500_000_000,
            NS_PER_SEC * 3_600,
            NS_PER_SEC * (NS_PER_SEC - 1),
            u64::MAX,
        ];
        for rate in rates {
            for burst in bursts {
                for elapsed in elapsed {
                    let credit = refill_tokens(elapsed, rate, burst);
                    assert!(
                        credit <= burst,
                        "rate={rate} burst={burst} elapsed={elapsed} credit={credit}"
                    );
                    let step = refill_span_ns(credit, rate);
                    assert!(
                        step <= elapsed,
                        "rate={rate} burst={burst} elapsed={elapsed} credit={credit} step={step}"
                    );
                }
            }
        }
    }

    /// The model's input domain splits at exactly one unit per second: the wire
    /// decode refuses every positive rate the integer decode would floor to
    /// zero (the 0.7.0 sub-1 rejection — zero means discard-all, so accepting a
    /// slow rate would turn the operator's limit into a blackhole) and accepts
    /// 1.0 and its immediate successor in f32.
    ///
    /// The data plane's own decode (`engine::rate_to_u64`) is the twin of this
    /// boundary: it floors 1.0 and the next f32 to one token and the immediate
    /// predecessor to zero, which is why the rejection is exact at this bit.
    #[test]
    fn the_wire_decode_parts_company_at_exactly_one_unit_per_second() {
        use crate::nlri::parse_action_ec;
        use crate::wire::{FsAction, NlriError, ACT_TRAFFIC_RATE, ACT_TRAFFIC_RATE_PKTS};

        fn ec(sub: u8, rate: f32) -> [u8; 8] {
            let mut bytes = [0u8; 8];
            bytes[0] = 0x80;
            bytes[1] = sub;
            bytes[4..8].copy_from_slice(&rate.to_bits().to_be_bytes());
            bytes
        }
        let below = f32::from_bits(1.0f32.to_bits() - 1);
        let above = f32::from_bits(1.0f32.to_bits() + 1);
        assert!(below < 1.0 && above > 1.0);

        assert_eq!(
            parse_action_ec(&ec(ACT_TRAFFIC_RATE, 1.0)).unwrap(),
            FsAction::TrafficRate { bytes_per_sec: 1.0 }
        );
        assert_eq!(
            parse_action_ec(&ec(ACT_TRAFFIC_RATE, above)).unwrap(),
            FsAction::TrafficRate {
                bytes_per_sec: above,
            }
        );
        assert_eq!(
            parse_action_ec(&ec(ACT_TRAFFIC_RATE_PKTS, above)).unwrap(),
            FsAction::TrafficRatePackets { pps: above }
        );
        // Both rate forms refuse at the same bit, with the sub-1 rejection
        // rather than the non-finite one.
        for sub in [ACT_TRAFFIC_RATE, ACT_TRAFFIC_RATE_PKTS] {
            assert_eq!(
                parse_action_ec(&ec(sub, below)).unwrap_err(),
                NlriError::RateBelowOne,
                "the largest f32 below 1.0 must be refused, not floored to a discard"
            );
        }
        // Zero keeps its RFC 8955 §7.1 discard-all meaning: it is the only
        // rate the integer model may floor to zero.
        assert_eq!(
            parse_action_ec(&ec(ACT_TRAFFIC_RATE, 0.0)).unwrap(),
            FsAction::TrafficRate { bytes_per_sec: 0.0 }
        );
    }
}
