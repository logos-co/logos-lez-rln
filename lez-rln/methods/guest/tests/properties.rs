//! Deterministic property tests for guest-side payment calculation, clock
//! validity windows, and expiration helper parity across >= 2,000 generated
//! boundary and pseudo-random inputs.
//!
//! Kept in an integration test with zero extra dependencies so
//! `methods/guest/Cargo.toml`, `methods/guest/Cargo.lock`, and guest binary
//! line numbers stay completely untouched.

use std::panic::catch_unwind;

use lee_core::program::Response;
use logos_lez_rln_guest::registration::{
    CLOCK_CLAIM_TOLERANCE_MS, calculate_payment_amount, is_expired, is_in_grace_period, time_window,
};
use rln_layouts::secs_to_millis;

/// Simple, reproducible SplitMix64 PRNG for deterministic property sampling.
struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_u128(&mut self) -> u128 {
        let hi = u128::from(self.next_u64());
        let lo = u128::from(self.next_u64());
        (hi << 64) | lo
    }

    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }

    fn boundary_u64(&mut self) -> u64 {
        const BOUNDARIES: &[u64] = &[
            0,
            1,
            2,
            CLOCK_CLAIM_TOLERANCE_MS - 1,
            CLOCK_CLAIM_TOLERANCE_MS,
            CLOCK_CLAIM_TOLERANCE_MS + 1,
            u64::MAX - CLOCK_CLAIM_TOLERANCE_MS - 1,
            u64::MAX - CLOCK_CLAIM_TOLERANCE_MS,
            u64::MAX - CLOCK_CLAIM_TOLERANCE_MS + 1,
            u64::MAX - 1,
            u64::MAX,
        ];
        match self.next_u64() % 5 {
            0 => BOUNDARIES[(self.next_u64() as usize) % BOUNDARIES.len()],
            1 => self.next_u64() % 100_000,
            2 => u64::MAX - (self.next_u64() % 100_000),
            _ => self.next_u64(),
        }
    }

    fn boundary_u128(&mut self) -> u128 {
        const BOUNDARIES: &[u128] = &[
            0,
            1,
            2,
            u64::MAX as u128,
            (u64::MAX as u128) + 1,
            u128::MAX / 2,
            u128::MAX - 1,
            u128::MAX,
        ];
        match self.next_u64() % 5 {
            0 => BOUNDARIES[(self.next_u64() as usize) % BOUNDARIES.len()],
            1 => u128::from(self.next_u64()),
            2 => u128::MAX - u128::from(self.next_u64()),
            _ => self.next_u128(),
        }
    }
}

#[test]
fn calculate_payment_amount_never_wraps_across_2000_cases() {
    let mut rng = SplitMix64::new(0x51a7_cafe_0001);

    // Exhaustive corner combinations first.
    let edge_rates = [0u64, 1, 2, 100, 600, u64::MAX / 2, u64::MAX - 1, u64::MAX];
    let edge_prices = [
        0u128,
        1,
        2,
        u64::MAX as u128,
        (u64::MAX as u128) + 1,
        u128::MAX / u128::from(u64::MAX),
        u128::MAX / u128::from(u64::MAX) + 1,
        u128::MAX / 2,
        u128::MAX / 2 + 1,
        u128::MAX - 1,
        u128::MAX,
    ];
    for &rate in &edge_rates {
        for &price in &edge_prices {
            assert_payment_invariants(rate, price);
        }
    }

    // 2,000 generated boundary + random cases.
    for case in 0..2_000u32 {
        let rate = rng.boundary_u64();
        let price = rng.boundary_u128();
        assert_payment_invariants(rate, price);

        // Monotonicity: raising rate_limit or price_per_unit never decreases payment.
        let higher_rate = rate.saturating_add(rng.next_u64() % 1_000);
        let higher_price = price.saturating_add(u128::from(rng.next_u64() % 1_000));
        assert!(
            calculate_payment_amount(higher_rate, price) >= calculate_payment_amount(rate, price),
            "case {case}: non-monotone in rate_limit ({rate} -> {higher_rate}, price={price})"
        );
        assert!(
            calculate_payment_amount(rate, higher_price) >= calculate_payment_amount(rate, price),
            "case {case}: non-monotone in price_per_unit (rate={rate}, {price} -> {higher_price})"
        );
    }
}

fn assert_payment_invariants(rate_limit: u64, price_per_unit: u128) {
    let amount = calculate_payment_amount(rate_limit, price_per_unit);
    match price_per_unit.checked_mul(u128::from(rate_limit)) {
        Some(exact) => assert_eq!(
            amount, exact,
            "exact payment mismatch for rate={rate_limit}, price={price_per_unit}"
        ),
        None => assert_eq!(
            amount,
            u128::MAX,
            "overflowing payment wrapped instead of saturating for rate={rate_limit}, \
             price={price_per_unit}"
        ),
    }
    if rate_limit > 0 && price_per_unit > 0 {
        assert!(amount >= price_per_unit);
        assert!(amount >= u128::from(rate_limit));
    } else {
        assert_eq!(amount, 0);
    }
}

#[test]
fn time_window_enforces_half_open_tolerance_interval_across_2000_cases() {
    let max_valid = u64::MAX - CLOCK_CLAIM_TOLERANCE_MS;
    let mut rng = SplitMix64::new(0x51a7_cafe_0002);

    // Boundary valid claims.
    for now_ms in [
        0,
        1,
        CLOCK_CLAIM_TOLERANCE_MS - 1,
        CLOCK_CLAIM_TOLERANCE_MS,
        CLOCK_CLAIM_TOLERANCE_MS + 1,
        max_valid - 1,
        max_valid,
    ] {
        assert_valid_time_window(now_ms);
    }

    // 2,000 generated valid claims across the full u64 range.
    for _ in 0..2_000 {
        let now_ms = rng.boundary_u64().min(max_valid);
        assert_valid_time_window(now_ms);
    }

    // Overflow claims (> u64::MAX - CLOCK_CLAIM_TOLERANCE_MS) must panic rather
    // than wrapping around u64.
    let overflow_boundaries = [
        max_valid + 1,
        max_valid + 2,
        max_valid + CLOCK_CLAIM_TOLERANCE_MS / 2,
        u64::MAX - 1,
        u64::MAX,
    ];
    for now_ms in overflow_boundaries {
        let res = catch_unwind(|| time_window(Response::keep_state(), now_ms));
        assert!(
            res.is_err(),
            "time_window accepted overflowing now_ms={now_ms} instead of panicking"
        );
    }
    for _ in 0..200 {
        let offset = 1 + (rng.next_u64() % CLOCK_CLAIM_TOLERANCE_MS);
        let now_ms = max_valid + offset;
        let res = catch_unwind(|| time_window(Response::keep_state(), now_ms));
        assert!(
            res.is_err(),
            "time_window accepted overflowing now_ms={now_ms} instead of panicking"
        );
    }
}

fn assert_valid_time_window(now_ms: u64) {
    let end = now_ms + CLOCK_CLAIM_TOLERANCE_MS;
    let window = time_window(Response::keep_state(), now_ms)
        .validity
        .timestamps;
    assert_eq!(window.start(), Some(now_ms));
    assert_eq!(window.end(), Some(end));

    if now_ms > 0 {
        assert!(
            !window.is_valid_for(now_ms - 1),
            "claim ahead of block accepted: now_ms={now_ms}"
        );
    }
    assert!(window.is_valid_for(now_ms));
    assert!(window.is_valid_for(now_ms + CLOCK_CLAIM_TOLERANCE_MS / 2));
    assert!(window.is_valid_for(end - 1));
    assert!(
        !window.is_valid_for(end),
        "upper bound must be exclusive: now_ms={now_ms}, end={end}"
    );
    if end < u64::MAX {
        assert!(!window.is_valid_for(end + 1));
    }
}

#[test]
fn guest_expiration_helpers_are_disjoint_across_2000_tuples() {
    let mut rng = SplitMix64::new(0x51a7_cafe_0003);
    for case in 0..2_000u32 {
        let start = rng.boundary_u64();
        let active_dur_sec = if case % 7 == 0 { 0 } else { rng.next_u32() };
        let grace_dur_sec = match case % 7 {
            0 => 0,
            1 => u32::MAX,
            _ => rng.next_u32(),
        };
        let now_ms = rng.boundary_u64();

        let grace_start = start.saturating_add(secs_to_millis(active_dur_sec));
        let grace_ms = secs_to_millis(grace_dur_sec);
        let in_grace = is_in_grace_period(grace_start, grace_ms, now_ms);
        let expired = is_expired(grace_start, grace_ms, now_ms);
        let active = now_ms < grace_start;

        assert!(
            !(in_grace && expired),
            "case {case}: overlap for start={start}, active={active_dur_sec}, \
             grace={grace_dur_sec}, now={now_ms}"
        );
        assert_eq!(
            u8::from(active) + u8::from(in_grace) + u8::from(expired),
            1,
            "case {case}: failed 3-way partition"
        );
    }
}
