//! Property-based tests for `rln-layouts` time-window arithmetic, expiration
//! partitioning, overflow safety, and wire serialization invariants.

use proptest::{
    num, prop_assert, prop_assert_eq, prop_oneof, proptest,
    strategy::{Just, Strategy},
    test_runner::Config,
};
use rln_layouts::{
    CLOCK_CLAIM_TOLERANCE_MS, ConfigState, Erased, Extended, LEAF_CAPACITY, MILLIS_PER_SECOND,
    MembershipState, Registered, RlnEvent, Slashed, is_expired, is_in_grace_period, secs_to_millis,
    state::{CONFIG_STATE_SIZE, MEMBERSHIP_STATE_SIZE},
};

/// Generates `u64` timestamps biased toward zero, small values, tolerance
/// offsets, and `u64::MAX` overflow boundaries alongside uniform values.
fn boundary_u64() -> impl Strategy<Value = u64> {
    prop_oneof![
        3 => Just(0u64),
        2 => Just(1u64),
        2 => Just(CLOCK_CLAIM_TOLERANCE_MS - 1),
        2 => Just(CLOCK_CLAIM_TOLERANCE_MS),
        2 => Just(CLOCK_CLAIM_TOLERANCE_MS + 1),
        2 => Just(secs_to_millis(u32::MAX)),
        2 => Just(u64::MAX - CLOCK_CLAIM_TOLERANCE_MS - 1),
        2 => Just(u64::MAX - CLOCK_CLAIM_TOLERANCE_MS),
        2 => Just(u64::MAX - CLOCK_CLAIM_TOLERANCE_MS + 1),
        2 => Just(u64::MAX - 1),
        3 => Just(u64::MAX),
        4 => 0u64..100_000,
        4 => (u64::MAX - 100_000)..=u64::MAX,
        10 => num::u64::ANY,
    ]
}

/// Generates `u32` durations biased toward zero, small values, and `u32::MAX`.
fn boundary_u32() -> impl Strategy<Value = u32> {
    prop_oneof![
        3 => Just(0u32),
        2 => Just(1u32),
        2 => Just(u32::MAX - 1),
        3 => Just(u32::MAX),
        5 => 0u32..3_600,
        5 => num::u32::ANY,
    ]
}

proptest! {
    #![proptest_config(Config {
        cases: 2_000,
        failure_persistence: None,
        ..Config::default()
    })]

    /// Across arbitrary `(start, active_dur_sec, grace_dur_sec, now_ms)` tuples
    /// including `u64::MAX` / `u32::MAX` boundaries, `is_expired` and
    /// `is_in_grace_period` never overflow, are strictly disjoint, and form an
    /// exact 3-way partition `(active, in_grace, expired)` over all `now_ms`.
    #[test]
    fn lifecycle_predicates_are_disjoint_and_overflow_free(
        start in boundary_u64(),
        active_dur_sec in boundary_u32(),
        grace_dur_sec in boundary_u32(),
        now_ms in boundary_u64(),
    ) {
        let active_ms = secs_to_millis(active_dur_sec);
        let grace_ms = secs_to_millis(grace_dur_sec);
        prop_assert_eq!(active_ms, u64::from(active_dur_sec) * MILLIS_PER_SECOND);
        prop_assert_eq!(grace_ms, u64::from(grace_dur_sec) * MILLIS_PER_SECOND);

        let grace_start = start.saturating_add(active_ms);
        let expiry = grace_start.saturating_add(grace_ms);

        let in_grace = is_in_grace_period(grace_start, grace_ms, now_ms);
        let expired = is_expired(grace_start, grace_ms, now_ms);
        let active = now_ms < grace_start;

        // Strictly disjoint: a membership can never be both in grace and expired.
        prop_assert!(!(in_grace && expired));
        // Exact 3-way partition of u64: active | in_grace | expired.
        let phase_count = u8::from(active) + u8::from(in_grace) + u8::from(expired);
        prop_assert_eq!(phase_count, 1);

        // Exact boundary semantics match saturating arithmetic.
        prop_assert_eq!(expired, now_ms >= expiry);
        prop_assert_eq!(in_grace, grace_start <= now_ms && now_ms < expiry);

        // Zero grace duration transitions straight from active to expired.
        if grace_ms == 0 {
            prop_assert!(!in_grace);
            prop_assert_eq!(expired, now_ms >= grace_start);
        }

        // Exact transition boundaries when no saturation occurred.
        if let Some(exact_end) = grace_start.checked_add(grace_ms) {
            prop_assert!(is_expired(grace_start, grace_ms, exact_end));
            prop_assert!(!is_in_grace_period(grace_start, grace_ms, exact_end));
            if grace_ms > 0 {
                prop_assert!(is_in_grace_period(grace_start, grace_ms, exact_end - 1));
                prop_assert!(!is_expired(grace_start, grace_ms, exact_end - 1));
            }
        }
        if grace_start > 0 {
            prop_assert!(!is_in_grace_period(grace_start, grace_ms, grace_start - 1));
            prop_assert!(!is_expired(grace_start, grace_ms, grace_start - 1));
        }

        // MembershipState::expiry_timestamp_ms agrees with is_expired.
        let membership = MembershipState {
            rate_limit: 100,
            id_commitment: [1u8; 32],
            grace_period_start_timestamp_ms: grace_start,
            active_duration_sec: active_dur_sec,
            grace_period_duration_sec: grace_dur_sec,
            leaf_index: 0,
            holder: [2u8; 32],
        };
        prop_assert_eq!(membership.expiry_timestamp_ms(), expiry);
        prop_assert_eq!(expired, now_ms >= membership.expiry_timestamp_ms());
    }

    /// Raw millisecond grace intervals `(grace_start_ms, grace_dur_ms, now_ms)`
    /// (including `grace_dur_ms = u64::MAX`) stay strictly disjoint and
    /// monotonic in time without overflowing.
    #[test]
    fn raw_ms_expiration_is_disjoint_and_monotonic(
        grace_start_ms in boundary_u64(),
        grace_dur_ms in boundary_u64(),
        t1 in boundary_u64(),
        t2 in boundary_u64(),
    ) {
        let (early, late) = if t1 <= t2 { (t1, t2) } else { (t2, t1) };

        let early_grace = is_in_grace_period(grace_start_ms, grace_dur_ms, early);
        let early_exp = is_expired(grace_start_ms, grace_dur_ms, early);
        let late_grace = is_in_grace_period(grace_start_ms, grace_dur_ms, late);
        let late_exp = is_expired(grace_start_ms, grace_dur_ms, late);

        prop_assert!(!(early_grace && early_exp));
        prop_assert!(!(late_grace && late_exp));

        // Expiry is monotone: once expired, never un-expires at a later time.
        if early_exp {
            prop_assert!(late_exp);
            prop_assert!(!late_grace);
        }
        // Grace cannot precede active: if early is in grace, late cannot be active.
        if early_grace {
            prop_assert!(late_grace || late_exp);
        }
    }

    /// `ConfigState::can_register`, `accepts_rate`, and `has_leaf_left` match
    /// exact arbitrary-precision arithmetic and never wrap on `u64::MAX`.
    #[test]
    fn config_capacity_and_bounds_never_overflow(
        current in boundary_u64(),
        max_total in boundary_u64(),
        rate_limit in boundary_u64(),
        min_rate in boundary_u64(),
        max_rate in boundary_u64(),
        next_index in boundary_u64(),
    ) {
        let config = ConfigState {
            tree_id: [0x11; 32],
            price_per_unit: 10,
            treasury_account_id: [0x22; 32],
            total_registrations: 0,
            max_total_rate_limit: max_total,
            current_total_rate_limit: current,
            active_duration_for_new_memberships_sec: 10,
            grace_period_duration_for_new_memberships_sec: 5,
            min_rate_limit: min_rate,
            max_rate_limit: max_rate,
            next_index,
        };

        // Note: saturating_add(current, rate_limit) <= max_total is slightly
        // conservative only if current + rate_limit > u64::MAX AND max_total == u64::MAX,
        // so verify exact equivalence to saturating_add and verify no wraparound.
        let expected_can = current.saturating_add(rate_limit) <= max_total;
        prop_assert_eq!(config.can_register(rate_limit), expected_can);
        if max_total < u64::MAX {
            let exact_fits = u128::from(current) + u128::from(rate_limit) <= u128::from(max_total);
            prop_assert_eq!(config.can_register(rate_limit), exact_fits);
        }

        prop_assert_eq!(
            config.accepts_rate(rate_limit),
            min_rate <= rate_limit && rate_limit <= max_rate
        );
        prop_assert_eq!(config.has_leaf_left(), next_index < LEAF_CAPACITY);
    }

    /// State layouts keep their exact fixed wire sizes and Borsh round-trips
    /// for all generated field combinations.
    #[test]
    fn state_and_event_wire_roundtrips(
        tree_id in num::u8::ANY,
        id_byte in num::u8::ANY,
        holder_byte in num::u8::ANY,
        price_per_unit in num::u128::ANY,
        rate_limit in boundary_u64(),
        grace_start in boundary_u64(),
        active_sec in boundary_u32(),
        grace_sec in boundary_u32(),
        leaf_index in boundary_u64(),
    ) {
        let config = ConfigState {
            tree_id: [tree_id; 32],
            price_per_unit,
            treasury_account_id: [holder_byte; 32],
            total_registrations: leaf_index,
            max_total_rate_limit: u64::MAX,
            current_total_rate_limit: rate_limit,
            active_duration_for_new_memberships_sec: active_sec,
            grace_period_duration_for_new_memberships_sec: grace_sec,
            min_rate_limit: 1,
            max_rate_limit: u64::MAX,
            next_index: leaf_index,
        };
        let config_bytes = borsh::to_vec(&config).unwrap();
        prop_assert_eq!(config_bytes.len(), CONFIG_STATE_SIZE);
        let decoded_config: ConfigState = borsh::from_slice(&config_bytes).unwrap();
        prop_assert_eq!(decoded_config, config);

        let membership = MembershipState {
            rate_limit,
            id_commitment: [id_byte; 32],
            grace_period_start_timestamp_ms: grace_start,
            active_duration_sec: active_sec,
            grace_period_duration_sec: grace_sec,
            leaf_index,
            holder: [holder_byte; 32],
        };
        let member_bytes = borsh::to_vec(&membership).unwrap();
        prop_assert_eq!(member_bytes.len(), MEMBERSHIP_STATE_SIZE);
        let decoded_member: MembershipState = borsh::from_slice(&member_bytes).unwrap();
        prop_assert_eq!(&decoded_member, &membership);

        let events = [
            RlnEvent::Registered(Registered {
                tree_id: [tree_id; 32],
                id_commitment: [id_byte; 32],
                rate_limit,
                expiry_timestamp_ms: membership.expiry_timestamp_ms(),
                leaf_index,
            }),
            RlnEvent::Extended(Extended {
                tree_id: [tree_id; 32],
                id_commitment: [id_byte; 32],
                expiry_timestamp_ms: membership.expiry_timestamp_ms(),
            }),
            RlnEvent::Slashed(Slashed {
                tree_id: [tree_id; 32],
                id_commitment: [id_byte; 32],
            }),
            RlnEvent::Erased(Erased {
                tree_id: [tree_id; 32],
                id_commitment: [id_byte; 32],
            }),
        ];
        for event in events {
            let (selector, data) = event.encode();
            let decoded = RlnEvent::decode(selector, &data).unwrap().unwrap();
            prop_assert_eq!(decoded, event);
        }
    }
}
