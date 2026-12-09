//! Shared Borsh-encoded state structs for the `rln_registration` program.
//!
//! The guest reads and writes these as its actors' states; the host can either
//! deserialize via `borsh::from_slice` or read individual fields by the
//! offset constants in `src/rln/constants.rs` (kept consistent with this
//! struct's field declaration order). Each lives in the registration
//! program's shard of its PDA.

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

use crate::{LEAF_CAPACITY, secs_to_millis};

/// Borsh layout for the registration program's config account.
///
/// Fixed size: 168 bytes. Field declaration order matches the byte layout
/// (Borsh encodes fixed-width primitives + fixed arrays in declaration order
/// with no length prefixes).
///
/// Offset-based readers (`src/rln/constants.rs`, and the copy in
/// logos-rln-lez-module) resolve each field by byte position, and there is no
/// version discriminator to tell one layout from another. So a field removed
/// from the middle silently re-points every reader after it: an old config
/// read through new offsets decodes as plausible garbage — a wrong treasury,
/// a wrong price — rather than failing. Removing or reordering a field means
/// regenerating those tables in the same change, and readers should assert the
/// account's exact size before trusting any offset.
#[derive(BorshSerialize, BorshDeserialize, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ConfigState {
    pub tree_id: [u8; 32],
    /// Native atomic units charged per unit of rate limit.
    pub price_per_unit: u128,
    /// Plain public account the price is credited to.
    pub treasury_account_id: [u8; 32],
    /// Memberships currently open (registered, not yet slashed or erased).
    pub total_registrations: u64,
    pub max_total_rate_limit: u64,
    pub current_total_rate_limit: u64,
    pub active_duration_for_new_memberships_sec: u32,
    pub grace_period_duration_for_new_memberships_sec: u32,
    /// Inclusive bounds a registration's `rate_limit` must satisfy. Per
    /// registry, set at `Initialize`: two registries on one program
    /// deployment may accept different ranges.
    pub min_rate_limit: u64,
    pub max_rate_limit: u64,
    /// The leaf index the next registration takes. Only ever advances: an
    /// erased or slashed membership's index is never reused.
    pub next_index: u64,
    /// The Zone channel on Bedrock that carries this registry's batches.
    /// The program never reads it: it is where a reader of the config learns
    /// which channel the registry belongs to.
    pub zone_channel_id: [u8; 32],
}

impl ConfigState {
    /// Whether `rate_limit` more units fit under `max_total_rate_limit`.
    pub fn can_register(&self, rate_limit: u64) -> bool {
        self.current_total_rate_limit.saturating_add(rate_limit) <= self.max_total_rate_limit
    }

    /// Whether `rate_limit` lies within this registry's inclusive bounds.
    pub fn accepts_rate(&self, rate_limit: u64) -> bool {
        (self.min_rate_limit..=self.max_rate_limit).contains(&rate_limit)
    }

    /// Whether a leaf index is left for another registration.
    pub fn has_leaf_left(&self) -> bool {
        self.next_index < LEAF_CAPACITY
    }
}

/// Borsh layout for a per-member account in the registration program.
///
/// Fixed size: 96 bytes.
#[derive(BorshSerialize, BorshDeserialize, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct MembershipState {
    pub rate_limit: u64,
    pub id_commitment: [u8; 32],
    /// Snapshotted from the config at registration.
    pub grace_period_start_timestamp_ms: u64,
    pub active_duration_sec: u32,
    pub grace_period_duration_sec: u32,
    /// The membership's leaf in the tree readers rebuild from the events:
    /// the config's `next_index` when it registered.
    pub leaf_index: u64,
    /// The payer of the `Register`. Only this account may `Extend` or
    /// `Erase` the membership.
    pub holder: [u8; 32],
}

impl MembershipState {
    /// The end of the grace period: from here on the membership is expired,
    /// and readers remove its leaf.
    pub fn expiry_timestamp_ms(&self) -> u64 {
        self.grace_period_start_timestamp_ms
            .saturating_add(secs_to_millis(self.grace_period_duration_sec))
    }
}

/// Serialized size of [`ConfigState`], in bytes.
///
/// Offset readers in the host and in `logos-rln-lez-module` assert an account
/// is exactly this long before trusting a byte offset into it. `ConfigState`
/// carries no version discriminator, so the length is the only thing that
/// distinguishes this layout from an older one (160 bytes with the merkle
/// program id first, 136 before the zone channel id).
pub const CONFIG_STATE_SIZE: usize = 168;

/// Serialized size of [`MembershipState`], in bytes (56 before the leaf
/// index, 64 before the holder).
pub const MEMBERSHIP_STATE_SIZE: usize = 96;

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ConfigState {
        ConfigState {
            tree_id: [0xBB; 32],
            price_per_unit: 0x1122_3344_5566_7788,
            treasury_account_id: [0xCC; 32],
            total_registrations: 0x0102_0304,
            max_total_rate_limit: 0x0506_0708,
            current_total_rate_limit: 0x090A_0B0C,
            active_duration_for_new_memberships_sec: 0x0D0E,
            grace_period_duration_for_new_memberships_sec: 0x0F10,
            min_rate_limit: 0x1112_1314,
            max_rate_limit: 0x1516_1718,
            next_index: 0x191A_1B1C,
            zone_channel_id: [0xDD; 32],
        }
    }

    fn membership() -> MembershipState {
        MembershipState {
            rate_limit: 0x0102,
            id_commitment: [0xAA; 32],
            grace_period_start_timestamp_ms: 0x0304,
            active_duration_sec: 0x05,
            grace_period_duration_sec: 0x06,
            leaf_index: 0x0708,
            holder: [0xAB; 32],
        }
    }

    /// Pins the byte layout both offset tables are derived from. A field added
    /// or removed changes this number, and a reader that was not regenerated
    /// decodes the wrong bytes without erroring — so this failing is the
    /// signal to go regenerate them.
    #[test]
    fn config_state_is_the_size_its_readers_assume() {
        let bytes = borsh::to_vec(&config()).expect("ConfigState serializes");
        assert_eq!(bytes.len(), CONFIG_STATE_SIZE);
    }

    /// Each field is recoverable at the offset its readers use. Size alone
    /// cannot catch a reorder that keeps the total the same.
    #[test]
    fn config_state_fields_sit_where_the_offset_readers_look() {
        let b = borsh::to_vec(&config()).expect("ConfigState serializes");
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        assert_eq!(&b[0..32], &[0xBB; 32], "tree_id @0");
        assert_eq!(
            u128::from_le_bytes(b[32..48].try_into().unwrap()),
            0x1122_3344_5566_7788,
            "price_per_unit @32",
        );
        assert_eq!(&b[48..80], &[0xCC; 32], "treasury_account_id @48");
        assert_eq!(u64_at(80), 0x0102_0304, "total_registrations @80");
        assert_eq!(u64_at(88), 0x0506_0708, "max_total_rate_limit @88");
        assert_eq!(u64_at(96), 0x090A_0B0C, "current_total_rate_limit @96");
        assert_eq!(u32_at(104), 0x0D0E, "active_duration_sec @104");
        assert_eq!(u32_at(108), 0x0F10, "grace_period_duration_sec @108");
        assert_eq!(u64_at(112), 0x1112_1314, "min_rate_limit @112");
        assert_eq!(u64_at(120), 0x1516_1718, "max_rate_limit @120");
        assert_eq!(u64_at(128), 0x191A_1B1C, "next_index @128");
        assert_eq!(&b[136..168], &[0xDD; 32], "zone_channel_id @136");
    }

    #[test]
    fn accepts_rate_is_inclusive() {
        let config = ConfigState {
            min_rate_limit: 20,
            max_rate_limit: 100,
            ..config()
        };
        assert!(!config.accepts_rate(19));
        assert!(config.accepts_rate(20));
        assert!(config.accepts_rate(100));
        assert!(!config.accepts_rate(101));
    }

    #[test]
    fn the_last_leaf_index_is_one_below_the_capacity() {
        assert!(
            ConfigState {
                next_index: LEAF_CAPACITY - 1,
                ..config()
            }
            .has_leaf_left()
        );
        assert!(
            !ConfigState {
                next_index: LEAF_CAPACITY,
                ..config()
            }
            .has_leaf_left()
        );
    }

    #[test]
    fn membership_state_fields_sit_where_the_offset_readers_look() {
        let b = borsh::to_vec(&membership()).expect("MembershipState serializes");
        assert_eq!(b.len(), MEMBERSHIP_STATE_SIZE);
        assert_eq!(
            u64::from_le_bytes(b[0..8].try_into().unwrap()),
            0x0102,
            "rate_limit @0"
        );
        assert_eq!(&b[8..40], &[0xAA; 32], "id_commitment @8");
        assert_eq!(
            u64::from_le_bytes(b[40..48].try_into().unwrap()),
            0x0304,
            "grace start @40"
        );
        assert_eq!(
            u64::from_le_bytes(b[56..64].try_into().unwrap()),
            0x0708,
            "leaf_index @56"
        );
        assert_eq!(&b[64..96], &[0xAB; 32], "holder @64");
    }

    #[test]
    fn expiry_is_the_end_of_the_grace_period() {
        let membership = MembershipState {
            grace_period_start_timestamp_ms: 10_000,
            grace_period_duration_sec: 7,
            ..membership()
        };
        assert_eq!(membership.expiry_timestamp_ms(), 17_000);
    }
}
