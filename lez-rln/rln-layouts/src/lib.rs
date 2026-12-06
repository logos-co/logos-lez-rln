//! Shared layouts for RLN registration.
//!
//! The Borsh `Message` enum of the registration program, its account states
//! and the events it emits: everything the host, the guest and the readers
//! that rebuild the membership tree must agree on byte for byte.
//!
//! # no_std Support
//!
//! This crate is `no_std` compatible. Disable the default `std` feature for
//! embedded or zkVM guest environments:
//!
//! ```toml
//! rln-layouts = { path = "../rln-layouts", default-features = false }
//! ```

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod spel_pda;
pub use spel_pda::{
    combine_seeds, config_seed, label_seed, membership_seed, owner_tree_id, u32_seed,
};

pub mod state;
pub use state::{ConfigState, MembershipState};

pub mod instruction;
pub use instruction::Message;

pub mod events;
pub use events::{Erased, Extended, Registered, RlnEvent, Slashed};

pub mod exit;

/// How far BEHIND the including block's timestamp a claimed `now_ms` may be.
///
/// A time-dependent message carries `now_ms`, the submitter's reading of
/// chain time, and the transaction is valid only for a block whose timestamp
/// lies in `[now_ms, now_ms + CLOCK_CLAIM_TOLERANCE_MS)`. A client reads the
/// chain head, builds a transaction, and inclusion lands some blocks later;
/// 900 s is slack for that, not a precision claim. A transaction included
/// outside its window is reverted and charged its full declared gas, so a
/// client should not sit on a built transaction.
///
/// The claim, not the block, is what a membership is dated by, so the
/// tolerance is how much EARLIER than the chain's time a membership may be
/// dated: the member's active window starts (and ends) up to 15 minutes
/// early, which only shortens their own membership. A claim AHEAD of the
/// block — the one direction that would lengthen it — is outside the window.
/// Erase judges expiry at the claim, so an older claim only makes erasing
/// harder; extend may land up to the tolerance after a grace period closed.
pub const CLOCK_CLAIM_TOLERANCE_MS: u64 = 900_000;

pub const MILLIS_PER_SECOND: u64 = 1_000;

#[inline]
pub const fn secs_to_millis(secs: u32) -> u64 {
    secs as u64 * MILLIS_PER_SECOND
}

/// Depth of the membership tree the readers rebuild from the events: the
/// depth of Zerokit's RLN circuit and of the RLN zone's tree.
pub const MEMBERSHIP_TREE_DEPTH: usize = 20;

/// Leaf indices a registry may assign over its lifetime (`2^MEMBERSHIP_TREE_DEPTH`).
///
/// Register takes the config's `next_index` and refuses once it reaches this:
/// indices are never reused, and a reader's tree has no slot past it.
pub const LEAF_CAPACITY: u64 = 1 << MEMBERSHIP_TREE_DEPTH;

// ============================================================================
// Expiration helpers
// ============================================================================

/// Returns true iff `now_ms` falls inside
/// `[grace_start_ms, grace_start_ms + grace_duration_ms)`.
#[inline]
pub fn is_in_grace_period(grace_start_ms: u64, grace_duration_ms: u64, now_ms: u64) -> bool {
    grace_start_ms <= now_ms && now_ms < grace_start_ms.saturating_add(grace_duration_ms)
}

/// Returns true iff `now_ms >= grace_start_ms + grace_duration_ms`.
#[inline]
pub fn is_expired(grace_start_ms: u64, grace_duration_ms: u64, now_ms: u64) -> bool {
    now_ms >= grace_start_ms.saturating_add(grace_duration_ms)
}
