//! The registration program's `Message` enum.
//!
//! Defined once and consumed by the guest (decoded when a message is
//! delivered) and the host when building the root message of a transaction.
//!
//! Borsh encodes a variant as its DECLARATION INDEX, so removing or reordering
//! a variant re-numbers every variant after it. A host built against one
//! revision of this enum and a guest built against another agree on the bytes
//! and disagree on their meaning, silently. Move the two together.
//!
//! # Actors and messages
//!
//! A program runs as actors: one `(account, program)` pair per message
//! delivery, seeing only that actor's own state. The registration program has
//! two kinds of actor, the config PDA (`config_seed(tree_id)`) and one
//! membership PDA per member (`membership_seed(tree_id, id_commitment)`).
//!
//! Every value a handler needs it reads from its own state or receives from
//! another actor of its own program. There are no claims: the config knows
//! its price, treasury, durations, bounds and the next leaf index; a
//! membership knows its rate limit, dates and leaf. What a transaction
//! submits is the ENTRY variant for the actor it targets (the registry owner's
//! own account for `Initialize`; the config for `Register`; the membership for
//! `Slash`, `Extend` and `Erase`); the INTERNAL variants are sent between the
//! program's own actors and are refused from anyone else.
//!
//! A registry belongs to the account that signed its `Initialize`: the tree
//! id is `owner_tree_id(owner, tree_label)`, computed by the program, never
//! submitted. The program forwards the message from the owner's account to
//! the config PDA of that tree, which accepts it from nowhere else.
//!
//! There is no tree on chain. The config assigns each registration the next
//! leaf index and every action emits an event (`crate::events`) from which
//! readers rebuild the tree.
//!
//! `now_ms` is the submitter's reading of chain time. It dates the
//! membership and bounds the transaction's validity window: the including
//! block's timestamp must lie in `[now_ms, now_ms + CLOCK_CLAIM_TOLERANCE_MS)`,
//! so a claim may be at most the tolerance behind chain time and never ahead.
//!
//! A membership is paid for in the NATIVE asset by `payer`, who signs the
//! transaction and is also its fee payer. There is no payment token, no
//! credit token and no faucet: no program can mint native balance, so it
//! enters an account only at genesis, over the bridge, or by transfer.
//!
//! The payer of a `Register` becomes the membership's HOLDER. Only the holder
//! may `Extend` or `Erase` the membership: both must carry its signature.
//! `Slash` is the one exception, sent by whoever holds the identity secret.
//!
//! `Register`, `Extend`, `Erase` and `Slash` are accepted only as the ROOT
//! call of a transaction. A message another program sends while a transaction
//! executes is in no block, so the change it made would reach no reader of
//! the chain's blocks.

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

use crate::state::MembershipState;

/// Messages of the registration program.
#[derive(Serialize, Deserialize, BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub enum Message {
    // ── entry: sent to the registry owner's own account, which signs ─────
    /// Write the config of the registry the signing account owns under
    /// `tree_label`. One-shot: refused on a non-empty state.
    Initialize {
        /// Tells apart the registries of one owner. Not a tree id: that is
        /// `owner_tree_id(owner, tree_label)`.
        tree_label: [u8; 32],
        /// Native atomic units charged per unit of rate limit.
        price_per_unit: u128,
        /// Plain public account the price is credited to. Deliberately not a
        /// PDA: a PDA is spendable only by its owning program, and this
        /// program has no message that would spend it.
        treasury_account_id: [u8; 32],
        max_total_rate_limit: u64,
        active_duration_for_new_memberships_sec: u32,
        grace_period_duration_for_new_memberships_sec: u32,
        /// Inclusive bounds every registration's `rate_limit` must satisfy;
        /// `0 < min <= max`.
        min_rate_limit: u64,
        max_rate_limit: u64,
        /// The Zone channel on Bedrock that carries this registry's batches.
        zone_channel_id: [u8; 32],
    },
    // ── entry: sent to the config actor ──────────────────────────────────
    /// Register `id_commitment` at `rate_limit`, paid by `payer`, who becomes
    /// the membership's holder. Root call only.
    Register {
        tree_id: [u8; 32],
        /// A BN254 field element, non-zero.
        id_commitment: [u8; 32],
        rate_limit: u64,
        /// Signs the transaction; its native balance pays the price, and it
        /// is recorded as the membership's holder.
        payer: [u8; 32],
        /// The submitter's reading of chain time, in milliseconds; dates
        /// the membership and bounds the validity window.
        now_ms: u64,
    },

    // ── entry: sent to the membership actor ──────────────────────────────
    /// Remove a member whose identity secret is known, from anyone. Root
    /// call only.
    Slash {
        tree_id: [u8; 32],
        id_commitment: [u8; 32],
        identity_secret: [u8; 32],
    },
    /// Renew a membership inside its grace period, paid by `payer`, which
    /// must be the membership's holder and sign. Root call only.
    Extend {
        tree_id: [u8; 32],
        id_commitment: [u8; 32],
        payer: [u8; 32],
        now_ms: u64,
    },
    /// Remove an expired membership, returning its rate limit to the pool.
    /// The membership's holder must sign. Root call only.
    Erase {
        tree_id: [u8; 32],
        id_commitment: [u8; 32],
        now_ms: u64,
    },

    // ── internal: between the program's own actors ───────────────────────
    /// Config → membership: write a new membership. One-shot: this is the
    /// only duplicate-registration guard.
    InitMembership {
        tree_id: [u8; 32],
        state: MembershipState,
    },
    /// Membership → config: uncount a removed member.
    Release {
        tree_id: [u8; 32],
        id_commitment: [u8; 32],
        rate_limit: u64,
    },
    /// Membership → config: charge `payer` the renewal of `rate_limit`.
    ChargeRenewal {
        tree_id: [u8; 32],
        id_commitment: [u8; 32],
        rate_limit: u64,
        payer: [u8; 32],
    },
}
