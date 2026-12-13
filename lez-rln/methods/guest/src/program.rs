//! The RLN registration program: one message handler, run once per delivery
//! to one of the program's actors — the config PDA of a tree, one of its
//! membership PDAs, or, for `Initialize` alone, the account of the registry's
//! owner.
//!
//! A handler sees its own actor's state and nothing else. What it needs from
//! another actor it asks for by message: the config tells a membership to
//! initialize itself, a membership tells the config to release or charge,
//! and the config tells the native program to move the price. Messages
//! between the program's own actors are accepted only from the actor they
//! must come from: nothing in the protocol stops a stranger from sending
//! `InitMembership` or `Release`, so each handler checks `from` before it acts.
//!
//! There is no tree on chain. The config assigns each registration the next
//! leaf index, and the actor whose state an action changes emits its event
//! (`rln_layouts::events`): readers rebuild the tree from those.
//!
//! The two one-shot writes (`Initialize`, `InitMembership`) are guarded by an
//! empty pre-state: authorization says the sender may write the account, not
//! that it is unclaimed.
//!
//! A registry belongs to the account that signed its `Initialize`. A config
//! is a PDA nobody signs for, so `Initialize` enters at the owner's own
//! account, which holds the grant over itself only if that account signed,
//! computes the tree id there (`owner_tree_id`) and forwards it to the config
//! of that tree. Nobody can initialize a tree id that names another account.
//!
//! A signature yields grants on the transaction's root call only, and a sync
//! message carries no grant its sender does not attach. A payment therefore
//! carries the grant over the payer's native balance from the root call down
//! to the native program, which debits nothing without it.
//!
//! The payer of a `Register` becomes the membership's holder, and `Extend`
//! is the holder's alone: it must carry the grant over the holder's native
//! balance, which a root call holds only if the holder signed. `Erase` is
//! permissionless once the membership has expired so anyone can reclaim rate
//! limit back to the registry pool. `Slash` is also permissionless: whoever
//! holds the secret sends it.
//!
//! `Register`, `Extend`, `Erase` and `Slash` are accepted only as the root
//! call of a transaction (`require_root_call`): a message another program
//! sends is in no block, so no reader of the blocks would see its change.

use borsh::{BorshDeserialize, BorshSerialize};
use lee_core::{
    account::{AccountId, Actor, ActorState},
    native_token,
    program::{PdaSeed, ProgramEvent, ReceiveInput, Response, SyncMessage},
};
use rln_layouts::{
    ConfigState, Erased, Extended, MembershipState, Message, Registered, RlnEvent, Slashed,
    config_seed,
    exit::{
        EXIT_MEMBERSHIP_EXISTS, EXIT_MEMBERSHIP_MISSING, EXIT_NOT_EXPIRED,
        EXIT_NOT_IN_GRACE_PERIOD, EXIT_RATE_LIMIT_FULL, EXIT_TREE_FULL,
    },
    is_expired, is_in_grace_period, membership_seed, owner_tree_id, secs_to_millis,
};

use crate::{
    ensure,
    hash::{hash_single, validate_field_element},
    registration::{calculate_payment_amount, time_window},
};

// ─── PDAs ──────────────────────────────────────────────────────────────

fn pda(program: &AccountId, seed: [u8; 32]) -> AccountId {
    AccountId::for_public_pda(program, &PdaSeed::new(seed))
}

/// This program's actor at the PDA derived from `seed`.
fn own_actor(input: &ReceiveInput, seed: [u8; 32]) -> Actor {
    let program = input.receiver.program_account_id;
    Actor::new(pda(&program, seed), program)
}

// ─── checks ────────────────────────────────────────────────────────────

/// The message was delivered to this program's PDA of `seed`. Every message
/// names its tree (and member), so the PDA is re-derived from the message:
/// a message for another tree is refused by the actor it reaches.
fn require_receiver(input: &ReceiveInput, seed: [u8; 32], what: &str) {
    assert!(
        input.receiver.account_id == pda(&input.receiver.program_account_id, seed),
        "{what} message delivered to the wrong actor"
    );
}

/// The message came from `actor`, one of this program's own.
fn require_from(input: &ReceiveInput, actor: Actor, what: &str, who: &str) {
    assert!(
        input.from == Some(actor),
        "{what} may only be sent by {who}"
    );
}

/// The message is the root call of its transaction: the transaction itself
/// submitted it, no actor did. A message another program sends while a
/// transaction executes (a chained call) is in no block, so a reader of the
/// blocks would never see the change it made. A message delivered across the
/// privacy boundary presents a sender too and is refused with the rest: the
/// handler cannot tell the two apart.
fn require_root_call(input: &ReceiveInput, what: &str) {
    assert!(
        input.from.is_none(),
        "{what} is accepted only as the root call of a transaction"
    );
}

/// `holder` signed the transaction: a root call holds the grant over every
/// actor the transaction declares a signer, and the holder's native balance
/// is the actor it signs with (the one its payments are debited from).
fn require_signed_by_holder(input: &ReceiveInput, holder: [u8; 32], what: &str) {
    assert!(
        payer_grant(input, holder).is_some(),
        "{what} must be signed by the membership's holder"
    );
}

fn encode<T: BorshSerialize>(value: &T) -> Vec<u8> {
    borsh::to_vec(value).expect("borsh serialization is infallible")
}

fn decode_config(pre_state: &[u8]) -> ConfigState {
    assert!(!pre_state.is_empty(), "config not initialized");
    ConfigState::try_from_slice(pre_state).expect("decode ConfigState")
}

/// An empty state means the membership was slashed or erased since the
/// caller read it: a stale view, not a malformed transaction.
fn decode_membership(pre_state: &[u8], empty_msg: &str) -> MembershipState {
    ensure!(
        !pre_state.is_empty(),
        EXIT_MEMBERSHIP_MISSING,
        "{empty_msg}"
    );
    MembershipState::try_from_slice(pre_state).expect("decode MembershipState")
}

fn event(event: RlnEvent) -> ProgramEvent {
    let (selector, data) = event.encode();
    ProgramEvent { selector, data }
}

// ─── outgoing messages ─────────────────────────────────────────────────

/// The grant over `payer`'s native balance, if this delivery holds one.
///
/// Passed on only when held: attaching a grant the sender does not hold
/// fails the transaction as the sender's fault, while a payment that arrives
/// without one is refused by the native program as an unauthorized sender.
fn payer_grant(input: &ReceiveInput, payer: [u8; 32]) -> Option<Actor> {
    input
        .grants
        .get(&Actor::native_balance(AccountId::new(payer)))
        .copied()
}

/// Move `amount` of the native asset from `payer` to `treasury`. The native
/// program refuses a payer whose grant did not reach it (one who did not
/// sign) and an insufficient balance; the destination is the config's
/// treasury.
fn native_payment(
    input: &ReceiveInput,
    payer: [u8; 32],
    treasury: [u8; 32],
    amount: u128,
) -> SyncMessage {
    SyncMessage::new(
        Actor::native_balance(AccountId::new(payer)),
        &native_token::Message::Transfer {
            to: AccountId::new(treasury),
            amount,
        },
    )
    .with_grants(payer_grant(input, payer))
}

// ─── handler ───────────────────────────────────────────────────────────

/// Handle one delivered message.
///
/// Entry messages reach the owner's account (`Initialize`), the config actor
/// (`Register`) or a membership actor (`Slash`, `Extend`, `Erase`); the rest
/// travel between the program's own actors. Sync messages run in emission
/// order, each to completion before the next.
pub fn handle_message(input: &ReceiveInput, msg: Message) -> Response {
    let pre_state: &[u8] = &input.pre_state;
    match msg {
        Message::Initialize {
            tree_label,
            price_per_unit,
            treasury_account_id,
            max_total_rate_limit,
            active_duration_for_new_memberships_sec,
            grace_period_duration_for_new_memberships_sec,
            min_rate_limit,
            max_rate_limit,
        } => {
            let Some(owner) = input.from else {
                // Submitted by the transaction: this is the owner's account,
                // and only its signature authorizes a root message.
                assert!(
                    input.is_authorized(),
                    "Initialize must be signed by the account it is sent to"
                );
                let tree_id = owner_tree_id(input.receiver.account_id.value(), &tree_label);
                let seed = config_seed(&tree_id);
                return Response::keep_state().send(
                    SyncMessage::new(
                        own_actor(input, seed),
                        &Message::Initialize {
                            tree_label,
                            price_per_unit,
                            treasury_account_id,
                            max_total_rate_limit,
                            active_duration_for_new_memberships_sec,
                            grace_period_duration_for_new_memberships_sec,
                            min_rate_limit,
                            max_rate_limit,
                        },
                    )
                    .with_pda_seeds([PdaSeed::new(seed)]),
                );
            };
            // Forwarded. This program sends `Initialize` from one place, the
            // branch above, so its own actor at `owner` is an account that
            // signed.
            assert!(
                input.from_own_program(),
                "Initialize may only be forwarded by this program from the owner's account"
            );
            let tree_id = owner_tree_id(owner.account_id.value(), &tree_label);
            require_receiver(input, config_seed(&tree_id), "config");
            assert!(
                pre_state.is_empty(),
                "AccountAlreadyInitialized: config already exists"
            );
            assert!(
                max_total_rate_limit > 0,
                "Max total rate limit must be positive"
            );
            assert!(
                active_duration_for_new_memberships_sec > 0,
                "Active duration must be positive"
            );
            // A zero minimum would admit a free membership (price 0) whose
            // leaf is H(id_commitment, 0).
            assert!(min_rate_limit > 0, "Min rate limit must be positive");
            assert!(
                min_rate_limit <= max_rate_limit,
                "Min rate limit {} exceeds max rate limit {}",
                min_rate_limit,
                max_rate_limit
            );
            Response::set_state(encode(&ConfigState {
                tree_id,
                price_per_unit,
                treasury_account_id,
                total_registrations: 0,
                max_total_rate_limit,
                current_total_rate_limit: 0,
                active_duration_for_new_memberships_sec,
                grace_period_duration_for_new_memberships_sec,
                min_rate_limit,
                max_rate_limit,
                next_index: 0,
            }))
        }
        Message::Register {
            tree_id,
            id_commitment,
            rate_limit,
            payer,
            now_ms,
        } => {
            require_root_call(input, "Register");
            require_receiver(input, config_seed(&tree_id), "config");
            let mut config = decode_config(pre_state);
            validate_field_element(&id_commitment);
            // Zero is the empty-leaf value and no identity secret hashes to it.
            assert!(id_commitment != [0u8; 32], "id_commitment must not be zero");
            // Fixed at Initialize, so an out-of-range rate is a malformed
            // transaction, not a stale view: assert, full charge.
            assert!(
                config.accepts_rate(rate_limit),
                "rate_limit {} outside the registry's {}..={}",
                rate_limit,
                config.min_rate_limit,
                config.max_rate_limit
            );
            ensure!(
                config.can_register(rate_limit),
                EXIT_RATE_LIMIT_FULL,
                "Would exceed max total rate limit"
            );
            ensure!(
                config.has_leaf_left(),
                EXIT_TREE_FULL,
                "Every leaf index of the registry has been assigned"
            );
            // The payer becomes the holder, so it must have signed: nobody
            // is made the holder of a membership it did not ask for.
            require_signed_by_holder(input, payer, "Register");
            let amount = calculate_payment_amount(rate_limit, config.price_per_unit);
            let leaf_index = config.next_index;
            let membership = MembershipState {
                rate_limit,
                id_commitment,
                grace_period_start_timestamp_ms: now_ms.saturating_add(secs_to_millis(
                    config.active_duration_for_new_memberships_sec,
                )),
                active_duration_sec: config.active_duration_for_new_memberships_sec,
                grace_period_duration_sec: config.grace_period_duration_for_new_memberships_sec,
                leaf_index,
                holder: payer,
            };
            let registered = Registered {
                tree_id,
                id_commitment,
                rate_limit,
                expiry_timestamp_ms: membership.expiry_timestamp_ms(),
                leaf_index,
            };
            let treasury = config.treasury_account_id;
            config.total_registrations = config.total_registrations.saturating_add(1);
            config.current_total_rate_limit =
                config.current_total_rate_limit.saturating_add(rate_limit);
            config.next_index += 1;

            // The config's own state is the index's only source, so
            // registrations against one config run one after another and each
            // takes the next index. A duplicate fails in `InitMembership`,
            // which reverts the whole transaction, index and event included.
            let membership_seed = membership_seed(&tree_id, &id_commitment);
            time_window(Response::set_state(encode(&config)), now_ms)
                .send(native_payment(input, payer, treasury, amount))
                .send(
                    SyncMessage::new(
                        own_actor(input, membership_seed),
                        &Message::InitMembership {
                            tree_id,
                            state: membership,
                        },
                    )
                    .with_pda_seeds([PdaSeed::new(membership_seed)]),
                )
                .event(event(RlnEvent::Registered(registered)))
        }
        // One-shot, and the only duplicate-registration guard: the membership
        // PDA is derived from the id_commitment, and the register handler does
        // not dedupe. Weaken this check and re-registering a commitment
        // silently overwrites its membership.
        Message::InitMembership { tree_id, state } => {
            require_receiver(
                input,
                membership_seed(&tree_id, &state.id_commitment),
                "membership",
            );
            require_from(
                input,
                own_actor(input, config_seed(&tree_id)),
                "InitMembership",
                "the tree's config",
            );
            ensure!(
                pre_state.is_empty(),
                EXIT_MEMBERSHIP_EXISTS,
                "AccountAlreadyInitialized: membership already exists"
            );
            Response::set_state(encode(&state))
        }
        Message::Slash {
            tree_id,
            id_commitment,
            identity_secret,
        } => {
            require_root_call(input, "Slash");
            require_receiver(
                input,
                membership_seed(&tree_id, &id_commitment),
                "membership",
            );
            let membership = decode_membership(
                pre_state,
                "Membership account is empty - member doesn't exist or already slashed",
            );
            validate_field_element(&identity_secret);
            assert!(
                hash_single(&identity_secret) == id_commitment,
                "id_commitment arg must match hash(identity_secret)"
            );
            assert!(
                membership.id_commitment == id_commitment,
                "membership id_commitment mismatch"
            );
            Response::set_state(ActorState::empty())
                .send(SyncMessage::new(
                    own_actor(input, config_seed(&tree_id)),
                    &Message::Release {
                        tree_id,
                        id_commitment,
                        rate_limit: membership.rate_limit,
                    },
                ))
                .event(event(RlnEvent::Slashed(Slashed {
                    tree_id,
                    id_commitment,
                })))
        }
        Message::Erase {
            tree_id,
            id_commitment,
            now_ms,
        } => {
            require_root_call(input, "Erase");
            require_receiver(
                input,
                membership_seed(&tree_id, &id_commitment),
                "membership",
            );
            let membership =
                decode_membership(pre_state, "Membership account is empty - nothing to erase");
            assert!(
                membership.id_commitment == id_commitment,
                "membership id_commitment mismatch"
            );
            // Permissionless once expired: anyone may reclaim rate limit back
            // to the registry pool (a lost key or retired allocator must not
            // permanently lock up `max_total_rate_limit`).
            ensure!(
                is_expired(
                    membership.grace_period_start_timestamp_ms,
                    secs_to_millis(membership.grace_period_duration_sec),
                    now_ms,
                ),
                EXIT_NOT_EXPIRED,
                "CannotEraseUnexpiredMembership: membership has not expired yet"
            );
            time_window(Response::set_state(ActorState::empty()), now_ms)
                .send(SyncMessage::new(
                    own_actor(input, config_seed(&tree_id)),
                    &Message::Release {
                        tree_id,
                        id_commitment,
                        rate_limit: membership.rate_limit,
                    },
                ))
                .event(event(RlnEvent::Erased(Erased {
                    tree_id,
                    id_commitment,
                })))
        }
        Message::Release {
            tree_id,
            id_commitment,
            rate_limit,
        } => {
            require_receiver(input, config_seed(&tree_id), "config");
            require_from(
                input,
                own_actor(input, membership_seed(&tree_id, &id_commitment)),
                "Release",
                "the member's own membership",
            );
            let mut config = decode_config(pre_state);
            config.current_total_rate_limit =
                config.current_total_rate_limit.saturating_sub(rate_limit);
            config.total_registrations = config.total_registrations.saturating_sub(1);
            Response::set_state(encode(&config))
        }
        // Renewal is the holder's and it is priced. Only the holder may push
        // its membership's expiry out: anyone else doing so would decide for
        // the holder how long the membership lives. It costs what
        // registering the same rate limit costs: `erase` reclaims a rate
        // limit only once the membership expires, so free renewal would let
        // a holder keep memberships alive one tx per grace window and pin
        // `current_total_rate_limit` at its maximum.
        Message::Extend {
            tree_id,
            id_commitment,
            payer,
            now_ms,
        } => {
            require_root_call(input, "Extend");
            require_receiver(
                input,
                membership_seed(&tree_id, &id_commitment),
                "membership",
            );
            let mut membership = decode_membership(
                pre_state,
                "Membership account is empty - cannot extend a non-existent membership",
            );
            assert!(
                membership.id_commitment == id_commitment,
                "membership id_commitment mismatch"
            );
            assert!(
                membership.holder == payer,
                "Extend may only be paid by the membership's holder"
            );
            require_signed_by_holder(input, membership.holder, "Extend");
            ensure!(
                is_in_grace_period(
                    membership.grace_period_start_timestamp_ms,
                    secs_to_millis(membership.grace_period_duration_sec),
                    now_ms,
                ),
                EXIT_NOT_IN_GRACE_PERIOD,
                "CannotExtendNonGracePeriodMembership: membership is not in its grace period"
            );
            membership.grace_period_start_timestamp_ms = membership
                .grace_period_start_timestamp_ms
                .saturating_add(secs_to_millis(membership.grace_period_duration_sec))
                .saturating_add(secs_to_millis(membership.active_duration_sec));
            let rate_limit = membership.rate_limit;
            let extended = Extended {
                tree_id,
                id_commitment,
                expiry_timestamp_ms: membership.expiry_timestamp_ms(),
            };
            // The config makes the payment, so the payer's grant goes with it.
            time_window(Response::set_state(encode(&membership)), now_ms)
                .send(
                    SyncMessage::new(
                        own_actor(input, config_seed(&tree_id)),
                        &Message::ChargeRenewal {
                            tree_id,
                            id_commitment,
                            rate_limit,
                            payer,
                        },
                    )
                    .with_grants(payer_grant(input, payer)),
                )
                .event(event(RlnEvent::Extended(extended)))
        }
        Message::ChargeRenewal {
            tree_id,
            id_commitment,
            rate_limit,
            payer,
        } => {
            require_receiver(input, config_seed(&tree_id), "config");
            require_from(
                input,
                own_actor(input, membership_seed(&tree_id, &id_commitment)),
                "ChargeRenewal",
                "the member's own membership",
            );
            let config = decode_config(pre_state);
            Response::keep_state().send(native_payment(
                input,
                payer,
                config.treasury_account_id,
                calculate_payment_amount(rate_limit, config.price_per_unit),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use lee_core::native_token::{
        NATIVE_TOKEN_PROGRAM_ID, TransferError, decode_balance, encode_balance,
    };
    use rln_layouts::{CLOCK_CLAIM_TOLERANCE_MS, LEAF_CAPACITY};

    use super::*;

    const TREE_ID: [u8; 32] = [0x11; 32];
    /// The account that signs `Initialize`, and the label it names its
    /// registry by.
    const OWNER: [u8; 32] = [0x66; 32];
    const LABEL: [u8; 32] = [0x77; 32];
    const TREASURY: [u8; 32] = [0x33; 32];
    /// The payer of every registration here, and so the holder of every
    /// membership.
    const PAYER: [u8; 32] = [0x44; 32];
    /// An account that is neither.
    const OTHER: [u8; 32] = [0x45; 32];
    const PAYER_BALANCE: u128 = 1_000_000;
    const PRICE: u128 = 10;
    const ACTIVE_SEC: u32 = 100;
    const GRACE_SEC: u32 = 50;
    const NOW_MS: u64 = 1_000_000;
    const RATE: u64 = 200;
    const MIN_RATE: u64 = 100;
    const MAX_RATE: u64 = 600;
    /// The config's `next_index` in `config_state`: three earlier
    /// registrations plus one erased.
    const NEXT_INDEX: u64 = 4;

    fn registration_program() -> AccountId {
        AccountId::new([0x55; 32])
    }

    fn config_actor() -> Actor {
        Actor::new(
            pda(&registration_program(), config_seed(&TREE_ID)),
            registration_program(),
        )
    }

    fn membership_actor(id_commitment: &[u8; 32]) -> Actor {
        Actor::new(
            pda(
                &registration_program(),
                membership_seed(&TREE_ID, id_commitment),
            ),
            registration_program(),
        )
    }

    fn stranger() -> Actor {
        Actor::new(AccountId::new([0x99; 32]), AccountId::new([0x98; 32]))
    }

    /// This program at the owner's own account, where `Initialize` enters.
    fn owner_actor() -> Actor {
        Actor::new(AccountId::new(OWNER), registration_program())
    }

    fn owned_tree_id() -> [u8; 32] {
        owner_tree_id(&OWNER, &LABEL)
    }

    /// The config of the tree `OWNER` creates under `LABEL`.
    fn owned_config_actor() -> Actor {
        Actor::new(
            pda(&registration_program(), config_seed(&owned_tree_id())),
            registration_program(),
        )
    }

    /// `input`, holding the grants over `actors`.
    fn holding(input: ReceiveInput, actors: impl IntoIterator<Item = Actor>) -> ReceiveInput {
        ReceiveInput {
            grants: actors.into_iter().collect(),
            ..input
        }
    }

    /// `input`, delivered to an account that signed the transaction.
    fn signed(input: ReceiveInput) -> ReceiveInput {
        let receiver = input.receiver;
        holding(input, [receiver])
    }

    fn payer_balance() -> Actor {
        Actor::native_balance(AccountId::new(PAYER))
    }

    /// The native balance of an account that is not the payer.
    fn other_balance() -> Actor {
        Actor::native_balance(AccountId::new(OTHER))
    }

    /// `input`, a root call of a transaction `OTHER` signed and the payer
    /// did not.
    fn signed_by_another(input: ReceiveInput) -> ReceiveInput {
        holding(input, [other_balance()])
    }

    /// `input`, a root call of a transaction the payer signed beside another
    /// signer: a root call holds the grant of every actor marked signer, and
    /// only the payer's may travel with the payment.
    fn paying(input: ReceiveInput) -> ReceiveInput {
        holding(input, [payer_balance(), other_balance()])
    }

    /// A valid, non-zero BN254 field element.
    fn commitment() -> [u8; 32] {
        let mut c = [0u8; 32];
        c[0] = 42;
        c
    }

    fn config_state() -> ConfigState {
        ConfigState {
            tree_id: TREE_ID,
            price_per_unit: PRICE,
            treasury_account_id: TREASURY,
            total_registrations: 3,
            max_total_rate_limit: 1_000,
            current_total_rate_limit: 600,
            active_duration_for_new_memberships_sec: ACTIVE_SEC,
            grace_period_duration_for_new_memberships_sec: GRACE_SEC,
            min_rate_limit: MIN_RATE,
            max_rate_limit: MAX_RATE,
            next_index: NEXT_INDEX,
        }
    }

    fn membership_state(grace_start_ms: u64) -> MembershipState {
        MembershipState {
            rate_limit: RATE,
            id_commitment: commitment(),
            grace_period_start_timestamp_ms: grace_start_ms,
            active_duration_sec: ACTIVE_SEC,
            grace_period_duration_sec: GRACE_SEC,
            leaf_index: NEXT_INDEX,
            holder: PAYER,
        }
    }

    fn receive<T: BorshSerialize>(receiver: Actor, from: Option<Actor>, pre: &T) -> ReceiveInput {
        ReceiveInput {
            receiver,
            from,
            grants: BTreeSet::new(),
            pre_state: ActorState::from(encode(pre)),
            message: Vec::new(),
        }
    }

    fn empty(receiver: Actor, from: Option<Actor>) -> ReceiveInput {
        ReceiveInput {
            receiver,
            from,
            grants: BTreeSet::new(),
            pre_state: ActorState::empty(),
            message: Vec::new(),
        }
    }

    /// The input the runtime builds for `msg`, sent by the receiver of
    /// `sender`: the grants the sender attached, each of which it must hold
    /// (the transaction fails with `UnheldGrant` otherwise), plus the grant
    /// over the destination when a seed derives it from the sender's program.
    fn deliver(sender: &ReceiveInput, msg: &SyncMessage, pre_state: ActorState) -> ReceiveInput {
        assert!(
            msg.grants.is_subset(&sender.grants),
            "the sender attaches a grant it does not hold"
        );
        let mut grants = msg.grants.clone();
        if msg.pda_seeds.iter().any(|seed| {
            AccountId::for_public_pda(&sender.receiver.program_account_id, seed)
                == msg.to.account_id
        }) {
            grants.insert(msg.to);
        }
        ReceiveInput {
            receiver: msg.to,
            from: Some(sender.receiver),
            grants,
            pre_state,
            message: msg.message.clone(),
        }
    }

    /// The payer's balance after the native program handles `payment`, sent
    /// by the receiver of `sender` from a balance of `PAYER_BALANCE`.
    fn settle(sender: &ReceiveInput, payment: &SyncMessage) -> Result<u128, TransferError> {
        let input = deliver(sender, payment, encode_balance(PAYER_BALANCE));
        let post_state = native_token::handle_message(&input)?
            .response
            .post_state
            .expect("a debit writes the balance");
        Ok(decode_balance(&post_state).expect("a canonical balance"))
    }

    fn initialize() -> Message {
        initialize_with(MIN_RATE, MAX_RATE)
    }

    fn initialize_with(min_rate_limit: u64, max_rate_limit: u64) -> Message {
        Message::Initialize {
            tree_label: LABEL,
            price_per_unit: PRICE,
            treasury_account_id: TREASURY,
            max_total_rate_limit: 1_000,
            active_duration_for_new_memberships_sec: ACTIVE_SEC,
            grace_period_duration_for_new_memberships_sec: GRACE_SEC,
            min_rate_limit,
            max_rate_limit,
        }
    }

    fn register(rate_limit: u64) -> Message {
        Message::Register {
            tree_id: TREE_ID,
            id_commitment: commitment(),
            rate_limit,
            payer: PAYER,
            now_ms: NOW_MS,
        }
    }

    /// The payment of a payer that signed.
    fn payment(amount: u128) -> SyncMessage {
        SyncMessage::new(
            payer_balance(),
            &native_token::Message::Transfer {
                to: AccountId::new(TREASURY),
                amount,
            },
        )
        .with_grants([payer_balance()])
    }

    fn post_state(response: &Response) -> Vec<u8> {
        response
            .post_state
            .clone()
            .expect("the handler wrote a state")
            .into_inner()
    }

    /// The events `response` carries, decoded.
    fn events(response: &Response) -> Vec<RlnEvent> {
        response
            .events
            .iter()
            .map(|e| {
                RlnEvent::decode(e.selector, &e.data)
                    .expect("one of this program's selectors")
                    .expect("well-formed event data")
            })
            .collect()
    }

    fn assert_window(response: &Response, now_ms: u64) {
        assert_eq!(response.validity.timestamps.start(), Some(now_ms));
        assert_eq!(
            response.validity.timestamps.end(),
            Some(now_ms + CLOCK_CLAIM_TOLERANCE_MS)
        );
        assert_eq!(response.validity.blocks.start(), None);
        assert_eq!(response.validity.blocks.end(), None);
    }

    fn assert_unbounded(response: &Response) {
        assert_eq!(response.validity.timestamps.start(), None);
        assert_eq!(response.validity.timestamps.end(), None);
    }

    // ─── Initialize ────────────────────────────────────────────────────

    #[test]
    fn initialize_at_the_owners_account_forwards_to_the_owned_config() {
        let response = handle_message(&signed(empty(owner_actor(), None)), initialize());
        assert_eq!(response.post_state, None);
        assert_eq!(
            response.sync_messages,
            vec![
                SyncMessage::new(owned_config_actor(), &initialize())
                    .with_pda_seeds([PdaSeed::new(config_seed(&owned_tree_id()))])
            ]
        );
        assert!(response.async_messages.is_empty());
        assert!(response.events.is_empty());
        assert_unbounded(&response);
    }

    #[test]
    #[should_panic(expected = "Initialize must be signed by the account it is sent to")]
    fn initialize_refuses_an_account_that_did_not_sign() {
        let _ = handle_message(&empty(owner_actor(), None), initialize());
    }

    /// The route an unsigned `Initialize` used to take: straight to the
    /// config. A PDA has no key, so nothing can sign for it.
    #[test]
    #[should_panic(expected = "Initialize must be signed by the account it is sent to")]
    fn initialize_refuses_a_transaction_that_targets_the_config() {
        let _ = handle_message(&empty(owned_config_actor(), None), initialize());
    }

    #[test]
    fn initialize_forwarded_from_the_owner_writes_the_config_at_leaf_zero() {
        let response = handle_message(
            &empty(owned_config_actor(), Some(owner_actor())),
            initialize(),
        );
        let mut expected = config_state();
        expected.tree_id = owned_tree_id();
        expected.total_registrations = 0;
        expected.current_total_rate_limit = 0;
        expected.next_index = 0;
        assert_eq!(post_state(&response), encode(&expected));
        assert!(response.sync_messages.is_empty());
        assert!(response.async_messages.is_empty());
        assert!(response.events.is_empty());
        assert_unbounded(&response);
    }

    /// Another program, even at the owner's account, is not this one.
    #[test]
    #[should_panic(expected = "Initialize may only be forwarded by this program")]
    fn initialize_refuses_a_forward_from_another_program() {
        let foreign = Actor::new(AccountId::new(OWNER), AccountId::new([0x98; 32]));
        let _ = handle_message(&empty(owned_config_actor(), Some(foreign)), initialize());
    }

    /// The tree id follows the sender: another account's `Initialize` with
    /// the same label belongs at another config.
    #[test]
    #[should_panic(expected = "config message delivered to the wrong actor")]
    fn initialize_refuses_the_config_of_another_owner() {
        let other = Actor::new(AccountId::new([0x67; 32]), registration_program());
        let _ = handle_message(&empty(owned_config_actor(), Some(other)), initialize());
    }

    /// The owner cannot aim its registry at a tree id of its choosing.
    #[test]
    #[should_panic(expected = "config message delivered to the wrong actor")]
    fn initialize_refuses_the_config_of_another_tree() {
        let _ = handle_message(&empty(config_actor(), Some(owner_actor())), initialize());
    }

    #[test]
    #[should_panic(expected = "config already exists")]
    fn initialize_refuses_a_replay() {
        let _ = handle_message(
            &receive(owned_config_actor(), Some(owner_actor()), &config_state()),
            initialize(),
        );
    }

    #[test]
    #[should_panic(expected = "Min rate limit must be positive")]
    fn initialize_rejects_zero_min_rate() {
        let _ = handle_message(
            &empty(owned_config_actor(), Some(owner_actor())),
            initialize_with(0, MAX_RATE),
        );
    }

    #[test]
    #[should_panic(expected = "Min rate limit 601 exceeds max rate limit 600")]
    fn initialize_rejects_min_above_max() {
        let _ = handle_message(
            &empty(owned_config_actor(), Some(owner_actor())),
            initialize_with(MAX_RATE + 1, MAX_RATE),
        );
    }

    // ─── Register ──────────────────────────────────────────────────────

    #[test]
    fn register_counts_takes_the_next_leaf_pays_inits_the_membership_and_emits() {
        let response = handle_message(
            &paying(receive(config_actor(), None, &config_state())),
            register(RATE),
        );

        let mut expected = config_state();
        expected.total_registrations += 1;
        expected.current_total_rate_limit += RATE;
        expected.next_index = NEXT_INDEX + 1;
        assert_eq!(post_state(&response), encode(&expected));
        assert_window(&response, NOW_MS);

        let membership = membership_state(NOW_MS + secs_to_millis(ACTIVE_SEC));
        let seed = membership_seed(&TREE_ID, &commitment());
        assert_eq!(
            response.sync_messages,
            vec![
                payment(RATE as u128 * PRICE),
                SyncMessage::new(
                    membership_actor(&commitment()),
                    &Message::InitMembership {
                        tree_id: TREE_ID,
                        state: membership,
                    },
                )
                .with_pda_seeds([PdaSeed::new(seed)]),
            ]
        );
        assert!(response.async_messages.is_empty());
        assert_eq!(
            events(&response),
            vec![RlnEvent::Registered(Registered {
                tree_id: TREE_ID,
                id_commitment: commitment(),
                rate_limit: RATE,
                expiry_timestamp_ms: NOW_MS
                    + secs_to_millis(ACTIVE_SEC)
                    + secs_to_millis(GRACE_SEC),
                leaf_index: NEXT_INDEX,
            })]
        );
    }

    #[test]
    fn register_debits_a_payer_that_signed() {
        let config = paying(receive(config_actor(), None, &config_state()));
        let payment = &handle_message(&config, register(RATE)).sync_messages[0];
        assert_eq!(
            settle(&config, payment),
            Ok(PAYER_BALANCE - RATE as u128 * PRICE)
        );
    }

    /// The payer becomes the holder.
    #[test]
    fn register_records_the_payer_as_the_holder() {
        let response = handle_message(
            &paying(receive(config_actor(), None, &config_state())),
            register(RATE),
        );
        let init = Message::try_from_slice(&response.sync_messages[1].message)
            .expect("decode InitMembership");
        let Message::InitMembership { state, .. } = init else {
            panic!("the second message initializes the membership");
        };
        assert_eq!(state.holder, PAYER);
    }

    /// Another account signed and the message names `PAYER`: the payer would
    /// become the holder of a membership it never asked for.
    #[test]
    #[should_panic(expected = "Register must be signed by the membership's holder")]
    fn register_refuses_a_payer_that_did_not_sign() {
        let _ = handle_message(
            &signed_by_another(receive(config_actor(), None, &config_state())),
            register(RATE),
        );
    }

    /// A message another program sends is in no block: no reader would see
    /// the registration.
    #[test]
    #[should_panic(expected = "Register is accepted only as the root call of a transaction")]
    fn register_refuses_a_chained_call() {
        let _ = handle_message(
            &paying(receive(config_actor(), Some(stranger()), &config_state())),
            register(RATE),
        );
    }

    #[test]
    fn register_accepts_rates_at_both_bounds() {
        let mut roomy = config_state();
        roomy.current_total_rate_limit = 0;
        for rate in [MIN_RATE, MAX_RATE] {
            let response = handle_message(
                &paying(receive(config_actor(), None, &roomy)),
                register(rate),
            );
            let mut expected = roomy.clone();
            expected.total_registrations += 1;
            expected.current_total_rate_limit += rate;
            expected.next_index += 1;
            assert_eq!(post_state(&response), encode(&expected));
        }
    }

    /// The last index a reader's tree has a slot for is still assigned.
    #[test]
    fn register_assigns_the_last_leaf_index() {
        let last = ConfigState {
            next_index: LEAF_CAPACITY - 1,
            ..config_state()
        };
        let response = handle_message(
            &paying(receive(config_actor(), None, &last)),
            register(RATE),
        );
        let Some(RlnEvent::Registered(registered)) = events(&response).pop() else {
            panic!("a registration emits Registered");
        };
        assert_eq!(registered.leaf_index, LEAF_CAPACITY - 1);
    }

    #[test]
    #[should_panic(expected = "exit 20: Every leaf index of the registry has been assigned")]
    fn register_refuses_once_every_leaf_index_is_assigned() {
        let full = ConfigState {
            next_index: LEAF_CAPACITY,
            ..config_state()
        };
        let _ = handle_message(&receive(config_actor(), None, &full), register(RATE));
    }

    #[test]
    #[should_panic(expected = "rate_limit 99 outside the registry's 100..=600")]
    fn register_rejects_a_rate_below_min() {
        let _ = handle_message(
            &receive(config_actor(), None, &config_state()),
            register(MIN_RATE - 1),
        );
    }

    #[test]
    #[should_panic(expected = "rate_limit 601 outside the registry's 100..=600")]
    fn register_rejects_a_rate_above_max() {
        let _ = handle_message(
            &receive(config_actor(), None, &config_state()),
            register(MAX_RATE + 1),
        );
    }

    #[test]
    #[should_panic(expected = "exit 13: Would exceed max total rate limit")]
    fn register_refuses_over_capacity() {
        let mut full = config_state();
        full.current_total_rate_limit = 900;
        let _ = handle_message(&receive(config_actor(), None, &full), register(RATE));
    }

    #[test]
    #[should_panic(expected = "id_commitment must not be zero")]
    fn register_rejects_a_zero_commitment() {
        let _ = handle_message(
            &receive(config_actor(), None, &config_state()),
            Message::Register {
                tree_id: TREE_ID,
                id_commitment: [0; 32],
                rate_limit: RATE,
                payer: PAYER,
                now_ms: NOW_MS,
            },
        );
    }

    #[test]
    #[should_panic(expected = "not a valid BN254 field element")]
    fn register_rejects_a_non_field_commitment() {
        let _ = handle_message(
            &receive(config_actor(), None, &config_state()),
            Message::Register {
                tree_id: TREE_ID,
                id_commitment: [0xff; 32],
                rate_limit: RATE,
                payer: PAYER,
                now_ms: NOW_MS,
            },
        );
    }

    #[test]
    #[should_panic(expected = "config message delivered to the wrong actor")]
    fn register_refuses_another_trees_config() {
        let other = Actor::new(
            pda(&registration_program(), config_seed(&[0x12; 32])),
            registration_program(),
        );
        let _ = handle_message(&receive(other, None, &config_state()), register(RATE));
    }

    // ─── InitMembership ────────────────────────────────────────────────

    fn init_membership() -> Message {
        Message::InitMembership {
            tree_id: TREE_ID,
            state: membership_state(7),
        }
    }

    #[test]
    fn init_membership_writes_once_from_the_config() {
        let response = handle_message(
            &empty(membership_actor(&commitment()), Some(config_actor())),
            init_membership(),
        );
        assert_eq!(post_state(&response), encode(&membership_state(7)));
        assert!(response.sync_messages.is_empty());
        assert!(response.events.is_empty());
    }

    #[test]
    #[should_panic(expected = "InitMembership may only be sent by the tree's config")]
    fn init_membership_refuses_a_stranger() {
        let _ = handle_message(
            &empty(membership_actor(&commitment()), Some(stranger())),
            init_membership(),
        );
    }

    #[test]
    #[should_panic(expected = "InitMembership may only be sent by the tree's config")]
    fn init_membership_refuses_a_root_message() {
        let _ = handle_message(
            &empty(membership_actor(&commitment()), None),
            init_membership(),
        );
    }

    #[test]
    #[should_panic(expected = "exit 14: AccountAlreadyInitialized: membership already exists")]
    fn init_membership_refuses_a_duplicate() {
        let _ = handle_message(
            &receive(
                membership_actor(&commitment()),
                Some(config_actor()),
                &membership_state(7),
            ),
            init_membership(),
        );
    }

    #[test]
    #[should_panic(expected = "membership message delivered to the wrong actor")]
    fn init_membership_refuses_another_members_pda() {
        let _ = handle_message(
            &empty(membership_actor(&[9; 32]), Some(config_actor())),
            init_membership(),
        );
    }

    // ─── Slash / Release ───────────────────────────────────────────────

    /// `secret` such that `hash_single(secret) == commitment` is what a real
    /// slash needs; the tests derive the commitment from a secret instead.
    fn secret() -> [u8; 32] {
        let mut s = [0u8; 32];
        s[0] = 7;
        s
    }

    fn slash() -> (Message, [u8; 32]) {
        let idc = hash_single(&secret());
        (
            Message::Slash {
                tree_id: TREE_ID,
                id_commitment: idc,
                identity_secret: secret(),
            },
            idc,
        )
    }

    fn member_with(idc: [u8; 32], grace_start_ms: u64) -> MembershipState {
        MembershipState {
            id_commitment: idc,
            ..membership_state(grace_start_ms)
        }
    }

    fn release(idc: [u8; 32]) -> Message {
        Message::Release {
            tree_id: TREE_ID,
            id_commitment: idc,
            rate_limit: RATE,
        }
    }

    #[test]
    fn slash_clears_the_membership_asks_the_config_to_release_and_emits() {
        let (msg, idc) = slash();
        let response = handle_message(
            &receive(membership_actor(&idc), None, &member_with(idc, 7)),
            msg,
        );
        assert_eq!(post_state(&response), Vec::<u8>::new());
        assert_eq!(
            response.sync_messages,
            vec![SyncMessage::new(config_actor(), &release(idc))]
        );
        assert_eq!(
            events(&response),
            vec![RlnEvent::Slashed(Slashed {
                tree_id: TREE_ID,
                id_commitment: idc,
            })]
        );
        assert_unbounded(&response);
    }

    #[test]
    #[should_panic(expected = "exit 15: Membership account is empty")]
    fn slash_refuses_a_missing_membership() {
        let (msg, idc) = slash();
        let _ = handle_message(&empty(membership_actor(&idc), None), msg);
    }

    #[test]
    #[should_panic(expected = "id_commitment arg must match hash(identity_secret)")]
    fn slash_rejects_a_wrong_secret() {
        let (_, idc) = slash();
        let mut wrong = secret();
        wrong[1] = 1;
        let _ = handle_message(
            &receive(membership_actor(&idc), None, &member_with(idc, 7)),
            Message::Slash {
                tree_id: TREE_ID,
                id_commitment: idc,
                identity_secret: wrong,
            },
        );
    }

    /// A slash needs nobody's signature in particular, but it is still a
    /// root call: chained, no reader would see the leaf go.
    #[test]
    #[should_panic(expected = "Slash is accepted only as the root call of a transaction")]
    fn slash_refuses_a_chained_call() {
        let (msg, idc) = slash();
        let _ = handle_message(
            &receive(
                membership_actor(&idc),
                Some(stranger()),
                &member_with(idc, 7),
            ),
            msg,
        );
    }

    /// The holder is not asked: a slash signed by anyone else goes through.
    #[test]
    fn slash_needs_no_signature_of_the_holder() {
        let (msg, idc) = slash();
        let response = handle_message(
            &signed_by_another(receive(membership_actor(&idc), None, &member_with(idc, 7))),
            msg,
        );
        assert_eq!(post_state(&response), Vec::<u8>::new());
    }

    #[test]
    fn release_uncounts_and_keeps_the_next_index() {
        let idc = commitment();
        let response = handle_message(
            &receive(
                config_actor(),
                Some(membership_actor(&idc)),
                &config_state(),
            ),
            release(idc),
        );
        let mut expected = config_state();
        expected.total_registrations -= 1;
        expected.current_total_rate_limit -= RATE;
        assert_eq!(post_state(&response), encode(&expected));
        assert!(response.sync_messages.is_empty());
        assert!(response.events.is_empty());
    }

    #[test]
    #[should_panic(expected = "Release may only be sent by the member's own membership")]
    fn release_refuses_another_membership() {
        let _ = handle_message(
            &receive(
                config_actor(),
                Some(membership_actor(&[9; 32])),
                &config_state(),
            ),
            release(commitment()),
        );
    }

    #[test]
    #[should_panic(expected = "Release may only be sent by the member's own membership")]
    fn release_refuses_a_root_message() {
        let _ = handle_message(
            &receive(config_actor(), None, &config_state()),
            release(commitment()),
        );
    }

    // ─── Extend / ChargeRenewal ────────────────────────────────────────

    fn extend(now_ms: u64) -> Message {
        Message::Extend {
            tree_id: TREE_ID,
            id_commitment: commitment(),
            payer: PAYER,
            now_ms,
        }
    }

    #[test]
    fn extend_in_grace_renews_asks_the_config_to_charge_and_emits() {
        let grace_start = NOW_MS - 10;
        let response = handle_message(
            &paying(receive(
                membership_actor(&commitment()),
                None,
                &membership_state(grace_start),
            )),
            extend(NOW_MS),
        );
        let mut expected = membership_state(grace_start);
        expected.grace_period_start_timestamp_ms +=
            secs_to_millis(GRACE_SEC) + secs_to_millis(ACTIVE_SEC);
        assert_eq!(post_state(&response), encode(&expected));
        assert_window(&response, NOW_MS);
        assert_eq!(
            response.sync_messages,
            vec![
                SyncMessage::new(
                    config_actor(),
                    &Message::ChargeRenewal {
                        tree_id: TREE_ID,
                        id_commitment: commitment(),
                        rate_limit: RATE,
                        payer: PAYER,
                    },
                )
                .with_grants([payer_balance()])
            ]
        );
        assert_eq!(
            events(&response),
            vec![RlnEvent::Extended(Extended {
                tree_id: TREE_ID,
                id_commitment: commitment(),
                expiry_timestamp_ms: expected.expiry_timestamp_ms(),
            })]
        );
    }

    /// The payer's balance after Extend at `membership`, ChargeRenewal at
    /// the config and the payment it sends.
    fn extend_and_settle(membership: &ReceiveInput) -> Result<u128, TransferError> {
        let charge = &handle_message(membership, extend(NOW_MS)).sync_messages[0];
        let config = deliver(
            membership,
            charge,
            ActorState::from(encode(&config_state())),
        );
        let msg = Message::try_from_slice(&config.message).expect("decode ChargeRenewal");
        let payment = &handle_message(&config, msg).sync_messages[0];
        settle(&config, payment)
    }

    #[test]
    fn extend_carries_the_payers_grant_through_the_config_to_the_payment() {
        let membership = paying(receive(
            membership_actor(&commitment()),
            None,
            &membership_state(NOW_MS - 10),
        ));
        assert_eq!(
            extend_and_settle(&membership),
            Ok(PAYER_BALANCE - RATE as u128 * PRICE)
        );
    }

    /// The holder did not sign: somebody else is trying to push the
    /// membership's expiry out in the holder's name.
    #[test]
    #[should_panic(expected = "Extend must be signed by the membership's holder")]
    fn extend_refuses_a_holder_that_did_not_sign() {
        let _ = handle_message(
            &signed_by_another(receive(
                membership_actor(&commitment()),
                None,
                &membership_state(NOW_MS - 10),
            )),
            extend(NOW_MS),
        );
    }

    /// Another account signs and offers to pay: renewal is the holder's.
    #[test]
    #[should_panic(expected = "Extend may only be paid by the membership's holder")]
    fn extend_refuses_a_payer_that_is_not_the_holder() {
        let _ = handle_message(
            &signed_by_another(receive(
                membership_actor(&commitment()),
                None,
                &membership_state(NOW_MS - 10),
            )),
            Message::Extend {
                tree_id: TREE_ID,
                id_commitment: commitment(),
                payer: OTHER,
                now_ms: NOW_MS,
            },
        );
    }

    #[test]
    #[should_panic(expected = "Extend is accepted only as the root call of a transaction")]
    fn extend_refuses_a_chained_call() {
        let _ = handle_message(
            &paying(receive(
                membership_actor(&commitment()),
                Some(stranger()),
                &membership_state(NOW_MS - 10),
            )),
            extend(NOW_MS),
        );
    }

    #[test]
    #[should_panic(expected = "exit 17: CannotExtendNonGracePeriodMembership")]
    fn extend_refuses_outside_the_grace_period() {
        let _ = handle_message(
            &paying(receive(
                membership_actor(&commitment()),
                None,
                &membership_state(NOW_MS + 1),
            )),
            extend(NOW_MS),
        );
    }

    #[test]
    #[should_panic(expected = "exit 15: Membership account is empty")]
    fn extend_refuses_a_missing_membership() {
        let _ = handle_message(
            &empty(membership_actor(&commitment()), None),
            extend(NOW_MS),
        );
    }

    fn charge_renewal() -> Message {
        Message::ChargeRenewal {
            tree_id: TREE_ID,
            id_commitment: commitment(),
            rate_limit: RATE,
            payer: PAYER,
        }
    }

    #[test]
    fn charge_renewal_moves_the_price_to_the_stored_treasury() {
        let response = handle_message(
            &paying(receive(
                config_actor(),
                Some(membership_actor(&commitment())),
                &config_state(),
            )),
            charge_renewal(),
        );
        assert_eq!(response.post_state, None);
        assert_eq!(response.sync_messages, vec![payment(RATE as u128 * PRICE)]);
        assert_eq!(
            response.sync_messages[0].to.program_account_id,
            NATIVE_TOKEN_PROGRAM_ID
        );
        assert!(response.events.is_empty());
    }

    #[test]
    #[should_panic(expected = "ChargeRenewal may only be sent by the member's own membership")]
    fn charge_renewal_refuses_a_stranger() {
        let _ = handle_message(
            &receive(config_actor(), Some(stranger()), &config_state()),
            charge_renewal(),
        );
    }

    // ─── Erase ─────────────────────────────────────────────────────────

    fn erase(now_ms: u64) -> Message {
        Message::Erase {
            tree_id: TREE_ID,
            id_commitment: commitment(),
            now_ms,
        }
    }

    #[test]
    fn erase_after_expiry_clears_releases_and_emits() {
        let grace_start = NOW_MS - secs_to_millis(GRACE_SEC);
        let response = handle_message(
            &paying(receive(
                membership_actor(&commitment()),
                None,
                &membership_state(grace_start),
            )),
            erase(NOW_MS),
        );
        assert_eq!(post_state(&response), Vec::<u8>::new());
        assert_window(&response, NOW_MS);
        assert_eq!(
            response.sync_messages,
            vec![SyncMessage::new(config_actor(), &release(commitment()))]
        );
        assert_eq!(
            events(&response),
            vec![RlnEvent::Erased(Erased {
                tree_id: TREE_ID,
                id_commitment: commitment(),
            })]
        );
    }

    #[test]
    #[should_panic(expected = "exit 18: CannotEraseUnexpiredMembership")]
    fn erase_refuses_an_unexpired_membership() {
        let grace_start = NOW_MS - secs_to_millis(GRACE_SEC) + 1;
        let _ = handle_message(
            &paying(receive(
                membership_actor(&commitment()),
                None,
                &membership_state(grace_start),
            )),
            erase(NOW_MS),
        );
    }

    /// Anyone may erase an already-expired membership so lost keys or retired
    /// allocators cannot permanently exhaust `max_total_rate_limit`.
    #[test]
    fn erase_allows_a_non_holder_signer_after_expiry() {
        let grace_start = NOW_MS - secs_to_millis(GRACE_SEC);
        let response = handle_message(
            &signed_by_another(receive(
                membership_actor(&commitment()),
                None,
                &membership_state(grace_start),
            )),
            erase(NOW_MS),
        );
        assert_eq!(post_state(&response), Vec::<u8>::new());
        assert_window(&response, NOW_MS);
        assert_eq!(
            response.sync_messages,
            vec![SyncMessage::new(config_actor(), &release(commitment()))]
        );
        assert_eq!(
            events(&response),
            vec![RlnEvent::Erased(Erased {
                tree_id: TREE_ID,
                id_commitment: commitment(),
            })]
        );
    }

    /// An expired membership can also be erased by an unsigned root call.
    #[test]
    fn erase_allows_an_unsigned_root_call_after_expiry() {
        let grace_start = NOW_MS - secs_to_millis(GRACE_SEC);
        let response = handle_message(
            &receive(
                membership_actor(&commitment()),
                None,
                &membership_state(grace_start),
            ),
            erase(NOW_MS),
        );
        assert_eq!(post_state(&response), Vec::<u8>::new());
        assert_window(&response, NOW_MS);
        assert_eq!(
            response.sync_messages,
            vec![SyncMessage::new(config_actor(), &release(commitment()))]
        );
    }

    /// Permissionless erase still enforces expiry: a non-holder cannot erase
    /// an active or grace-period membership.
    #[test]
    #[should_panic(expected = "exit 18: CannotEraseUnexpiredMembership")]
    fn erase_by_non_holder_refuses_unexpired_membership() {
        let grace_start = NOW_MS - secs_to_millis(GRACE_SEC) + 1;
        let _ = handle_message(
            &signed_by_another(receive(
                membership_actor(&commitment()),
                None,
                &membership_state(grace_start),
            )),
            erase(NOW_MS),
        );
    }

    #[test]
    #[should_panic(expected = "Erase is accepted only as the root call of a transaction")]
    fn erase_refuses_a_chained_call() {
        let grace_start = NOW_MS - secs_to_millis(GRACE_SEC);
        let _ = handle_message(
            &paying(receive(
                membership_actor(&commitment()),
                Some(stranger()),
                &membership_state(grace_start),
            )),
            erase(NOW_MS),
        );
    }
}
