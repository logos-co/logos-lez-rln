//! Differential property-based testing of the off-chain membership tree stack:
//! `EventRebuilder` + `MembershipSet` ↔ `fold::root` ↔ `fold::path_root`.
//!
//! For >= 500 randomly generated valid and adversarial block sequences
//! containing `Register`, `Extend`, `Slash`, `Erase`, reverted transactions,
//! clock skew up to `CLOCK_CLAIM_TOLERANCE_MS`, same-block expiry + erase,
//! re-registration after `Slash` or `Erase`, and noise from other programs /
//! registries, every block step must satisfy:
//! - `MembershipSet::root() == fold::root(&fold::live_leaves(&model, block_ts))`
//! - `fold::path_root(&proof.leaf, &proof.path_elements, &proof.path_indices) == root` for every
//!   assigned leaf index (both live and zeroed leaves).

use std::collections::{BTreeMap, HashMap};

use common::{
    HashType,
    block::{BedrockStatus, Block, BlockBody, BlockHeader, TransactionReceipt},
    transaction::LeeTransaction,
};
use logos_lez_rln::{
    fold::{self, Membership as FoldMembership},
    fr_bytes::fr_to_bytes_le,
    proof_circuit::CIRCUIT_DEPTH,
    zone::{
        Erased, Extended, MembershipSet, ReaderError, Registered, RlnEvent, Slashed, for_registry,
        sequencer::EventRebuilder,
    },
};
use nssa::{
    AccountId, Actor, Authority, PublicTransaction,
    public_transaction::{Message as TxMessage, WitnessSet},
};
use proptest::{
    collection::vec,
    prop_assert, prop_assert_eq, prop_oneof, proptest,
    strategy::{Just, Strategy},
    test_runner::Config,
};
use rln::prelude::Fr;
use rln_layouts::{
    CLOCK_CLAIM_TOLERANCE_MS, Message, is_expired, is_in_grace_period, owner_tree_id,
    secs_to_millis,
};

const PROGRAM: [u8; 32] = [0xA1; 32];
const OTHER_PROGRAM: [u8; 32] = [0xEE; 32];
const OWNER: [u8; 32] = [0x0E; 32];
const PAYER: [u8; 32] = [0xBA; 32];
const TREASURY: [u8; 32] = [0x7E; 32];
const CONFIG_ADDR: [u8; 32] = [0xC0; 32];
const MEMBER_ADDR: [u8; 32] = [0x3E; 32];
const IDENTITY_POOL: usize = 6;

fn tree_label(n: u8) -> [u8; 32] {
    [n; 32]
}

fn tree_id(n: u8) -> [u8; 32] {
    owner_tree_id(&OWNER, &tree_label(n))
}

/// A guaranteed valid non-zero BN254 scalar field element for identity slot `i`.
fn id_commitment(slot: u8) -> [u8; 32] {
    fr_to_bytes_le(&Fr::from(u64::from(slot) + 1))
}

fn make_tx(program: [u8; 32], account: [u8; 32], message: &Message) -> LeeTransaction {
    let root = Actor::new(AccountId::new(account), AccountId::new(program));
    LeeTransaction::Public(PublicTransaction::new(
        TxMessage::new_preserialized(
            root,
            borsh::to_vec(message).expect("Message serializes"),
            Vec::<(Actor, Authority)>::new(),
            BTreeMap::new(),
            None,
        ),
        WitnessSet::from_raw_parts(vec![]),
    ))
}

fn init_tx(label_byte: u8, active_sec: u32, grace_sec: u32) -> LeeTransaction {
    make_tx(
        PROGRAM,
        OWNER,
        &Message::Initialize {
            tree_label: tree_label(label_byte),
            price_per_unit: 1,
            treasury_account_id: TREASURY,
            max_total_rate_limit: 1_000_000,
            active_duration_for_new_memberships_sec: active_sec,
            grace_period_duration_for_new_memberships_sec: grace_sec,
            min_rate_limit: 1,
            max_rate_limit: 1_000,
        },
    )
}

fn register_tx(tree: [u8; 32], id: [u8; 32], rate_limit: u64, now_ms: u64) -> LeeTransaction {
    make_tx(
        PROGRAM,
        CONFIG_ADDR,
        &Message::Register {
            tree_id: tree,
            id_commitment: id,
            rate_limit,
            payer: PAYER,
            now_ms,
        },
    )
}

fn extend_tx(tree: [u8; 32], id: [u8; 32], now_ms: u64) -> LeeTransaction {
    make_tx(
        PROGRAM,
        MEMBER_ADDR,
        &Message::Extend {
            tree_id: tree,
            id_commitment: id,
            payer: PAYER,
            now_ms,
        },
    )
}

fn slash_tx(tree: [u8; 32], id: [u8; 32]) -> LeeTransaction {
    make_tx(
        PROGRAM,
        MEMBER_ADDR,
        &Message::Slash {
            tree_id: tree,
            id_commitment: id,
            identity_secret: [0x55; 32],
        },
    )
}

fn erase_tx(tree: [u8; 32], id: [u8; 32], now_ms: u64) -> LeeTransaction {
    make_tx(
        PROGRAM,
        MEMBER_ADDR,
        &Message::Erase {
            tree_id: tree,
            id_commitment: id,
            now_ms,
        },
    )
}

/// Builds a LEZ block from `(tx, receipt_success)` entries plus a trailing
/// receipt-less system transaction (which `EventRebuilder` must ignore even if
/// addressed to `PROGRAM`).
fn build_block(block_id: u64, timestamp_ms: u64, txs: Vec<(LeeTransaction, bool)>) -> Block {
    let (mut transactions, receipts): (Vec<_>, Vec<_>) = txs
        .into_iter()
        .map(|(tx, success)| {
            (
                tx,
                TransactionReceipt {
                    success,
                    ..TransactionReceipt::EXEMPT
                },
            )
        })
        .unzip();
    transactions.push(register_tx(
        tree_id(1),
        id_commitment(99),
        100,
        timestamp_ms,
    ));
    Block {
        header: BlockHeader {
            block_id,
            prev_block_hash: HashType([0u8; 32]),
            hash: HashType([block_id as u8; 32]),
            timestamp: timestamp_ms,
        },
        body: BlockBody {
            transactions,
            receipts,
        },
        bedrock_status: BedrockStatus::Pending,
    }
}

/// One generated operation inside a block.
#[derive(Debug, Clone)]
enum Op {
    /// Register `slot` with `rate_limit` and clock skew `skew_ms < TOLERANCE`.
    /// If `slot` is already open on chain, emits a reverted transaction.
    Register {
        slot: u8,
        rate_limit: u64,
        skew_ms: u64,
    },
    /// Extend `slot`. When `prefer_late_skew` is set and the member is already
    /// expired at `block_ts` but still reachable within `CLOCK_CLAIM_TOLERANCE_MS`,
    /// chooses a valid skewed claim inside the grace window to force a late
    /// re-insertion into `MembershipSet`. Otherwise tests normal in-grace extend
    /// or emits a reverted transaction when out of grace / absent.
    Extend {
        slot: u8,
        skew_ms: u64,
        prefer_late_skew: bool,
    },
    /// Slash `slot` (succeeds whenever open, including after expiry; reverts if absent).
    Slash { slot: u8 },
    /// Erase `slot` with clock skew `skew_ms < TOLERANCE` (succeeds iff open and
    /// expired at `claim_now_ms`; reverts otherwise).
    Erase { slot: u8, skew_ms: u64 },
    /// Same-block `Erase` followed immediately by `Register` of the same identity
    /// (when expired at `claim_now_ms`).
    EraseThenReregister {
        slot: u8,
        rate_limit: u64,
        skew_ms: u64,
    },
    /// Same-block `Slash` followed immediately by `Register` of the same identity.
    SlashThenReregister {
        slot: u8,
        rate_limit: u64,
        skew_ms: u64,
    },
    /// Successful transaction on another program or another initialized registry;
    /// must never affect the primary registry's tree.
    Noise {
        other_program: bool,
        slot: u8,
        rate_limit: u64,
    },
}

#[derive(Debug, Clone)]
struct BlockSpec {
    dt_ms: u64,
    ops: Vec<Op>,
}

fn skew_strategy() -> impl Strategy<Value = u64> {
    prop_oneof![
        4 => Just(0u64),
        2 => Just(1u64),
        2 => Just(CLOCK_CLAIM_TOLERANCE_MS - 1),
        2 => Just(CLOCK_CLAIM_TOLERANCE_MS / 2),
        4 => 0u64..CLOCK_CLAIM_TOLERANCE_MS,
    ]
}

fn dt_strategy() -> impl Strategy<Value = u64> {
    prop_oneof![
        2 => Just(0u64),
        2 => Just(1u64),
        4 => 1u64..10_000,
        3 => 10_000u64..120_000,
        2 => 120_000u64..(CLOCK_CLAIM_TOLERANCE_MS + 300_000),
    ]
}

fn op_strategy() -> impl Strategy<Value = Op> {
    let slot = 0u8..(IDENTITY_POOL as u8);
    let rate = 1u64..=600;
    prop_oneof![
        5 => (slot.clone(), rate.clone(), skew_strategy())
            .prop_map(|(slot, rate_limit, skew_ms)| Op::Register { slot, rate_limit, skew_ms }),
        4 => (slot.clone(), skew_strategy(), proptest::bool::ANY)
            .prop_map(|(slot, skew_ms, prefer_late_skew)| Op::Extend {
                slot,
                skew_ms,
                prefer_late_skew,
            }),
        3 => slot.clone().prop_map(|slot| Op::Slash { slot }),
        4 => (slot.clone(), skew_strategy())
            .prop_map(|(slot, skew_ms)| Op::Erase { slot, skew_ms }),
        2 => (slot.clone(), rate.clone(), skew_strategy()).prop_map(
            |(slot, rate_limit, skew_ms)| Op::EraseThenReregister {
                slot,
                rate_limit,
                skew_ms,
            }
        ),
        2 => (slot.clone(), rate.clone(), skew_strategy()).prop_map(
            |(slot, rate_limit, skew_ms)| Op::SlashThenReregister {
                slot,
                rate_limit,
                skew_ms,
            }
        ),
        2 => (proptest::bool::ANY, slot, rate).prop_map(|(other_program, slot, rate_limit)| {
            Op::Noise {
                other_program,
                slot,
                rate_limit,
            }
        }),
    ]
}

fn duration_sec_strategy() -> impl Strategy<Value = u32> {
    prop_oneof![
        2 => Just(1u32),
        2 => Just(2u32),
        2 => Just(5u32),
        2 => Just(15u32),
        2 => Just(60u32),
        2 => Just(600u32),
        1 => Just(1_200u32),
    ]
}

fn grace_sec_strategy() -> impl Strategy<Value = u32> {
    prop_oneof![
        2 => Just(0u32),
        2 => Just(1u32),
        2 => Just(5u32),
        2 => Just(15u32),
        2 => Just(60u32),
        2 => Just(900u32),
    ]
}

fn block_sequence_strategy() -> impl Strategy<Value = (u32, u32, u64, Vec<BlockSpec>)> {
    (
        duration_sec_strategy(),
        grace_sec_strategy(),
        (CLOCK_CLAIM_TOLERANCE_MS..10_000_000u64),
        vec((dt_strategy(), vec(op_strategy(), 0..=4)), 1..=10).prop_map(|blocks| {
            blocks
                .into_iter()
                .map(|(dt_ms, ops)| BlockSpec { dt_ms, ops })
                .collect()
        }),
    )
}

/// Independent ground-truth model of on-chain membership state (using
/// `fold::Membership` — zero event-tree code shared with `MembershipSet`).
struct GroundTruth {
    tree: [u8; 32],
    active_ms: u64,
    grace_sec: u32,
    grace_ms: u64,
    /// Every registration ever accepted, indexed by `leaf_index`.
    memberships: Vec<FoldMembership>,
    /// Currently open on-chain PDA for each `id_commitment` -> `leaf_index`.
    open: HashMap<[u8; 32], usize>,
}

impl GroundTruth {
    fn new(tree: [u8; 32], active_sec: u32, grace_sec: u32) -> Self {
        Self {
            tree,
            active_ms: secs_to_millis(active_sec),
            grace_sec,
            grace_ms: secs_to_millis(grace_sec),
            memberships: Vec::new(),
            open: HashMap::new(),
        }
    }

    fn apply_register(
        &mut self,
        id: [u8; 32],
        rate_limit: u64,
        claim_now_ms: u64,
    ) -> (LeeTransaction, bool) {
        let tx = register_tx(self.tree, id, rate_limit, claim_now_ms);
        if self.open.contains_key(&id) {
            return (tx, false);
        }
        let leaf_index = self.memberships.len();
        self.memberships.push(FoldMembership {
            leaf_index: leaf_index as u64,
            id_commitment: id,
            rate_limit,
            grace_period_start_timestamp_ms: claim_now_ms.saturating_add(self.active_ms),
            grace_period_duration_sec: self.grace_sec,
            removed: false,
        });
        self.open.insert(id, leaf_index);
        (tx, true)
    }

    fn apply_extend(
        &mut self,
        id: [u8; 32],
        block_ts: u64,
        skew_ms: u64,
        prefer_late_skew: bool,
    ) -> (LeeTransaction, bool) {
        let Some(&idx) = self.open.get(&id) else {
            let claim = block_ts.saturating_sub(skew_ms);
            return (extend_tx(self.tree, id, claim), false);
        };
        let grace_start = self.memberships[idx].grace_period_start_timestamp_ms;
        let expiry = grace_start.saturating_add(self.grace_ms);

        // Choose a valid skewed claim inside [max(grace_start, min_claim), expiry - 1]
        // when testing late extension past block-time expiry.
        let min_valid_claim = block_ts.saturating_sub(CLOCK_CLAIM_TOLERANCE_MS - 1);
        let claim_now_ms = if prefer_late_skew && self.grace_ms > 0 {
            let lo = grace_start.max(min_valid_claim);
            let hi = block_ts.min(expiry.saturating_sub(1));
            if lo <= hi {
                lo + (skew_ms % (hi - lo + 1))
            } else {
                block_ts.saturating_sub(skew_ms)
            }
        } else {
            block_ts.saturating_sub(skew_ms)
        };

        let tx = extend_tx(self.tree, id, claim_now_ms);
        let in_window = claim_now_ms <= block_ts
            && block_ts < claim_now_ms.saturating_add(CLOCK_CLAIM_TOLERANCE_MS);
        let in_grace = is_in_grace_period(grace_start, self.grace_ms, claim_now_ms);
        if in_window && in_grace {
            self.memberships[idx].grace_period_start_timestamp_ms = grace_start
                .saturating_add(self.grace_ms)
                .saturating_add(self.active_ms);
            (tx, true)
        } else {
            (tx, false)
        }
    }

    fn apply_slash(&mut self, id: [u8; 32]) -> (LeeTransaction, bool) {
        let tx = slash_tx(self.tree, id);
        let Some(idx) = self.open.remove(&id) else {
            return (tx, false);
        };
        self.memberships[idx].removed = true;
        (tx, true)
    }

    fn apply_erase(&mut self, id: [u8; 32], block_ts: u64, skew_ms: u64) -> (LeeTransaction, bool) {
        let claim_now_ms = block_ts.saturating_sub(skew_ms);
        let tx = erase_tx(self.tree, id, claim_now_ms);
        let Some(&idx) = self.open.get(&id) else {
            return (tx, false);
        };
        let m = &self.memberships[idx];
        let in_window = claim_now_ms <= block_ts
            && block_ts < claim_now_ms.saturating_add(CLOCK_CLAIM_TOLERANCE_MS);
        if in_window
            && is_expired(
                m.grace_period_start_timestamp_ms,
                self.grace_ms,
                claim_now_ms,
            )
        {
            self.open.remove(&id);
            self.memberships[idx].removed = true;
            (tx, true)
        } else {
            (tx, false)
        }
    }
}

/// Checks full differential equivalence between `MembershipSet`, `fold::root`,
/// and `fold::path_root` for every assigned leaf at `block_ts`.
fn assert_differential_equivalence(
    set: &MembershipSet,
    truth: &GroundTruth,
    block_ts: u64,
) -> Result<(), proptest::test_runner::TestCaseError> {
    let leaves = fold::live_leaves(&truth.memberships, block_ts).expect("valid fold inputs");
    let folded_root = fold::root(&leaves);

    prop_assert_eq!(set.root(), folded_root);
    prop_assert_eq!(set.next_index(), truth.memberships.len() as u64);

    for leaf_index in 0..set.next_index() {
        let proof = set.proof(leaf_index);
        prop_assert_eq!(proof.leaf_index, leaf_index);
        prop_assert_eq!(proof.root, folded_root);
        let recomputed = fold::path_root(&proof.leaf, &proof.path_elements, &proof.path_indices)
            .expect("valid depth-20 proof");
        prop_assert_eq!(recomputed, folded_root);

        match leaves.get(&leaf_index) {
            Some(expected_leaf) => {
                prop_assert_eq!(proof.leaf, *expected_leaf);
                prop_assert!(set.members()[leaf_index as usize].live);
            }
            None => {
                prop_assert_eq!(proof.leaf, [0u8; 32]);
                prop_assert!(!set.members()[leaf_index as usize].live);
            }
        }
    }

    for (id, &expected_idx) in &truth.open {
        prop_assert_eq!(set.leaf_index_of(id), Some(expected_idx as u64));
        prop_assert!(!set.member(id).expect("open member exists").ended);
    }
    Ok(())
}

proptest! {
    #![proptest_config(Config {
        cases: 512,
        failure_persistence: None,
        ..Config::default()
    })]

    /// Differential equivalence across 512 randomly generated valid & adversarial
    /// block sequences: `EventRebuilder` + `MembershipSet` matches `fold::root`
    /// and `fold::path_root` after every single block.
    #[test]
    fn rebuilder_and_membership_set_match_fold_and_path_root(
        (active_sec, grace_sec, start_ts, blocks) in block_sequence_strategy(),
    ) {
        let primary_tree = tree_id(1);
        let secondary_tree = tree_id(2);
        let mut rebuilder = EventRebuilder::new(AccountId::new(PROGRAM));
        let mut set = MembershipSet::default();
        let mut truth = GroundTruth::new(primary_tree, active_sec, grace_sec);
        let mut secondary_open = HashMap::<[u8; 32], bool>::new();

        // Block 1: initialize primary and secondary registries.
        let mut block_id = 1u64;
        let mut block_ts = start_ts;
        let init_block = build_block(
            block_id,
            block_ts,
            vec![
                (init_tx(1, active_sec, grace_sec), true),
                (init_tx(2, active_sec, grace_sec), true),
                // Reverted duplicate initialize must be ignored.
                (init_tx(1, active_sec, grace_sec), false),
            ],
        );
        let init_events = rebuilder.block(&init_block).expect("init block succeeds");
        prop_assert!(init_events.events.is_empty());
        prop_assert_eq!(rebuilder.durations_sec(&primary_tree), Some((active_sec, grace_sec)));
        assert_differential_equivalence(&set, &truth, block_ts)?;

        for spec in blocks {
            block_id += 1;
            block_ts = block_ts.saturating_add(spec.dt_ms);
            let mut txs = Vec::new();

            for op in spec.ops {
                match op {
                    Op::Register {
                        slot,
                        rate_limit,
                        skew_ms,
                    } => {
                        let claim = block_ts.saturating_sub(skew_ms);
                        txs.push(truth.apply_register(id_commitment(slot), rate_limit, claim));
                    }
                    Op::Extend {
                        slot,
                        skew_ms,
                        prefer_late_skew,
                    } => {
                        txs.push(truth.apply_extend(
                            id_commitment(slot),
                            block_ts,
                            skew_ms,
                            prefer_late_skew,
                        ));
                    }
                    Op::Slash { slot } => {
                        txs.push(truth.apply_slash(id_commitment(slot)));
                    }
                    Op::Erase { slot, skew_ms } => {
                        txs.push(truth.apply_erase(id_commitment(slot), block_ts, skew_ms));
                    }
                    Op::EraseThenReregister {
                        slot,
                        rate_limit,
                        skew_ms,
                    } => {
                        let id = id_commitment(slot);
                        let (erase_tx, erased) = truth.apply_erase(id, block_ts, skew_ms);
                        txs.push((erase_tx, erased));
                        if erased {
                            let claim = block_ts.saturating_sub(skew_ms);
                            txs.push(truth.apply_register(id, rate_limit, claim));
                        }
                    }
                    Op::SlashThenReregister {
                        slot,
                        rate_limit,
                        skew_ms,
                    } => {
                        let id = id_commitment(slot);
                        let (slash_tx, slashed) = truth.apply_slash(id);
                        txs.push((slash_tx, slashed));
                        if slashed {
                            let claim = block_ts.saturating_sub(skew_ms);
                            txs.push(truth.apply_register(id, rate_limit, claim));
                        }
                    }
                    Op::Noise {
                        other_program,
                        slot,
                        rate_limit,
                    } => {
                        if other_program {
                            let tx = make_tx(
                                OTHER_PROGRAM,
                                CONFIG_ADDR,
                                &Message::Register {
                                    tree_id: primary_tree,
                                    id_commitment: id_commitment(slot),
                                    rate_limit,
                                    payer: PAYER,
                                    now_ms: block_ts,
                                },
                            );
                            txs.push((tx, true));
                        } else {
                            let id = id_commitment(slot);
                            let is_open = *secondary_open.get(&id).unwrap_or(&false);
                            if !is_open {
                                secondary_open.insert(id, true);
                                txs.push((
                                    register_tx(secondary_tree, id, rate_limit, block_ts),
                                    true,
                                ));
                            } else {
                                secondary_open.insert(id, false);
                                txs.push((slash_tx(secondary_tree, id), true));
                            }
                        }
                    }
                }
            }

            let block = build_block(block_id, block_ts, txs);
            let rebuilt = rebuilder.block(&block).expect("valid block rebuilds cleanly");
            prop_assert_eq!(rebuilt.block_id, block_id);
            prop_assert_eq!(rebuilt.timestamp_ms, block_ts);

            let raw_events: Vec<RlnEvent> = rebuilt.events.into_iter().map(|e| e.event).collect();
            for event in for_registry(&primary_tree, &raw_events) {
                set.apply(event).expect("reader accepts rebuilt event");
            }
            set.expire(block_ts);

            assert_differential_equivalence(&set, &truth, block_ts)?;
        }
    }

    /// Adversarial event streams (skipped leaf index, duplicate open register,
    /// unknown/already-ended member updates) are always rejected by
    /// `MembershipSet` rather than silently corrupting the tree.
    #[test]
    fn adversarial_event_streams_are_rejected(
        slot in 0u8..8,
        bad_gap in 1u64..16,
        rate_limit in 1u64..=600,
    ) {
        let tree = tree_id(1);
        let id = id_commitment(slot);
        let other = id_commitment(slot + 1);

        let mut set = MembershipSet::new(CIRCUIT_DEPTH);

        // Non-zero first leaf index is rejected.
        prop_assert_eq!(
            set.apply(&RlnEvent::Registered(Registered {
                tree_id: tree,
                id_commitment: id,
                rate_limit,
                expiry_timestamp_ms: 10_000,
                leaf_index: bad_gap,
            })),
            Err(ReaderError::LeafIndexMismatch {
                expected: 0,
                event: bad_gap,
            })
        );

        // Updates to an unknown member are rejected.
        prop_assert_eq!(
            set.apply(&RlnEvent::Extended(Extended {
                tree_id: tree,
                id_commitment: id,
                expiry_timestamp_ms: 20_000,
            })),
            Err(ReaderError::UnknownMember { id_commitment: id })
        );
        prop_assert_eq!(
            set.apply(&RlnEvent::Slashed(Slashed {
                tree_id: tree,
                id_commitment: id,
            })),
            Err(ReaderError::UnknownMember { id_commitment: id })
        );
        prop_assert_eq!(
            set.apply(&RlnEvent::Erased(Erased {
                tree_id: tree,
                id_commitment: id,
            })),
            Err(ReaderError::UnknownMember { id_commitment: id })
        );

        // Valid register at leaf 0, then duplicate register is rejected.
        set.apply(&RlnEvent::Registered(Registered {
            tree_id: tree,
            id_commitment: id,
            rate_limit,
            expiry_timestamp_ms: 10_000,
            leaf_index: 0,
        }))
        .unwrap();
        prop_assert_eq!(
            set.apply(&RlnEvent::Registered(Registered {
                tree_id: tree,
                id_commitment: id,
                rate_limit,
                expiry_timestamp_ms: 20_000,
                leaf_index: 1,
            })),
            Err(ReaderError::AlreadyRegistered { id_commitment: id })
        );

        // Leaf gap on next distinct member is rejected.
        prop_assert_eq!(
            set.apply(&RlnEvent::Registered(Registered {
                tree_id: tree,
                id_commitment: other,
                rate_limit,
                expiry_timestamp_ms: 10_000,
                leaf_index: 1 + bad_gap,
            })),
            Err(ReaderError::LeafIndexMismatch {
                expected: 1,
                event: 1 + bad_gap,
            })
        );

        // After Erase, a second Erase or Slash or Extend is rejected.
        set.apply(&RlnEvent::Erased(Erased {
            tree_id: tree,
            id_commitment: id,
        }))
        .unwrap();
        prop_assert_eq!(
            set.apply(&RlnEvent::Erased(Erased {
                tree_id: tree,
                id_commitment: id,
            })),
            Err(ReaderError::UnknownMember { id_commitment: id })
        );
        prop_assert_eq!(
            set.apply(&RlnEvent::Slashed(Slashed {
                tree_id: tree,
                id_commitment: id,
            })),
            Err(ReaderError::UnknownMember { id_commitment: id })
        );
        prop_assert_eq!(
            set.apply(&RlnEvent::Extended(Extended {
                tree_id: tree,
                id_commitment: id,
                expiry_timestamp_ms: 30_000,
            })),
            Err(ReaderError::UnknownMember { id_commitment: id })
        );
    }
}

/// Deterministic regression: clock-skew late `Extend` up to
/// `CLOCK_CLAIM_TOLERANCE_MS - 1` after block-time expiry re-inserts the
/// expired leaf at its original index, and `fold::root` + `path_root` agree
/// before expiry, while expired, after late re-insertion, and at final expiry.
#[test]
fn clock_skew_late_extend_reinserts_and_matches_fold_and_path_root() {
    let active_sec = 1_000u32;
    let grace_sec = 60u32;
    let tree = tree_id(1);
    let id = id_commitment(1);

    let mut rebuilder = EventRebuilder::new(AccountId::new(PROGRAM));
    let mut set = MembershipSet::default();
    let mut truth = GroundTruth::new(tree, active_sec, grace_sec);

    // Block 1 (t = 1_000_000): Initialize + Register(now_ms = 1_000_000).
    // grace_start = 2_000_000, expiry = 2_060_000.
    let t1 = 1_000_000u64;
    let (reg, ok) = truth.apply_register(id, 200, t1);
    assert!(ok);
    let b1 = build_block(
        1,
        t1,
        vec![(init_tx(1, active_sec, grace_sec), true), (reg, true)],
    );
    let evs1: Vec<RlnEvent> = rebuilder
        .block(&b1)
        .unwrap()
        .events
        .into_iter()
        .map(|e| e.event)
        .collect();
    for e in for_registry(&tree, &evs1) {
        set.apply(e).unwrap();
    }
    set.expire(t1);
    assert_differential_equivalence(&set, &truth, t1).unwrap();
    assert!(set.members()[0].live);

    // Block 2 (t = 2_100_000): past expiry (2_060_000) -> leaf expires out of tree.
    let t2 = 2_100_000u64;
    let b2 = build_block(2, t2, vec![]);
    let _ = rebuilder.block(&b2).unwrap();
    set.expire(t2);
    assert_differential_equivalence(&set, &truth, t2).unwrap();
    assert!(!set.members()[0].live);

    // Block 3 (t = claim + CLOCK_CLAIM_TOLERANCE_MS - 1): exact maximum legal clock
    // skew (899,999 ms behind block time). Claim now_ms = 2_059_999 is the last ms
    // of the grace window [2_000_000, 2_060_000), and t3 = 2_959_998 < claim + TOLERANCE.
    // New grace_start = 2_000_000 + 60_000 + 1_000_000 = 3_060_000, new expiry = 3_120_000.
    let claim = 2_059_999u64;
    let t3 = claim + CLOCK_CLAIM_TOLERANCE_MS - 1;
    let (ext, ok) = truth.apply_extend(id, t3, t3 - claim, false);
    assert!(ok);
    let b3 = build_block(3, t3, vec![(ext, true)]);
    let evs3: Vec<RlnEvent> = rebuilder
        .block(&b3)
        .unwrap()
        .events
        .into_iter()
        .map(|e| e.event)
        .collect();
    for e in for_registry(&tree, &evs3) {
        set.apply(e).unwrap();
    }
    set.expire(t3);
    assert_differential_equivalence(&set, &truth, t3).unwrap();
    assert!(
        set.members()[0].live,
        "late Extend at max clock skew must re-insert the leaf at index 0"
    );

    // Block 4 (t = 3_120_000): exact new expiry + same-block Erase + immediate re-Register!
    let t4 = 3_120_000u64;
    let (erase, ok_erase) = truth.apply_erase(id, t4, 0);
    assert!(ok_erase);
    let (rereg, ok_rereg) = truth.apply_register(id, 300, t4);
    assert!(ok_rereg);
    let b4 = build_block(4, t4, vec![(erase, true), (rereg, true)]);
    let evs4: Vec<RlnEvent> = rebuilder
        .block(&b4)
        .unwrap()
        .events
        .into_iter()
        .map(|e| e.event)
        .collect();
    for e in for_registry(&tree, &evs4) {
        set.apply(e).unwrap();
    }
    set.expire(t4);
    assert_differential_equivalence(&set, &truth, t4).unwrap();
    assert!(!set.members()[0].live);
    assert!(set.members()[0].ended);
    assert!(set.members()[1].live);
    assert_eq!(set.leaf_index_of(&id), Some(1));
}

/// Adversarial blocks targeting `EventRebuilder` with states the on-chain
/// program forbids must error rather than emit corrupted events.
#[test]
fn event_rebuilder_rejects_invalid_and_internal_root_messages() {
    let tree = tree_id(1);
    let id = id_commitment(1);

    // Register against an uninitialized tree.
    let mut r = EventRebuilder::new(AccountId::new(PROGRAM));
    assert!(
        r.block(&build_block(
            1,
            1_000,
            vec![(register_tx(tree, id, 100, 1_000), true)]
        ))
        .is_err()
    );

    // Double Initialize of the same (owner, tree_label).
    let mut r = EventRebuilder::new(AccountId::new(PROGRAM));
    assert!(
        r.block(&build_block(
            1,
            1_000,
            vec![(init_tx(1, 10, 5), true), (init_tx(1, 10, 5), true)]
        ))
        .is_err()
    );

    // Duplicate open Register of the same id_commitment.
    let mut r = EventRebuilder::new(AccountId::new(PROGRAM));
    assert!(
        r.block(&build_block(
            1,
            1_000,
            vec![
                (init_tx(1, 10, 5), true),
                (register_tx(tree, id, 100, 1_000), true),
                (register_tx(tree, id, 100, 1_000), true),
            ]
        ))
        .is_err()
    );

    // Extend / Slash / Erase for an absent or already-closed member.
    for msg in [
        extend_tx(tree, id, 1_000),
        slash_tx(tree, id),
        erase_tx(tree, id, 1_000),
    ] {
        let mut r = EventRebuilder::new(AccountId::new(PROGRAM));
        r.block(&build_block(1, 1_000, vec![(init_tx(1, 10, 5), true)]))
            .unwrap();
        assert!(r.block(&build_block(2, 2_000, vec![(msg, true)])).is_err());
    }

    // Internal messages delivered as successful root calls must be refused.
    let internal_msgs = [
        Message::InitMembership {
            tree_id: tree,
            state: rln_layouts::MembershipState {
                rate_limit: 100,
                id_commitment: id,
                grace_period_start_timestamp_ms: 10_000,
                active_duration_sec: 10,
                grace_period_duration_sec: 5,
                leaf_index: 0,
                holder: PAYER,
            },
        },
        Message::Release {
            tree_id: tree,
            id_commitment: id,
            rate_limit: 100,
        },
        Message::ChargeRenewal {
            tree_id: tree,
            id_commitment: id,
            rate_limit: 100,
            payer: PAYER,
        },
    ];
    for internal in internal_msgs {
        let mut r = EventRebuilder::new(AccountId::new(PROGRAM));
        r.block(&build_block(1, 1_000, vec![(init_tx(1, 10, 5), true)]))
            .unwrap();
        let tx = make_tx(PROGRAM, MEMBER_ADDR, &internal);
        assert!(r.block(&build_block(2, 2_000, vec![(tx, true)])).is_err());
    }
}
