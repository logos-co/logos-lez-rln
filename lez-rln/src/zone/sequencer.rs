//! The registration program's events, rebuilt from a sequencer's blocks.
//!
//! The sequencer's RPC serves no events, but `getBlock`/`getBlockRange`
//! return every transaction of a block with a receipt per user transaction
//! saying whether it applied (`BlockBody::receipts`; the trailing fee and
//! clock transactions have none). The events of a successful transaction
//! whose ROOT message goes to the registration program follow from that
//! message and the successful ones before it:
//!
//! - `Initialize` at the owner's account emits nothing. It fixes the registry's tree id
//!   (`owner_tree_id(owner, tree_label)`) and its membership durations.
//! - `Register` emits `Registered`. Its leaf index is the count of the registry's earlier
//!   successful Registers: the config's `next_index` starts at 0 and only a Register moves it, by
//!   one. Its expiry is `now_ms + active + grace`.
//! - `Extend` emits `Extended`: the membership's grace period moves one grace plus one active
//!   period later.
//! - `Slash` and `Erase` emit `Slashed` and `Erased`.
//!
//! A reverted transaction emits nothing and moves nothing. The program
//! refuses its internal messages as root messages and refuses messages it
//! cannot decode, so a successful one of those is an error here: this module
//! and the program disagree.
//!
//! This sees only the program's own messages sent as a public transaction's
//! root. The program accepts `Register`, `Extend`, `Slash` and `Erase` as a
//! root call only, so a call into it from another program emits no event to
//! miss. A privacy-preserving transaction is not read here; the indexer
//! ([`super::indexer`]) keeps the events themselves. This is a stand-in for
//! local chains, where every transaction against the program is sent by this
//! crate's tools.

use std::collections::HashMap;

use common::block::Block;
use nssa::AccountId;
use nssa_core::{BlockId, GENESIS_BLOCK_ID};
use rln_layouts::{Message, owner_tree_id, secs_to_millis};
pub use sequencer_service_rpc::SequencerClient;
use sequencer_service_rpc::{RpcClient as _, SequencerClientBuilder};

use super::{
    Erased, EventAt, Extended, MembershipSet, Registered, RlnEvent, Slashed, for_registry,
};

pub const SEQUENCER_URL_ENV: &str = "LEZ_RLN_SEQUENCER_URL";

/// Blocks asked for in one `getBlockRange`; the sequencer serves at most 1024.
pub const BLOCK_RANGE: u64 = 100;

/// The sequencer URL, from `LEZ_RLN_SEQUENCER_URL`.
pub fn sequencer_url_from_env() -> Option<String> {
    std::env::var(SEQUENCER_URL_ENV).ok()
}

/// The program's events of one block, with the block's timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockEvents {
    pub block_id: BlockId,
    pub timestamp_ms: u64,
    pub events: Vec<EventAt>,
}

struct RebuiltEvent {
    event: RlnEvent,
    identity_secret: Option<[u8; 32]>,
}

/// What a registry's later events depend on.
#[derive(Debug, Clone)]
struct Registry {
    active_sec: u32,
    grace_sec: u32,
    active_ms: u64,
    grace_ms: u64,
    /// Successful Registers so far: the config's `next_index`.
    registered: u64,
    /// `grace_period_start_timestamp_ms` of every open membership.
    grace_start: HashMap<[u8; 32], u64>,
}

impl Registry {
    fn open(&mut self, id_commitment: &[u8; 32], what: &str) -> Result<&mut u64, String> {
        self.grace_start.get_mut(id_commitment).ok_or_else(|| {
            format!(
                "{what} of {}, which has no open membership in the blocks read",
                hex::encode(id_commitment)
            )
        })
    }
}

/// Rebuilds the program's events block by block, from the genesis block on:
/// every leaf index depends on every Register before it.
#[derive(Debug, Clone)]
pub struct EventRebuilder {
    program: AccountId,
    registries: HashMap<[u8; 32], Registry>,
}

impl EventRebuilder {
    pub fn new(program: AccountId) -> Self {
        Self {
            program,
            registries: HashMap::new(),
        }
    }

    /// The events of `block`, the next block after the ones already given.
    pub fn block(&mut self, block: &Block) -> Result<BlockEvents, String> {
        let block_id = block.header.block_id;
        let mut events = Vec::new();
        for (position, tx) in block.body.transactions.iter().enumerate() {
            if !block
                .body
                .receipts
                .get(position)
                .is_some_and(|receipt| receipt.success)
            {
                continue;
            }
            let Some((to, message)) = tx.public_call() else {
                continue;
            };
            if to.program_account_id != self.program {
                continue;
            }
            let at = |e: String| format!("block {block_id} tx {position}: {e}");
            let message: Message = borsh::from_slice(message)
                .map_err(|e| at(format!("a successful root message does not decode: {e}")))?;
            if let Some(rebuilt) = self.apply(&to.account_id, message).map_err(at)? {
                events.push(EventAt {
                    block_id,
                    tx_index: u32::try_from(position).expect("a block holds under 2^32 txs"),
                    tx_hash: tx.hash().0,
                    event: rebuilt.event,
                    identity_secret: rebuilt.identity_secret,
                });
            }
        }
        Ok(BlockEvents {
            block_id,
            timestamp_ms: block.header.timestamp,
            events,
        })
    }

    /// A registry's membership durations in seconds, `(active, grace)`, once
    /// its `Initialize` is read.
    pub fn durations_sec(&self, tree_id: &[u8; 32]) -> Option<(u32, u32)> {
        self.registries
            .get(tree_id)
            .map(|r| (r.active_sec, r.grace_sec))
    }

    fn registry(&mut self, tree_id: &[u8; 32], what: &str) -> Result<&mut Registry, String> {
        self.registries.get_mut(tree_id).ok_or_else(|| {
            format!(
                "{what} for tree {}, whose Initialize is in no block read",
                hex::encode(tree_id)
            )
        })
    }

    /// The event of one successful root message sent to `receiver`'s actor, plus the revealed
    /// `identity_secret` when the message is `Message::Slash`.
    fn apply(
        &mut self,
        receiver: &AccountId,
        message: Message,
    ) -> Result<Option<RebuiltEvent>, String> {
        Ok(Some(match message {
            Message::Initialize {
                tree_label,
                active_duration_for_new_memberships_sec,
                grace_period_duration_for_new_memberships_sec,
                ..
            } => {
                let tree_id = owner_tree_id(receiver.value(), &tree_label);
                if self.registries.contains_key(&tree_id) {
                    return Err(format!(
                        "a second Initialize of tree {}",
                        hex::encode(tree_id)
                    ));
                }
                self.registries.insert(
                    tree_id,
                    Registry {
                        active_sec: active_duration_for_new_memberships_sec,
                        grace_sec: grace_period_duration_for_new_memberships_sec,
                        active_ms: secs_to_millis(active_duration_for_new_memberships_sec),
                        grace_ms: secs_to_millis(grace_period_duration_for_new_memberships_sec),
                        registered: 0,
                        grace_start: HashMap::new(),
                    },
                );
                return Ok(None);
            }
            Message::Register {
                tree_id,
                id_commitment,
                rate_limit,
                now_ms,
                ..
            } => {
                let registry = self.registry(&tree_id, "Register")?;
                let grace_start = now_ms.saturating_add(registry.active_ms);
                if registry
                    .grace_start
                    .insert(id_commitment, grace_start)
                    .is_some()
                {
                    return Err(format!(
                        "Register of {}, whose membership is open",
                        hex::encode(id_commitment)
                    ));
                }
                let leaf_index = registry.registered;
                registry.registered += 1;
                RebuiltEvent {
                    event: RlnEvent::Registered(Registered {
                        tree_id,
                        id_commitment,
                        rate_limit,
                        expiry_timestamp_ms: grace_start.saturating_add(registry.grace_ms),
                        leaf_index,
                    }),
                    identity_secret: None,
                }
            }
            Message::Extend {
                tree_id,
                id_commitment,
                ..
            } => {
                let registry = self.registry(&tree_id, "Extend")?;
                let (active_ms, grace_ms) = (registry.active_ms, registry.grace_ms);
                let grace_start = registry.open(&id_commitment, "Extend")?;
                *grace_start = grace_start
                    .saturating_add(grace_ms)
                    .saturating_add(active_ms);
                RebuiltEvent {
                    event: RlnEvent::Extended(Extended {
                        tree_id,
                        id_commitment,
                        expiry_timestamp_ms: grace_start.saturating_add(grace_ms),
                    }),
                    identity_secret: None,
                }
            }
            Message::Slash {
                tree_id,
                id_commitment,
                identity_secret,
            } => {
                self.close(&tree_id, &id_commitment, "Slash")?;
                RebuiltEvent {
                    event: RlnEvent::Slashed(Slashed {
                        tree_id,
                        id_commitment,
                    }),
                    identity_secret: Some(identity_secret),
                }
            }
            Message::Erase {
                tree_id,
                id_commitment,
                ..
            } => {
                self.close(&tree_id, &id_commitment, "Erase")?;
                RebuiltEvent {
                    event: RlnEvent::Erased(Erased {
                        tree_id,
                        id_commitment,
                    }),
                    identity_secret: None,
                }
            }
            Message::InitMembership { .. }
            | Message::Release { .. }
            | Message::ChargeRenewal { .. } => {
                return Err(
                    "an internal message applied as a root message, which the program refuses"
                        .into(),
                );
            }
        }))
    }

    fn close(
        &mut self,
        tree_id: &[u8; 32],
        id_commitment: &[u8; 32],
        what: &str,
    ) -> Result<(), String> {
        let registry = self.registry(tree_id, what)?;
        registry.open(id_commitment, what)?;
        registry.grace_start.remove(id_commitment);
        Ok(())
    }
}

pub fn connect(url: &str) -> Result<SequencerClient, String> {
    SequencerClientBuilder::default()
        .build(url)
        .map_err(|e| format!("cannot reach the sequencer at {url}: {e}"))
}

/// The sequencer's newest block.
pub async fn last_block(client: &SequencerClient) -> Result<BlockId, String> {
    client
        .get_last_block_id()
        .await
        .map_err(|e| format!("getLastBlockId: {e}"))
}

/// Blocks `from..=to`, in order, asked for `BLOCK_RANGE` at a time.
pub async fn fetch_blocks(
    client: &SequencerClient,
    from: BlockId,
    to: BlockId,
) -> Result<Vec<Block>, String> {
    let mut out = Vec::new();
    let mut start = from;
    while start <= to {
        let end = to.min(start.saturating_add(BLOCK_RANGE - 1));
        let blocks = client
            .get_block_range(start, end)
            .await
            .map_err(|e| format!("getBlockRange {start}..={end}: {e}"))?;
        for block in blocks {
            let expected = from + out.len() as u64;
            if block.header.block_id != expected {
                return Err(format!(
                    "getBlockRange {start}..={end} answered block {} where {expected} was due",
                    block.header.block_id
                ));
            }
            out.push(block);
        }
        if (out.len() as u64) < end - from + 1 {
            return Err(format!(
                "getBlockRange {start}..={end} answered up to block {} only",
                from + out.len() as u64 - 1
            ));
        }
        let Some(next) = end.checked_add(1) else {
            break;
        };
        start = next;
    }
    Ok(out)
}

/// Every event the program has emitted for registry `tree_id`, rebuilt from
/// every block the sequencer holds, in block order.
pub async fn fetch_all_events(
    client: &SequencerClient,
    program: &AccountId,
    tree_id: &[u8; 32],
) -> Result<Vec<EventAt>, String> {
    let tip = last_block(client).await?;
    let mut rebuilder = EventRebuilder::new(*program);
    let mut out = Vec::new();
    for block in fetch_blocks(client, GENESIS_BLOCK_ID, tip).await? {
        out.extend(
            rebuilder
                .block(&block)?
                .events
                .into_iter()
                .filter(|at| at.event.tree_id() == *tree_id),
        );
    }
    Ok(out)
}

/// The membership set of registry `tree_id`, built from every event the
/// sequencer's blocks give, expired at `now_ms` when given.
pub async fn membership_set(
    client: &SequencerClient,
    program: &AccountId,
    tree_id: &[u8; 32],
    now_ms: Option<u64>,
) -> Result<MembershipSet, String> {
    let events: Vec<RlnEvent> = fetch_all_events(client, program, tree_id)
        .await?
        .into_iter()
        .map(|at| at.event)
        .collect();
    let mut set = MembershipSet::default();
    for event in for_registry(tree_id, &events) {
        set.apply(event).map_err(|e| e.to_string())?;
    }
    if let Some(now_ms) = now_ms {
        set.expire(now_ms);
    }
    Ok(set)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use common::{
        HashType,
        block::{BedrockStatus, BlockBody, BlockHeader, TransactionReceipt},
        transaction::LeeTransaction,
    };
    use nssa::{
        Actor, Authority, PublicTransaction,
        public_transaction::{Message as TxMessage, WitnessSet},
    };

    use super::*;

    const PROGRAM: [u8; 32] = [0xA1; 32];
    const OWNER: [u8; 32] = [0x0E; 32];
    const ACTIVE_SEC: u32 = 10;
    const GRACE_SEC: u32 = 5;

    fn label(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn tree(n: u8) -> [u8; 32] {
        owner_tree_id(&OWNER, &label(n))
    }

    fn id(n: u8) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0] = n;
        b
    }

    /// A public transaction whose root sends `message` to `account`'s actor
    /// of `program`.
    fn tx(program: [u8; 32], account: [u8; 32], message: &Message) -> LeeTransaction {
        let root = Actor::new(AccountId::new(account), AccountId::new(program));
        LeeTransaction::Public(PublicTransaction::new(
            TxMessage::new_preserialized(
                root,
                borsh::to_vec(message).unwrap(),
                Vec::<(Actor, Authority)>::new(),
                BTreeMap::new(),
                None,
            ),
            WitnessSet::from_raw_parts(vec![]),
        ))
    }

    fn ours(account: [u8; 32], message: &Message) -> LeeTransaction {
        tx(PROGRAM, account, message)
    }

    fn initialize(n: u8) -> LeeTransaction {
        ours(
            OWNER,
            &Message::Initialize {
                tree_label: label(n),
                price_per_unit: 1,
                treasury_account_id: [0x7E; 32],
                max_total_rate_limit: 1_000,
                active_duration_for_new_memberships_sec: ACTIVE_SEC,
                grace_period_duration_for_new_memberships_sec: GRACE_SEC,
                min_rate_limit: 1,
                max_rate_limit: 100,
            },
        )
    }

    fn register(tree: [u8; 32], n: u8, now_ms: u64) -> LeeTransaction {
        ours(
            [0xC0; 32],
            &Message::Register {
                tree_id: tree,
                id_commitment: id(n),
                rate_limit: u64::from(n),
                payer: [0xBA; 32],
                now_ms,
            },
        )
    }

    fn member_message(message: Message) -> LeeTransaction {
        ours([0x3E; 32], &message)
    }

    /// A block of `txs`, each with whether it applied, then one trailing
    /// system transaction, which carries no receipt.
    fn block(block_id: u64, timestamp: u64, txs: Vec<(LeeTransaction, bool)>) -> Block {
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
        // A clock-like transaction: no receipt, so never read, even one
        // addressed to the program.
        transactions.push(register(tree(1), 99, 0));
        Block {
            header: BlockHeader {
                block_id,
                prev_block_hash: HashType([0; 32]),
                hash: HashType([block_id as u8; 32]),
                timestamp,
            },
            body: BlockBody {
                transactions,
                receipts,
            },
            bedrock_status: BedrockStatus::Pending,
        }
    }

    fn events(rebuilder: &mut EventRebuilder, block: &Block) -> Vec<RlnEvent> {
        rebuilder
            .block(block)
            .unwrap()
            .events
            .into_iter()
            .map(|at| at.event)
            .collect()
    }

    fn registered(tree: [u8; 32], n: u8, now_ms: u64, leaf_index: u64) -> RlnEvent {
        RlnEvent::Registered(Registered {
            tree_id: tree,
            id_commitment: id(n),
            rate_limit: u64::from(n),
            expiry_timestamp_ms: now_ms + secs_to_millis(ACTIVE_SEC) + secs_to_millis(GRACE_SEC),
            leaf_index,
        })
    }

    #[test]
    fn a_reverted_transaction_contributes_nothing() {
        let mut rebuilder = EventRebuilder::new(AccountId::new(PROGRAM));
        let slash = |n| {
            member_message(Message::Slash {
                tree_id: tree(1),
                id_commitment: id(n),
                identity_secret: [0; 32],
            })
        };
        let b = block(
            1,
            1_000,
            vec![
                (initialize(1), true),
                (register(tree(1), 1, 1_000), true),
                (register(tree(1), 2, 1_000), false),
                (slash(1), false),
                (register(tree(1), 3, 1_000), true),
            ],
        );
        let at = rebuilder.block(&b).unwrap();
        assert_eq!(at.timestamp_ms, 1_000);
        assert_eq!(
            at.events
                .iter()
                .map(|e| e.event.clone())
                .collect::<Vec<_>>(),
            vec![
                registered(tree(1), 1, 1_000, 0),
                registered(tree(1), 3, 1_000, 1),
            ],
            "the reverted Register takes no index and the reverted Slash emits nothing"
        );
        assert_eq!(
            at.events.iter().map(|e| e.tx_index).collect::<Vec<_>>(),
            vec![1, 4]
        );
        assert_eq!(at.events[0].tx_hash, b.body.transactions[1].hash().0);
        // The reverted Register's commitment was never open: it registers now.
        assert_eq!(
            events(
                &mut rebuilder,
                &block(2, 2_000, vec![(register(tree(1), 2, 2_000), true)])
            ),
            vec![registered(tree(1), 2, 2_000, 2)]
        );
    }

    #[test]
    fn leaf_indices_count_per_tree() {
        let mut rebuilder = EventRebuilder::new(AccountId::new(PROGRAM));
        let b = block(
            1,
            1_000,
            vec![
                (initialize(1), true),
                (initialize(2), true),
                (register(tree(1), 1, 1_000), true),
                (register(tree(2), 2, 1_000), true),
                (register(tree(2), 3, 1_000), true),
                (register(tree(1), 4, 1_000), true),
            ],
        );
        assert_eq!(
            events(&mut rebuilder, &b),
            vec![
                registered(tree(1), 1, 1_000, 0),
                registered(tree(2), 2, 1_000, 0),
                registered(tree(2), 3, 1_000, 1),
                registered(tree(1), 4, 1_000, 1),
            ]
        );
    }

    #[test]
    fn extend_moves_the_expiry_by_one_grace_and_one_active_period() {
        let mut rebuilder = EventRebuilder::new(AccountId::new(PROGRAM));
        rebuilder
            .block(&block(
                1,
                1_000,
                vec![(initialize(1), true), (register(tree(1), 1, 1_000), true)],
            ))
            .unwrap();
        let extend = || {
            member_message(Message::Extend {
                tree_id: tree(1),
                id_commitment: id(1),
                payer: [0xBA; 32],
                now_ms: 11_000,
            })
        };
        // Registered at 1 s: grace from 11 s, expired at 16 s. Each Extend
        // moves the grace period 15 s later.
        assert_eq!(
            events(&mut rebuilder, &block(2, 11_000, vec![(extend(), true)])),
            vec![RlnEvent::Extended(Extended {
                tree_id: tree(1),
                id_commitment: id(1),
                expiry_timestamp_ms: 31_000,
            })]
        );
        assert_eq!(
            events(
                &mut rebuilder,
                &block(3, 12_000, vec![(extend(), false), (extend(), true)])
            ),
            vec![RlnEvent::Extended(Extended {
                tree_id: tree(1),
                id_commitment: id(1),
                expiry_timestamp_ms: 46_000,
            })]
        );
        // The same arithmetic as the membership's own state.
        let mut membership = rln_layouts::MembershipState {
            rate_limit: 1,
            id_commitment: id(1),
            grace_period_start_timestamp_ms: 1_000 + secs_to_millis(ACTIVE_SEC),
            active_duration_sec: ACTIVE_SEC,
            grace_period_duration_sec: GRACE_SEC,
            leaf_index: 0,
            holder: [0xBA; 32],
        };
        for _ in 0..2 {
            membership.grace_period_start_timestamp_ms +=
                secs_to_millis(GRACE_SEC) + secs_to_millis(ACTIVE_SEC);
        }
        assert_eq!(membership.expiry_timestamp_ms(), 46_000);
    }

    #[test]
    fn a_slashed_commitment_registers_again_at_the_next_index() {
        let mut rebuilder = EventRebuilder::new(AccountId::new(PROGRAM));
        let secret = [0x42; 32];
        let b = block(
            1,
            1_000,
            vec![
                (initialize(1), true),
                (register(tree(1), 1, 1_000), true),
                (
                    member_message(Message::Slash {
                        tree_id: tree(1),
                        id_commitment: id(1),
                        identity_secret: secret,
                    }),
                    true,
                ),
                (register(tree(1), 1, 1_000), true),
                (
                    member_message(Message::Erase {
                        tree_id: tree(1),
                        id_commitment: id(1),
                        now_ms: 1_000,
                    }),
                    true,
                ),
            ],
        );
        let built = rebuilder.block(&b).unwrap();
        assert_eq!(
            built
                .events
                .iter()
                .map(|e| e.identity_secret)
                .collect::<Vec<_>>(),
            vec![None, Some(secret), None, None]
        );
        let events: Vec<RlnEvent> = built.events.into_iter().map(|e| e.event).collect();
        assert_eq!(
            events,
            vec![
                registered(tree(1), 1, 1_000, 0),
                RlnEvent::Slashed(Slashed {
                    tree_id: tree(1),
                    id_commitment: id(1),
                }),
                registered(tree(1), 1, 1_000, 1),
                RlnEvent::Erased(Erased {
                    tree_id: tree(1),
                    id_commitment: id(1),
                }),
            ]
        );
        let set = MembershipSet::from_events(4, &events).expect("the reader accepts them");
        assert_eq!(set.next_index(), 2);
    }

    #[test]
    fn other_programs_are_skipped_and_messages_the_program_refuses_are_errors() {
        let mut rebuilder = EventRebuilder::new(AccountId::new(PROGRAM));
        let elsewhere = tx(
            [0xEE; 32],
            OWNER,
            &Message::Register {
                tree_id: tree(1),
                id_commitment: id(1),
                rate_limit: 1,
                payer: [0; 32],
                now_ms: 0,
            },
        );
        assert_eq!(
            events(&mut rebuilder, &block(1, 1_000, vec![(elsewhere, true)])),
            vec![]
        );
        // A Register for a tree whose Initialize was never read.
        assert!(
            rebuilder
                .block(&block(2, 1_000, vec![(register(tree(1), 1, 1_000), true)]))
                .is_err()
        );
        let internal = member_message(Message::Release {
            tree_id: tree(1),
            id_commitment: id(1),
            rate_limit: 1,
        });
        assert!(
            rebuilder
                .block(&block(3, 1_000, vec![(internal, true)]))
                .is_err()
        );
    }
}
