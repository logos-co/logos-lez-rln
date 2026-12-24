//! The RLN zone's HTTP JSON API (logos-rln-membership-zone `src/http.rs`, zone
//! v3 at `2e77fb2`) over one registry's [`MembershipSet`]: what `zone_stub`
//! serves in place of the zone on a local chain.
//!
//! The zone publishes the tree's changes in batches on Bedrock. Here there is
//! no Bedrock: every LEZ block that changes the tree is one batch
//! (`from_lez_block_id == to_lez_block_id`), with `l1_slot` null. Its
//! `channel_status` follows the chain's height ([`Settlement`]): `finalized`
//! as soon as it is applied by default. No batch is superseded and no batch is made
//! for a block that changes nothing, so the newest root's
//! `to_lez_block_id` is the last block that changed the tree and `head` is
//! the last block read. A batch's `msg_id` is a stand-in: its LEZ block id,
//! big-endian, in the last 8 of 32 bytes; the first batch's `parent_msg` is
//! zero.
//!
//! Block by block the tree applies the registry's events in order, then the
//! expiry step at the block's timestamp, as the zone does. Bodies carry the
//! zone's keys and value shapes: 32-byte values are hex, little-endian; every
//! key is present, `null` where it does not apply; `/roots` and every proof
//! state the tree's `depth` (20, where zone v3 mirroring the 0.4 program states
//! 9). A membership's leaf is out of the tree (`in_tree` false) once slashed,
//! erased (`ended`, with `ended_at`) or expired (no `ended`); `status` follows
//! the head's clock only. One difference from v3: a removal's `lez_tx_hash` in
//! a batch is the transaction that caused it (none for an expiry), where v3
//! shows the membership's current ending. `fixtures/` holds the zone's bodies
//! (`rln_zone_query`'s fixtures), which the tests compare shapes with.

use rln::prelude::Fr;
use rln_layouts::is_expired;
use serde_json::{Value, json};

use super::{EventAt, MembershipSet, RlnEvent};
use crate::{
    fr_bytes::{bytes_le_to_fr, fr_to_bytes_le},
    rln::client::registration_leaf,
};

/// When a batch counts as on Bedrock, by the LEZ blocks applied after its
/// own: `pending` below `adopt_after_blocks`, `adopted` below
/// `finalize_after_blocks`, `finalized` from there on. The default, 0 and 0,
/// finalizes every batch as it is made.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Settlement {
    adopt_after_blocks: u64,
    finalize_after_blocks: u64,
}

impl Settlement {
    /// # Errors
    /// If a batch would be finalized before it is adopted.
    pub fn new(adopt_after_blocks: u64, finalize_after_blocks: u64) -> Result<Self, String> {
        if finalize_after_blocks < adopt_after_blocks {
            return Err(format!(
                "finalize after {finalize_after_blocks} blocks comes before adopt after \
                 {adopt_after_blocks}"
            ));
        }
        Ok(Self {
            adopt_after_blocks,
            finalize_after_blocks,
        })
    }

    pub fn adopt_after_blocks(self) -> u64 {
        self.adopt_after_blocks
    }

    pub fn finalize_after_blocks(self) -> u64 {
        self.finalize_after_blocks
    }

    /// The status of a batch made at `batch_block` when the head is
    /// `head_block`.
    fn status(self, batch_block: u64, head_block: u64) -> &'static str {
        let age = head_block.saturating_sub(batch_block);
        if age < self.adopt_after_blocks {
            "pending"
        } else if age < self.finalize_after_blocks {
            "adopted"
        } else {
            "finalized"
        }
    }
}

/// Change a `/merkle_proof` body's path where only hashing shows it: its
/// first element becomes that element plus one in the field, so the path
/// keeps its length, bits, leaf and root, every element is still a field
/// element, and it no longer hashes to its root. False when the body carries
/// no proof.
pub fn corrupt_proof_path(body: &mut Value) -> bool {
    let Some(first) = body.pointer_mut("/proof/path_elements/0") else {
        return false;
    };
    let element = first
        .as_str()
        .and_then(|raw| hex::decode(raw).ok())
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .and_then(|bytes| bytes_le_to_fr(&bytes));
    let Some(element) = element else {
        return false;
    };
    *first = Value::String(hex::encode(fr_to_bytes_le(&(element + Fr::from(1u64)))));
    true
}

/// What ended a membership, as the zone names it. An expiry is no ending: the
/// leaf is out of the tree and an Extend may still put it back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    Slash,
    Erase,
}

impl Ended {
    fn as_str(self) -> &'static str {
        match self {
            Self::Slash => "slash",
            Self::Erase => "erase",
        }
    }
}

/// What the zone tells about a leaf beyond the set's [`super::Member`].
#[derive(Debug, Clone)]
struct LeafRecord {
    registered_at_lez_block_id: u64,
    registered_lez_tx_hash: [u8; 32],
    /// What ended the membership, in which block and by which transaction.
    ended: Option<(Ended, u64, [u8; 32])>,
    /// Revealed identity secret when ended by `Slash`.
    identity_secret: Option<[u8; 32]>,
}

/// A registry's membership durations, fixed at its `Initialize`: every
/// membership's `active_duration_sec` and `grace_period_duration_sec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Durations {
    pub active_sec: u32,
    pub grace_sec: u32,
}

/// One tree change of a batch: an insert carries its rate commitment.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ChangeRecord {
    leaf_index: u64,
    rate_commitment: Option<[u8; 32]>,
    /// The `Registered` of an insert, the `Slashed` or `Erased` of a removal;
    /// none for a removal by expiry.
    lez_tx_hash: Option<[u8; 32]>,
}

#[derive(Debug, Clone)]
struct Batch {
    lez_block_id: u64,
    timestamp_ms: u64,
    root: [u8; 32],
    changes: Vec<ChangeRecord>,
}

/// The default leading root window active at `from_ms` for `/roots/history`.
pub const DEFAULT_HISTORY_WINDOW: usize = 5;

/// The most roots `/roots/{window_size}` or `/roots/history` leading window serves.
pub const MAX_ROOTS_WINDOW: usize = 100;

/// The most roots `/roots/history` serves in one answer.
pub const MAX_HISTORY_ROOTS: usize = 500;

/// The LEZ block the tree has read up to; block 0 before any.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Head {
    pub lez_block_id: u64,
    pub lez_timestamp_ms: u64,
}

/// An error answer: its HTTP status and the zone's `{"error": ...}` body.
pub type ErrorReply = (u16, Value);

fn error(status: u16, message: &str) -> ErrorReply {
    (status, json!({ "error": message }))
}

fn msg_id(lez_block_id: u64) -> String {
    let mut id = [0u8; 32];
    id[24..].copy_from_slice(&lez_block_id.to_be_bytes());
    hex::encode(id)
}

/// One registry's tree as the zone serves it.
#[derive(Debug, Clone)]
pub struct ZoneTree {
    tree_id: [u8; 32],
    set: MembershipSet,
    /// Indexed by leaf index, beside `set.members()`.
    leaves: Vec<LeafRecord>,
    batches: Vec<Batch>,
    head: Head,
    settlement: Settlement,
    /// Unknown until the registry's `Initialize` is read (or given).
    durations: Option<Durations>,
}

impl ZoneTree {
    /// An empty tree for registry `tree_id`, at the depth of every registry.
    pub fn new(tree_id: [u8; 32]) -> Self {
        Self {
            tree_id,
            set: MembershipSet::default(),
            leaves: Vec::new(),
            batches: Vec::new(),
            head: Head::default(),
            settlement: Settlement::default(),
            durations: None,
        }
    }

    /// The same tree, its batches settling by `settlement`.
    #[must_use]
    pub fn with_settlement(mut self, settlement: Settlement) -> Self {
        self.settlement = settlement;
        self
    }

    /// The registry's membership durations, which `/merkle_proof` states.
    pub fn set_durations(&mut self, durations: Durations) {
        self.durations = Some(durations);
    }

    fn status(&self, batch: &Batch) -> &'static str {
        self.settlement
            .status(batch.lez_block_id, self.head.lez_block_id)
    }

    fn root_ref(batch: &Batch) -> Value {
        json!({ "root": hex::encode(batch.root), "to_lez_block_id": batch.lez_block_id })
    }

    pub fn tree_id(&self) -> [u8; 32] {
        self.tree_id
    }

    pub fn head(&self) -> Head {
        self.head
    }

    pub fn set(&self) -> &MembershipSet {
        &self.set
    }

    /// Batches made so far, one per block that changed the tree.
    pub fn batch_count(&self) -> usize {
        self.batches.len()
    }

    /// Apply LEZ block `lez_block_id`: the events of this registry among
    /// `events` (the program's events of that block, in order), then the
    /// expiry step at `timestamp_ms`. Blocks come in increasing order; one
    /// that changed the tree becomes a batch.
    pub fn apply_block(
        &mut self,
        lez_block_id: u64,
        timestamp_ms: u64,
        events: &[EventAt],
    ) -> Result<(), String> {
        if lez_block_id <= self.head.lez_block_id {
            return Err(format!(
                "block {lez_block_id} after block {}",
                self.head.lez_block_id
            ));
        }
        let mut changes = Vec::new();
        for at in events
            .iter()
            .filter(|at| at.event.tree_id() == self.tree_id)
        {
            let change = self
                .set
                .apply(&at.event)
                .map_err(|e| format!("block {} tx {}: {e}", at.block_id, at.tx_index))?;
            let leaf_index =
                self.set
                    .leaf_index_of(&at.event.id_commitment())
                    .expect("an applied event's commitment has a leaf") as usize;
            match &at.event {
                RlnEvent::Registered(_) => self.leaves.push(LeafRecord {
                    registered_at_lez_block_id: lez_block_id,
                    registered_lez_tx_hash: at.tx_hash,
                    ended: None,
                    identity_secret: None,
                }),
                RlnEvent::Slashed(_) => {
                    self.leaves[leaf_index].ended = Some((Ended::Slash, lez_block_id, at.tx_hash));
                    self.leaves[leaf_index].identity_secret = at.identity_secret;
                }
                RlnEvent::Erased(_) => {
                    self.leaves[leaf_index].ended = Some((Ended::Erase, lez_block_id, at.tx_hash));
                }
                RlnEvent::Extended(_) => {}
            }
            changes.extend(change.map(|change| self.record(&change, Some(at.tx_hash))));
        }
        for change in self.set.expire(timestamp_ms) {
            changes.push(self.record(&change, None));
        }
        self.head = Head {
            lez_block_id,
            lez_timestamp_ms: timestamp_ms,
        };
        if !changes.is_empty() {
            self.batches.push(Batch {
                lez_block_id,
                timestamp_ms,
                root: self.set.root(),
                changes,
            });
        }
        Ok(())
    }

    fn record(&self, change: &super::Change, event_tx: Option<[u8; 32]>) -> ChangeRecord {
        match *change {
            super::Change::Insert {
                leaf_index,
                rate_commitment,
            } => ChangeRecord {
                leaf_index,
                rate_commitment: Some(rate_commitment),
                lez_tx_hash: Some(self.leaves[leaf_index as usize].registered_lez_tx_hash),
            },
            super::Change::Remove { leaf_index } => ChangeRecord {
                leaf_index,
                rate_commitment: None,
                lez_tx_hash: event_tx,
            },
        }
    }

    fn head_json(&self) -> Value {
        json!({
            "lez_block_id": self.head.lez_block_id,
            "lez_timestamp_ms": self.head.lez_timestamp_ms,
            "root": hex::encode(self.set.root()),
        })
    }

    fn with_head(&self, mut body: Value) -> Value {
        body["head"] = self.head_json();
        body
    }

    fn batch_json(&self, index: usize) -> Value {
        let batch = &self.batches[index];
        let parent = index.checked_sub(1).map_or_else(
            || hex::encode([0u8; 32]),
            |p| msg_id(self.batches[p].lez_block_id),
        );
        let changes: Vec<Value> = batch
            .changes
            .iter()
            .map(|c| {
                json!({
                    "kind": if c.rate_commitment.is_some() { "insert" } else { "remove" },
                    "leaf_index": c.leaf_index,
                    "rate_commitment": c.rate_commitment.map(hex::encode),
                    "lez_tx_hash": c.lez_tx_hash.map(hex::encode),
                })
            })
            .collect();
        json!({
            "msg_id": msg_id(batch.lez_block_id),
            "parent_msg": parent,
            "from_lez_block_id": batch.lez_block_id,
            "to_lez_block_id": batch.lez_block_id,
            "root": hex::encode(batch.root),
            "changes": changes,
            "channel_status": self.status(batch),
            "l1_slot": null,
            "superseded": false,
        })
    }

    /// `/roots/{window_size}`: the newest `window_size` roots, newest first,
    /// one per run of consecutive batches carrying the same root, each with
    /// its batches (the one that produced the root first).
    pub fn roots_json(&self, window_size: usize) -> Value {
        let mut runs: Vec<Vec<usize>> = Vec::new();
        for (index, batch) in self.batches.iter().enumerate() {
            match runs.last_mut() {
                Some(run) if self.batches[run[0]].root == batch.root => run.push(index),
                _ => runs.push(vec![index]),
            }
        }
        let roots: Vec<Value> = runs
            .iter()
            .rev()
            .take(window_size)
            .map(|run| {
                let first = &self.batches[run[0]];
                let last = &self.batches[run[run.len() - 1]];
                json!({
                    "root": hex::encode(first.root),
                    "from_lez_block_id": first.lez_block_id,
                    "to_lez_block_id": last.lez_block_id,
                    "batches": run.iter().map(|&i| self.batch_json(i)).collect::<Vec<_>>(),
                })
            })
            .collect();
        self.with_head(json!({ "depth": self.set.depth(), "roots": roots }))
    }

    /// `/roots/history`: canonical `adopted`/`finalized` roots covering
    /// `[from_ms, to_ms]` plus the leading `window` prior valid roots active at
    /// `from_ms` (truncated at any removal active before `from_ms`, while
    /// preserving earlier roots on removals inside `[from_ms, to_ms]` and
    /// ignoring removals after `to_ms`), newest first.
    ///
    /// # Errors
    /// Returns HTTP 400 when `from_ms > to_ms`.
    pub fn roots_history_json(
        &self,
        from_ms: u64,
        to_ms: u64,
        window: Option<usize>,
        limit: Option<usize>,
    ) -> Result<Value, ErrorReply> {
        if from_ms > to_ms {
            return Err(error(400, "from_ms must be less than or equal to to_ms"));
        }
        let window = window
            .unwrap_or(DEFAULT_HISTORY_WINDOW)
            .min(MAX_ROOTS_WINDOW);
        let limit = limit.unwrap_or(MAX_HISTORY_ROOTS).min(MAX_HISTORY_ROOTS);

        let mut runs: Vec<Vec<usize>> = Vec::new();
        for (index, batch) in self.batches.iter().enumerate() {
            if self.status(batch) == "pending" {
                continue;
            }
            match runs.last_mut() {
                Some(run) if self.batches[run[0]].root == batch.root => run.push(index),
                _ => runs.push(vec![index]),
            }
        }

        struct RunSummary {
            root: [u8; 32],
            from_lez_block_id: u64,
            to_lez_block_id: u64,
            from_timestamp_ms: u64,
            to_timestamp_ms: u64,
            has_removal: bool,
            channel_status: &'static str,
        }

        let mut all: Vec<RunSummary> = runs
            .iter()
            .map(|run| {
                let first = &self.batches[run[0]];
                let last = &self.batches[run[run.len() - 1]];
                let has_removal = first.changes.iter().any(|c| c.rate_commitment.is_none());
                RunSummary {
                    root: first.root,
                    from_lez_block_id: first.lez_block_id,
                    to_lez_block_id: last.lez_block_id,
                    from_timestamp_ms: first.timestamp_ms,
                    to_timestamp_ms: first.timestamp_ms,
                    has_removal,
                    channel_status: self.status(first),
                }
            })
            .collect();
        let n = all.len();
        for i in 0..n {
            let next_ts = if i + 1 < n {
                all[i + 1].from_timestamp_ms
            } else {
                self.head.lez_timestamp_ms
            };
            all[i].to_timestamp_ms = all[i].from_timestamp_ms.max(next_ts);
        }

        let in_range: Vec<usize> = match (0..n)
            .find(|&i| all[i].to_timestamp_ms >= from_ms && all[i].from_timestamp_ms <= to_ms)
        {
            Some(first) => {
                let last = (first..n)
                    .rfind(|&i| {
                        all[i].to_timestamp_ms >= from_ms && all[i].from_timestamp_ms <= to_ms
                    })
                    .unwrap_or(first);
                (first..=last).collect()
            }
            None => Vec::new(),
        };

        let mut leading: Vec<usize> = Vec::new();
        if let Some(&first) = in_range.first() {
            let active_before_from = all[first].from_timestamp_ms < from_ms;
            if !(active_before_from && all[first].has_removal) {
                let need = if active_before_from {
                    window.saturating_sub(1)
                } else {
                    window
                };
                for p in (0..first).rev() {
                    if leading.len() >= need {
                        break;
                    }
                    leading.push(p);
                    if all[p].has_removal {
                        break;
                    }
                }
            }
        } else if let Some(last_before) = (0..n).rfind(|&i| all[i].to_timestamp_ms < from_ms) {
            for p in (0..=last_before).rev() {
                if leading.len() >= window {
                    break;
                }
                leading.push(p);
                if all[p].has_removal {
                    break;
                }
            }
        }
        leading.reverse();

        let mut selected_idx: Vec<usize> = leading.into_iter().chain(in_range).collect();
        selected_idx.reverse();
        if let Some(cut) = selected_idx
            .iter()
            .position(|&i| all[i].has_removal && all[i].from_timestamp_ms < from_ms)
        {
            selected_idx.truncate(cut + 1);
        }
        let truncated = selected_idx.len() > limit;
        selected_idx.truncate(limit);

        let slashed: Vec<Value> = selected_idx
            .last()
            .map(|&oldest| {
                let oldest_block = all[oldest].to_lez_block_id;
                self.set
                    .members()
                    .iter()
                    .zip(&self.leaves)
                    .filter_map(|(member, record)| match record.ended {
                        Some((Ended::Slash, at_block, tx_hash)) if at_block > oldest_block => {
                            Some(json!({
                                "id_commitment": hex::encode(member.id_commitment),
                                "identity_secret": record.identity_secret.map(hex::encode),
                                "leaf_index": member.leaf_index,
                                "lez_block_id": at_block,
                                "lez_tx_hash": hex::encode(tx_hash),
                            }))
                        }
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();

        let roots: Vec<Value> = selected_idx
            .into_iter()
            .map(|i| {
                let r = &all[i];
                json!({
                    "root": hex::encode(r.root),
                    "from_lez_block_id": r.from_lez_block_id,
                    "to_lez_block_id": r.to_lez_block_id,
                    "from_timestamp_ms": r.from_timestamp_ms,
                    "to_timestamp_ms": r.to_timestamp_ms,
                    "has_removal": r.has_removal,
                    "channel_status": r.channel_status,
                    "l1_slot": null,
                })
            })
            .collect();

        Ok(self.with_head(json!({
            "tree_id": hex::encode(self.tree_id),
            "depth": self.set.depth(),
            "from_ms": from_ms,
            "to_ms": to_ms,
            "window": window,
            "truncated": truncated,
            "roots": roots,
            "slashed": slashed,
        })))
    }

    /// `/merkle_proof/{leaf}`: the membership at a leaf index (decimal) or
    /// of an identity commitment (64 hex, its latest registration), with the
    /// path at the newest root while its leaf is in the tree.
    pub fn merkle_proof_json(&self, leaf: &str) -> Result<Value, ErrorReply> {
        let index = if let Ok(leaf_index) = leaf.parse::<u64>() {
            Some(leaf_index).filter(|&i| i < self.set.next_index())
        } else {
            let id_commitment = hex::decode(leaf.trim_start_matches("0x"))
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or_else(|| {
                    error(
                        400,
                        "give a leaf index or an id_commitment of 32 bytes in hex",
                    )
                })?;
            self.set.leaf_index_of(&id_commitment)
        };
        let index = index.ok_or_else(|| error(404, "no such membership"))?;
        let member = &self.set.members()[index as usize];
        let record = &self.leaves[index as usize];
        let newest = self.batches.last().map(Self::root_ref);
        let newest_finalized = self
            .batches
            .iter()
            .rev()
            .find(|batch| self.status(batch) == "finalized")
            .map(Self::root_ref);
        // The path is at the newest root whatever its status, as the zone
        // serves it: a reader checks the root against the valid ones.
        let proof = self.batches.last().filter(|_| member.live).map(|batch| {
            let proof = self.set.proof(index);
            json!({
                "depth": self.set.depth(),
                "rate_commitment": hex::encode(proof.leaf),
                "path_elements": proof.path_elements.iter().map(hex::encode).collect::<Vec<_>>(),
                "identity_path_index": proof.path_indices,
                "root": hex::encode(proof.root),
                "to_lez_block_id": batch.lez_block_id,
            })
        });
        let durations = self.durations.ok_or_else(|| {
            error(
                503,
                "zone_stub: the registry's membership durations are not known yet",
            )
        })?;
        let grace_ms = u64::from(durations.grace_sec) * 1000;
        let grace_start = member.expiry_timestamp_ms.saturating_sub(grace_ms);
        let now_ms = self.head.lez_timestamp_ms;
        let status = if is_expired(grace_start, grace_ms, now_ms) {
            "expired"
        } else if now_ms >= grace_start {
            "grace_period"
        } else {
            "active"
        };
        let (ended, ended_at) = match record.ended {
            Some((why, at, tx)) => (
                Some(why.as_str()),
                Some(json!({ "lez_block_id": at, "lez_tx_hash": hex::encode(tx) })),
            ),
            None => (None, None),
        };
        Ok(self.with_head(json!({
            "id_commitment": hex::encode(member.id_commitment),
            "leaf_index": member.leaf_index,
            "rate_limit": member.rate_limit,
            "rate_commitment": hex::encode(registration_leaf(&member.id_commitment, member.rate_limit)),
            "grace_period_start_timestamp_ms": grace_start,
            "active_duration_sec": durations.active_sec,
            "grace_period_duration_sec": durations.grace_sec,
            "expires_at_ms": member.expiry_timestamp_ms,
            "status": status,
            "in_tree": member.live,
            "ended": ended,
            "registered": {
                "lez_block_id": record.registered_at_lez_block_id,
                "lez_tx_hash": hex::encode(record.registered_lez_tx_hash),
            },
            "ended_at": ended_at,
            "newest_published": newest,
            "newest_finalized": newest_finalized,
            "proof": proof,
        })))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use rln::prelude::{Hasher, PoseidonHash};
    use rln_layouts::events::{Erased, Extended, Registered, Slashed};

    use super::*;
    use crate::fr_bytes::{bytes_le_to_fr, fr_to_bytes_le};

    const TREE: [u8; 32] = [7; 32];

    /// A grace period of 10 s: a membership expiring at `e` is in its grace
    /// period from `e - 10_000`.
    const DURATIONS: Durations = Durations {
        active_sec: 30,
        grace_sec: 10,
    };

    fn zone() -> ZoneTree {
        let mut tree = ZoneTree::new(TREE);
        tree.set_durations(DURATIONS);
        tree
    }

    fn id(n: u8) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0] = n;
        b
    }

    fn at(block_id: u64, tx: u8, event: RlnEvent) -> EventAt {
        EventAt {
            block_id,
            tx_index: u32::from(tx),
            tx_hash: [tx; 32],
            event,
            identity_secret: None,
        }
    }

    fn at_slash(block_id: u64, tx: u8, id_commitment: [u8; 32], secret: [u8; 32]) -> EventAt {
        EventAt {
            block_id,
            tx_index: u32::from(tx),
            tx_hash: [tx; 32],
            event: RlnEvent::Slashed(Slashed {
                tree_id: TREE,
                id_commitment,
            }),
            identity_secret: Some(secret),
        }
    }

    fn registered(n: u8, leaf_index: u64, expiry: u64) -> RlnEvent {
        RlnEvent::Registered(Registered {
            tree_id: TREE,
            id_commitment: id(n),
            rate_limit: 100,
            expiry_timestamp_ms: expiry,
            leaf_index,
        })
    }

    /// Block 2 registers leaves 0 and 1, block 3 slashes leaf 0, block 4
    /// changes nothing, block 5 expires leaf 1, block 6 registers leaf 2 and
    /// extends leaf 1 back in. Another registry's event rides along in 2.
    fn tree() -> ZoneTree {
        let mut tree = zone();
        tree.apply_block(1, 1_000, &[]).unwrap();
        let other = RlnEvent::Registered(Registered {
            tree_id: [8; 32],
            id_commitment: id(9),
            rate_limit: 100,
            expiry_timestamp_ms: 1,
            leaf_index: 0,
        });
        tree.apply_block(
            2,
            2_000,
            &[
                at(2, 1, registered(1, 0, 100_000)),
                at(2, 2, other),
                at(2, 3, registered(2, 1, 50_000)),
            ],
        )
        .unwrap();
        let slash = RlnEvent::Slashed(Slashed {
            tree_id: TREE,
            id_commitment: id(1),
        });
        tree.apply_block(3, 3_000, &[at(3, 4, slash)]).unwrap();
        tree.apply_block(4, 4_000, &[]).unwrap();
        tree.apply_block(5, 50_000, &[]).unwrap();
        let extend = RlnEvent::Extended(Extended {
            tree_id: TREE,
            id_commitment: id(2),
            expiry_timestamp_ms: 120_000,
        });
        tree.apply_block(
            6,
            51_000,
            &[at(6, 5, registered(3, 2, 200_000)), at(6, 6, extend)],
        )
        .unwrap();
        tree
    }

    fn hex32(v: &Value) -> [u8; 32] {
        hex::decode(v.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    #[test]
    fn every_block_that_changes_the_tree_is_one_finalized_batch() {
        let tree = tree();
        assert_eq!(tree.batch_count(), 4, "blocks 2, 3, 5 and 6");
        let body = tree.roots_json(10);
        assert_eq!(body["head"]["lez_block_id"], 6);
        assert_eq!(body["head"]["lez_timestamp_ms"], 51_000);
        assert_eq!(hex32(&body["head"]["root"]), tree.set().root());
        let roots = body["roots"].as_array().unwrap();
        let blocks: Vec<u64> = roots
            .iter()
            .map(|r| r["to_lez_block_id"].as_u64().unwrap())
            .collect();
        assert_eq!(blocks, [6, 5, 3, 2], "newest first");
        assert_eq!(hex32(&roots[0]["root"]), tree.set().root());
        let kinds = |r: &Value| -> Vec<(String, u64, bool)> {
            r["batches"][0]["changes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| {
                    (
                        c["kind"].as_str().unwrap().to_string(),
                        c["leaf_index"].as_u64().unwrap(),
                        c["lez_tx_hash"].is_null(),
                    )
                })
                .collect()
        };
        assert_eq!(
            kinds(&roots[0]),
            [("insert".into(), 2, false), ("insert".into(), 1, false)],
            "the late extension puts leaf 1 back"
        );
        assert_eq!(
            kinds(&roots[1]),
            [("remove".into(), 1, true)],
            "an expiry has no tx"
        );
        assert_eq!(kinds(&roots[2]), [("remove".into(), 0, false)]);
        assert_eq!(
            roots[0]["batches"][0]["changes"][1]["lez_tx_hash"],
            hex::encode([3u8; 32]),
            "a re-insert names the leaf's Registered"
        );
        assert_eq!(body["depth"], rln_layouts::MEMBERSHIP_TREE_DEPTH);
        for r in roots {
            assert_eq!(r["batches"][0]["channel_status"], "finalized");
            assert_eq!(r["batches"][0]["from_lez_block_id"], r["to_lez_block_id"]);
        }
        assert_eq!(
            roots[0]["batches"][0]["parent_msg"],
            roots[1]["batches"][0]["msg_id"]
        );
        assert_eq!(roots[3]["batches"][0]["parent_msg"], hex::encode([0u8; 32]));
        assert_eq!(tree.roots_json(2)["roots"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn a_proof_is_served_while_the_leaf_is_in_the_tree_and_folds_to_the_root() {
        let tree = tree();
        let body = tree.merkle_proof_json("1").unwrap();
        assert_eq!(body["in_tree"], true);
        assert_eq!(body["ended"], Value::Null);
        assert_eq!(body["ended_at"], Value::Null);
        assert_eq!(body["status"], "active");
        assert_eq!(body["expires_at_ms"], 120_000);
        assert_eq!(body["grace_period_start_timestamp_ms"], 110_000);
        assert_eq!(body["active_duration_sec"], 30);
        assert_eq!(body["grace_period_duration_sec"], 10);
        assert_eq!(
            hex32(&body["rate_commitment"]),
            registration_leaf(&id(2), 100)
        );
        let proof = &body["proof"];
        assert_eq!(proof["depth"], rln_layouts::MEMBERSHIP_TREE_DEPTH);
        assert_eq!(hex32(&proof["root"]), tree.set().root());
        assert_eq!(proof["to_lez_block_id"], 6);
        assert_eq!(
            hex32(&proof["rate_commitment"]),
            registration_leaf(&id(2), 100)
        );
        let path = proof["path_elements"].as_array().unwrap();
        let bits = proof["identity_path_index"].as_array().unwrap();
        assert_eq!(path.len(), rln_layouts::MEMBERSHIP_TREE_DEPTH);
        let mut node = bytes_le_to_fr(&hex32(&proof["rate_commitment"])).unwrap();
        for (sibling, bit) in path.iter().zip(bits) {
            let sibling = bytes_le_to_fr(&hex32(sibling)).unwrap();
            node = if bit.as_u64() == Some(0) {
                Hasher::<PoseidonHash>::hash_pair(node, sibling)
            } else {
                Hasher::<PoseidonHash>::hash_pair(sibling, node)
            };
        }
        assert_eq!(fr_to_bytes_le(&node), tree.set().root());

        let by_commitment = tree.merkle_proof_json(&hex::encode(id(3))).unwrap();
        assert_eq!(by_commitment["leaf_index"], 2);
        assert_eq!(
            by_commitment["registered"],
            json!({ "lez_block_id": 6, "lez_tx_hash": hex::encode([5u8; 32]) })
        );

        let slashed = tree.merkle_proof_json("0").unwrap();
        assert_eq!(slashed["in_tree"], false);
        assert_eq!(slashed["ended"], "slash");
        assert_eq!(
            slashed["ended_at"],
            json!({ "lez_block_id": 3, "lez_tx_hash": hex::encode([4u8; 32]) })
        );
        assert_eq!(slashed["status"], "active", "status follows the clock only");
        assert_eq!(slashed["proof"], Value::Null);

        assert_eq!(tree.merkle_proof_json("3").unwrap_err().0, 404);
        assert_eq!(tree.merkle_proof_json("zz").unwrap_err().0, 400);
    }

    #[test]
    fn a_membership_moves_through_grace_expiry_and_erase() {
        let mut tree = zone();
        tree.apply_block(2, 2_000, &[at(2, 1, registered(1, 0, 100_000))])
            .unwrap();
        let read = |tree: &ZoneTree| tree.merkle_proof_json("0").unwrap();
        tree.apply_block(3, 89_999, &[]).unwrap();
        assert_eq!(read(&tree)["status"], "active");
        tree.apply_block(4, 90_000, &[]).unwrap();
        assert_eq!(read(&tree)["status"], "grace_period");
        assert_eq!(read(&tree)["in_tree"], true);

        tree.apply_block(5, 100_000, &[]).unwrap();
        let expired = read(&tree);
        assert_eq!(
            (
                &expired["status"],
                &expired["in_tree"],
                &expired["ended"],
                &expired["ended_at"],
                &expired["proof"]
            ),
            (
                &json!("expired"),
                &json!(false),
                &Value::Null,
                &Value::Null,
                &Value::Null
            ),
            "an expiry is no ending and states no block"
        );

        let erase = RlnEvent::Erased(Erased {
            tree_id: TREE,
            id_commitment: id(1),
        });
        tree.apply_block(6, 101_000, &[at(6, 9, erase)]).unwrap();
        let erased = read(&tree);
        assert_eq!(erased["ended"], "erase");
        assert_eq!(
            erased["ended_at"],
            json!({ "lez_block_id": 6, "lez_tx_hash": hex::encode([9u8; 32]) })
        );
        Shapes::of(&[PROOF, REMOVED, EXPIRED, UNBATCHED]).check(&expired, "");
        Shapes::of(&[PROOF, REMOVED, EXPIRED, UNBATCHED]).check(&erased, "");
    }

    #[test]
    fn a_member_is_not_served_before_the_durations_are_known() {
        let mut tree = ZoneTree::new(TREE);
        tree.apply_block(2, 2_000, &[at(2, 1, registered(1, 0, 100_000))])
            .unwrap();
        assert_eq!(tree.merkle_proof_json("0").unwrap_err().0, 503);
        tree.set_durations(DURATIONS);
        assert!(tree.merkle_proof_json("0").is_ok());
    }

    #[test]
    fn blocks_go_forward_only() {
        let mut tree = tree();
        assert!(tree.apply_block(6, 60_000, &[]).is_err());
        let empty = ZoneTree::new(TREE);
        assert_eq!(empty.roots_json(5)["roots"], json!([]));
        assert_eq!(empty.roots_json(5)["head"]["lez_block_id"], 0);
    }

    fn statuses(tree: &ZoneTree) -> Vec<(u64, String)> {
        tree.roots_json(10)["roots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["to_lez_block_id"].as_u64().unwrap(),
                    r["batches"][0]["channel_status"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                )
            })
            .collect()
    }

    #[test]
    fn batches_settle_by_the_blocks_applied_after_them() {
        assert!(Settlement::new(3, 2).is_err());
        let mut tree = zone().with_settlement(Settlement::new(1, 3).unwrap());
        tree.apply_block(2, 2_000, &[at(2, 1, registered(1, 0, u64::MAX))])
            .unwrap();
        tree.apply_block(3, 3_000, &[at(3, 2, registered(2, 1, u64::MAX))])
            .unwrap();
        assert_eq!(
            statuses(&tree),
            [(3, "pending".into()), (2, "adopted".into())]
        );
        let proof = tree.merkle_proof_json("1").unwrap();
        assert_eq!(
            hex32(&proof["proof"]["root"]),
            tree.set().root(),
            "the path is at the newest root, pending or not"
        );
        assert_eq!(proof["newest_published"]["to_lez_block_id"], 3);
        assert_eq!(proof["newest_finalized"], Value::Null);

        tree.apply_block(5, 5_000, &[]).unwrap();
        assert_eq!(
            statuses(&tree),
            [(3, "adopted".into()), (2, "finalized".into())]
        );
        let proof = tree.merkle_proof_json("1").unwrap();
        assert_eq!(proof["newest_finalized"]["to_lez_block_id"], 2);
        let proofs = Shapes::of(&[PROOF, REMOVED, EXPIRED, UNBATCHED]);
        proofs.check(&proof, "");
        Shapes::of(&[ROOTS]).check(&tree.roots_json(5), "");

        let mut now = zone();
        now.apply_block(2, 2_000, &[at(2, 1, registered(1, 0, u64::MAX))])
            .unwrap();
        assert_eq!(statuses(&now), [(2, "finalized".into())], "the default");
    }

    #[test]
    fn a_corrupted_path_keeps_its_shape_and_misses_its_root() {
        let tree = tree();
        let mut body = tree.merkle_proof_json("1").unwrap();
        let before = body.clone();
        assert!(corrupt_proof_path(&mut body));
        let proof = &body["proof"];
        assert_ne!(
            proof["path_elements"][0],
            before["proof"]["path_elements"][0]
        );
        assert_eq!(
            proof["path_elements"].as_array().unwrap()[1..],
            before["proof"]["path_elements"].as_array().unwrap()[1..]
        );
        for key in ["identity_path_index", "rate_commitment", "root"] {
            assert_eq!(proof[key], before["proof"][key]);
        }
        let mut node = bytes_le_to_fr(&hex32(&proof["rate_commitment"])).unwrap();
        let bits = proof["identity_path_index"].as_array().unwrap();
        for (sibling, bit) in proof["path_elements"].as_array().unwrap().iter().zip(bits) {
            let sibling = bytes_le_to_fr(&hex32(sibling)).unwrap();
            node = if bit.as_u64() == Some(0) {
                Hasher::<PoseidonHash>::hash_pair(node, sibling)
            } else {
                Hasher::<PoseidonHash>::hash_pair(sibling, node)
            };
        }
        assert_ne!(fr_to_bytes_le(&node), hex32(&proof["root"]));
        Shapes::of(&[PROOF, REMOVED, EXPIRED, UNBATCHED]).check(&body, "");

        let mut slashed = tree.merkle_proof_json("0").unwrap();
        assert!(!corrupt_proof_path(&mut slashed), "no proof to corrupt");
    }

    // ── contract: the zone's own bodies ─────────────────────────────────

    const ROOTS: &str = include_str!("fixtures/roots.json");
    const PROOF: &str = include_str!("fixtures/merkle_proof.json");
    const REMOVED: &str = include_str!("fixtures/merkle_proof_removed.json");
    const EXPIRED: &str = include_str!("fixtures/merkle_proof_expired.json");
    const UNBATCHED: &str = include_str!("fixtures/merkle_proof_unbatched.json");
    const NOT_FOUND: &str = include_str!("fixtures/not_found.json");

    /// The JSON kinds seen at each path (`[]` for any array element), and
    /// the keys of the objects at each path, over every fixture given.
    #[derive(Default)]
    struct Shapes {
        kinds: BTreeMap<String, BTreeSet<&'static str>>,
        keys: BTreeMap<String, BTreeSet<String>>,
    }

    fn kind(value: &Value) -> &'static str {
        match value {
            Value::Null => "null",
            Value::Bool(_) => "bool",
            Value::Number(n) if n.is_u64() => "uint",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }

    impl Shapes {
        fn of(fixtures: &[&str]) -> Self {
            let mut shapes = Self::default();
            for fixture in fixtures {
                shapes.add(&serde_json::from_str(fixture).unwrap(), "");
            }
            shapes
        }

        fn add(&mut self, value: &Value, path: &str) {
            self.kinds
                .entry(path.to_string())
                .or_default()
                .insert(kind(value));
            match value {
                Value::Object(map) => {
                    let keys = self.keys.entry(path.to_string()).or_default();
                    keys.extend(map.keys().cloned());
                    for (key, v) in map {
                        self.add(v, &format!("{path}.{key}"));
                    }
                }
                Value::Array(items) => {
                    for v in items {
                        self.add(v, &format!("{path}[]"));
                    }
                }
                Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
            }
        }

        /// `value` has, at every path, a kind the zone gives there, and
        /// every object carries exactly the zone's keys.
        fn check(&self, value: &Value, path: &str) {
            let kinds = self
                .kinds
                .get(path)
                .unwrap_or_else(|| panic!("{path}: the zone has no such key"));
            assert!(
                kinds.contains(kind(value)),
                "{path}: {} where the zone gives {kinds:?}",
                kind(value)
            );
            match value {
                Value::Object(map) => {
                    let keys: BTreeSet<String> = map.keys().cloned().collect();
                    assert_eq!(Some(&keys), self.keys.get(path), "{path}: keys");
                    for (key, v) in map {
                        self.check(v, &format!("{path}.{key}"));
                    }
                }
                Value::Array(items) => {
                    for v in items {
                        self.check(v, &format!("{path}[]"));
                    }
                }
                Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
            }
        }
    }

    #[test]
    fn the_bodies_have_the_zones_shapes() {
        let tree = tree();
        let roots = Shapes::of(&[ROOTS]);
        roots.check(&tree.roots_json(5), "");
        roots.check(&ZoneTree::new(TREE).roots_json(5), "");

        let proofs = Shapes::of(&[PROOF, REMOVED, EXPIRED, UNBATCHED]);
        for leaf in ["0", "1", "2"] {
            proofs.check(&tree.merkle_proof_json(leaf).unwrap(), "");
        }
        let not_found = Shapes::of(&[NOT_FOUND]);
        not_found.check(&tree.merkle_proof_json("3").unwrap_err().1, "");
        not_found.check(&tree.merkle_proof_json("zz").unwrap_err().1, "");
    }

    /// What `rln_zone_query`'s parsers require beyond shapes: each batch of
    /// a run carries its root, the head root and every 32-byte value is
    /// 32 bytes.
    #[test]
    fn the_bodies_hold_what_the_zone_query_parsers_require() {
        let tree = tree();
        let body = tree.roots_json(5);
        hex32(&body["head"]["root"]);
        for run in body["roots"].as_array().unwrap() {
            let batches = run["batches"].as_array().unwrap();
            assert!(!batches.is_empty());
            for batch in batches {
                assert_eq!(hex32(&batch["root"]), hex32(&run["root"]));
            }
        }
        let proof = tree.merkle_proof_json("2").unwrap();
        assert_eq!(proof["leaf_index"], 2);
        for element in proof["proof"]["path_elements"].as_array().unwrap() {
            hex32(element);
        }
        assert!(
            proof["proof"]["identity_path_index"]
                .as_array()
                .unwrap()
                .iter()
                .all(|b| b.as_u64().is_some_and(|b| b <= 1))
        );
    }

    #[test]
    fn roots_history_matches_zone_range_window_removal_and_slashed_semantics() {
        let mut t = zone().with_settlement(Settlement::new(1, 2).unwrap());
        // Block 1 (t=1000): register leaf 0, 1, 2
        t.apply_block(
            1,
            1_000,
            &[
                at(1, 1, registered(1, 0, 100_000)),
                at(1, 2, registered(2, 1, 100_000)),
                at(1, 3, registered(3, 2, 100_000)),
            ],
        )
        .unwrap();
        // Block 2 (t=2000): register leaf 3
        t.apply_block(2, 2_000, &[at(2, 4, registered(4, 3, 100_000))])
            .unwrap();
        // Block 3 (t=3000): slash leaf 0
        let secret0 = [0xA1; 32];
        let secret1 = [0xB2; 32];
        t.apply_block(3, 3_000, &[at_slash(3, 5, id(1), secret0)])
            .unwrap();
        // Block 4 (t=4000): register leaf 4
        t.apply_block(4, 4_000, &[at(4, 6, registered(5, 4, 100_000))])
            .unwrap();
        // Block 5 (t=5000): slash leaf 1
        t.apply_block(5, 5_000, &[at_slash(5, 7, id(2), secret1)])
            .unwrap();
        // Block 6 (t=6000): register leaf 5 (pending at head=6 because adopt_after=1)
        t.apply_block(6, 6_000, &[at(6, 8, registered(6, 5, 100_000))])
            .unwrap();

        // 1. Inverted range -> 400.
        assert_eq!(
            t.roots_history_json(5_000, 4_000, None, None)
                .unwrap_err()
                .0,
            400
        );

        // 2. [4200, 4800]: in-range is block 4 ([4000, 5000]); leading stops at removal in block 3
        //    (blocks 1, 2 excluded); block 5 (after to_ms) ignored; block 6 is pending -> excluded.
        //    `slashed` lists leaf 1 (slashed at block 5 > oldest returned block 3).
        let r1 = t.roots_history_json(4_200, 4_800, Some(5), None).unwrap();
        assert_eq!(r1["tree_id"], hex::encode(TREE));
        assert_eq!(r1["depth"], t.set.depth());
        assert_eq!(r1["truncated"], false);
        let b1: Vec<u64> = r1["roots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["to_lez_block_id"].as_u64().unwrap())
            .collect();
        assert_eq!(b1, vec![4, 3]);
        assert_eq!(r1["roots"][0]["has_removal"], false);
        assert_eq!(r1["roots"][0]["channel_status"], "finalized");
        assert!(r1["roots"][0]["l1_slot"].is_null());
        assert_eq!(r1["roots"][1]["has_removal"], true);
        let slashed1 = r1["slashed"].as_array().unwrap();
        assert_eq!(slashed1.len(), 1);
        assert_eq!(slashed1[0]["leaf_index"], 1);
        assert_eq!(slashed1[0]["lez_block_id"], 5);
        assert_eq!(slashed1[0]["identity_secret"], hex::encode(secret1));

        // 3. [4500, 5500]: removal at block 5 is INSIDE [from_ms, to_ms], so blocks 5, 4, 3 are
        //    returned (block 5 is adopted at head=6 because age=1 < finalize_after=2).
        let r2 = t.roots_history_json(4_500, 5_500, Some(5), None).unwrap();
        let b2: Vec<u64> = r2["roots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["to_lez_block_id"].as_u64().unwrap())
            .collect();
        assert_eq!(b2, vec![5, 4, 3]);
        assert_eq!(r2["roots"][0]["channel_status"], "adopted");

        // 4. [3200, 3800]: oldest in-range root (block 3) itself removes a leaf BEFORE from_ms ->
        //    only block 3 is returned.
        let r3 = t.roots_history_json(3_200, 3_800, Some(5), None).unwrap();
        let b3: Vec<u64> = r3["roots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["to_lez_block_id"].as_u64().unwrap())
            .collect();
        assert_eq!(b3, vec![3]);

        // 5. `limit` caps response and sets `truncated: true`.
        let r4 = t
            .roots_history_json(4_500, 5_500, Some(5), Some(2))
            .unwrap();
        assert_eq!(r4["truncated"], true);
        assert_eq!(r4["roots"].as_array().unwrap().len(), 2);
    }

    fn assert_check_roots_in_range_invariants(roots: &[Value], from_ms: u64) {
        assert!(roots.len() <= MAX_HISTORY_ROOTS);
        let zero = hex::encode([0u8; 32]);
        for (i, r) in roots.iter().enumerate() {
            assert_ne!(r["root"].as_str().unwrap(), zero);
            let r_from = r["from_timestamp_ms"].as_u64().unwrap();
            let r_to = r["to_timestamp_ms"].as_u64().unwrap();
            assert!(
                r_from <= r_to,
                "inverted timestamps at {i}: {r_from} > {r_to}"
            );
            let r_root = r["root"].as_str().unwrap();
            let r_block = r["to_lez_block_id"].as_u64().unwrap();
            assert!(
                !roots[..i].iter().any(|o| {
                    o["root"].as_str().unwrap() == r_root
                        && o["to_lez_block_id"].as_u64().unwrap() == r_block
                }),
                "duplicate root at {i}"
            );
            let has_removal = r["has_removal"].as_bool().unwrap();
            assert!(
                !(has_removal && r_from < from_ms && i + 1 < roots.len()),
                "roots listed past index {i} which removes a leaf before from_ms={from_ms}"
            );
        }
    }

    #[test]
    fn roots_history_clock_regression_with_removal_cutoff() {
        let mut t = zone();
        // Block 1 (t=5000): insert leaf 0 -> [5000, 5000]
        t.apply_block(1, 5_000, &[at(1, 1, registered(1, 0, 100_000))])
            .unwrap();
        // Block 2 (t=4500, clock regression): slash leaf 0 -> [4500, 6000], has_removal=true
        t.apply_block(2, 4_500, &[at_slash(2, 2, id(1), [0xC3; 32])])
            .unwrap();
        // Block 3 (t=6000): insert leaf 1 -> [6000, 6000]
        t.apply_block(3, 6_000, &[at(3, 3, registered(2, 1, 100_000))])
            .unwrap();

        let resp = t.roots_history_json(4_900, 5_500, Some(5), None).unwrap();
        let list = resp["roots"].as_array().unwrap();
        assert_check_roots_in_range_invariants(list, 4_900);
        let blocks: Vec<u64> = list
            .iter()
            .map(|r| r["to_lez_block_id"].as_u64().unwrap())
            .collect();
        assert_eq!(blocks, vec![2]);
        assert_eq!(list[0]["has_removal"], true);

        // Non-contiguous overlap case: block 1 (t=5000, insert), block 2 (t=4000, slash,
        // [4000, 4200]), block 3 (t=4200, insert, [4200, 5500]), block 4 (t=5500, insert).
        // Query [4900, 5200] -> contiguous in_range includes block 2, cutoff drops block 1 -> [3,
        // 2].
        let mut t2 = zone();
        t2.apply_block(1, 5_000, &[at(1, 1, registered(1, 0, 100_000))])
            .unwrap();
        t2.apply_block(2, 4_000, &[at_slash(2, 2, id(1), [0xD4; 32])])
            .unwrap();
        t2.apply_block(3, 4_200, &[at(3, 3, registered(2, 1, 100_000))])
            .unwrap();
        t2.apply_block(4, 5_500, &[at(4, 4, registered(3, 2, 100_000))])
            .unwrap();
        let resp2 = t2.roots_history_json(4_900, 5_200, Some(5), None).unwrap();
        let list2 = resp2["roots"].as_array().unwrap();
        assert_check_roots_in_range_invariants(list2, 4_900);
        let blocks2: Vec<u64> = list2
            .iter()
            .map(|r| r["to_lez_block_id"].as_u64().unwrap())
            .collect();
        assert_eq!(blocks2, vec![3, 2]);
    }
}
