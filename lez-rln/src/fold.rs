//! The membership tree's root folded from the memberships alone, level by
//! level. Nothing here reads events or uses [`crate::zone::MembershipSet`], so
//! `fold_root` and `tests/local_sequencer.rs` check the zone and the reader
//! against a fold that shares only the hash and the field encoding with them.

use std::collections::{BTreeMap, btree_map::Entry};

use rln::prelude::{Hasher, PoseidonHash};
use rln_layouts::{LEAF_CAPACITY, is_expired, secs_to_millis};

use crate::{
    fr_bytes::{bytes_le_to_fr, fr_to_bytes_le},
    proof_circuit::{CIRCUIT_DEPTH, zero_ladder},
    rln::client::registration_leaf,
};

/// One registration, with the fields of its `MembershipState`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    pub leaf_index: u64,
    /// Little-endian, as the state holds it.
    pub id_commitment: [u8; 32],
    pub rate_limit: u64,
    pub grace_period_start_timestamp_ms: u64,
    pub grace_period_duration_sec: u32,
    /// Slashed or erased.
    pub removed: bool,
}

/// The leaves in the tree at chain time `now_ms`, keyed by leaf index: every
/// membership not removed and not expired (`rln_layouts::is_expired`), as
/// `poseidon(id_commitment, rate_limit)`.
///
/// # Errors
/// A leaf index outside the tree, a leaf index given twice, or an
/// `id_commitment` that is not a field element.
pub fn live_leaves(
    memberships: &[Membership],
    now_ms: u64,
) -> Result<BTreeMap<u64, [u8; 32]>, String> {
    let mut leaves = BTreeMap::new();
    let mut seen = BTreeMap::new();
    for m in memberships {
        if m.leaf_index >= LEAF_CAPACITY {
            return Err(format!(
                "leaf index {} is outside the tree ({LEAF_CAPACITY} leaves)",
                m.leaf_index
            ));
        }
        if bytes_le_to_fr(&m.id_commitment).is_none() {
            return Err(format!(
                "leaf {}: id_commitment {} is not a field element",
                m.leaf_index,
                hex::encode(m.id_commitment)
            ));
        }
        match seen.entry(m.leaf_index) {
            Entry::Occupied(_) => return Err(format!("leaf index {} given twice", m.leaf_index)),
            Entry::Vacant(slot) => {
                slot.insert(());
            }
        }
        if !m.removed && !expired(m, now_ms) {
            leaves.insert(
                m.leaf_index,
                registration_leaf(&m.id_commitment, m.rate_limit),
            );
        }
    }
    Ok(leaves)
}

/// Whether `m`'s grace period has ended at chain time `now_ms`.
pub fn expired(m: &Membership, now_ms: u64) -> bool {
    is_expired(
        m.grace_period_start_timestamp_ms,
        secs_to_millis(m.grace_period_duration_sec),
        now_ms,
    )
}

/// The root of a depth-`CIRCUIT_DEPTH` tree holding `leaves` (index, leaf
/// little-endian) and zeros everywhere else, little-endian.
///
/// # Panics
/// If a leaf is not a field element.
pub fn root<'a>(leaves: impl IntoIterator<Item = (&'a u64, &'a [u8; 32])>) -> [u8; 32] {
    let mut level: BTreeMap<u64, _> = leaves
        .into_iter()
        .map(|(index, leaf)| {
            (
                *index,
                bytes_le_to_fr(leaf).expect("a leaf is a field element"),
            )
        })
        .collect();
    for zero in &zero_ladder()[..CIRCUIT_DEPTH] {
        let mut up = BTreeMap::new();
        for (&index, &node) in &level {
            let sibling = level.get(&(index ^ 1)).copied().unwrap_or(*zero);
            let (left, right) = if index % 2 == 0 {
                (node, sibling)
            } else {
                (sibling, node)
            };
            up.insert(index / 2, Hasher::<PoseidonHash>::hash_pair(left, right));
        }
        level = up;
    }
    fr_to_bytes_le(
        &level
            .get(&0)
            .copied()
            .unwrap_or(zero_ladder()[CIRCUIT_DEPTH]),
    )
}

/// The root a Merkle path hashes to: `leaf` hashed upward through
/// `path_elements` (siblings, leaf level first, little-endian). A bit of 0 at
/// a level puts the current node on the left, a bit of 1 on the right.
///
/// # Errors
/// `path_elements` or `path_bits` not `CIRCUIT_DEPTH` long, a bit that is not
/// 0 or 1, or a leaf or element that is not a field element.
pub fn path_root(
    leaf: &[u8; 32],
    path_elements: &[[u8; 32]],
    path_bits: &[u8],
) -> Result<[u8; 32], String> {
    if path_elements.len() != CIRCUIT_DEPTH {
        return Err(format!(
            "expected {CIRCUIT_DEPTH} path elements, got {}",
            path_elements.len()
        ));
    }
    if path_bits.len() != CIRCUIT_DEPTH {
        return Err(format!(
            "expected {CIRCUIT_DEPTH} path bits, got {}",
            path_bits.len()
        ));
    }
    let mut node = bytes_le_to_fr(leaf).ok_or("the leaf is not a field element")?;
    for (level, (sibling, &bit)) in path_elements.iter().zip(path_bits).enumerate() {
        let sibling = bytes_le_to_fr(sibling)
            .ok_or_else(|| format!("path element {level} is not a field element"))?;
        node = match bit {
            0 => Hasher::<PoseidonHash>::hash_pair(node, sibling),
            1 => Hasher::<PoseidonHash>::hash_pair(sibling, node),
            _ => return Err(format!("path bit {level} is {bit}, expected 0 or 1")),
        };
    }
    Ok(fr_to_bytes_le(&node))
}

#[cfg(test)]
mod tests {
    use rln::prelude::Fr;

    use super::*;
    use crate::zone::{MembershipSet, Registered, RlnEvent, Slashed};

    fn registered_set(n: u64) -> MembershipSet {
        let events: Vec<RlnEvent> = (0..n)
            .map(|i| {
                RlnEvent::Registered(Registered {
                    tree_id: [9; 32],
                    id_commitment: fr_to_bytes_le(&Fr::from(i + 1)),
                    rate_limit: 100,
                    expiry_timestamp_ms: 15_000,
                    leaf_index: i,
                })
            })
            .collect();
        MembershipSet::from_events(CIRCUIT_DEPTH, &events).unwrap()
    }

    #[test]
    fn a_proof_hashes_to_the_root_of_the_fold() {
        let set = registered_set(5);
        let leaves: BTreeMap<u64, [u8; 32]> = (0..5).map(|i| (i, set.proof(i).leaf)).collect();
        let folded = root(&leaves);
        for leaf_index in [0, 1, 4] {
            let proof = set.proof(leaf_index);
            assert_eq!(
                path_root(&proof.leaf, &proof.path_elements, &proof.path_indices).unwrap(),
                folded,
                "leaf {leaf_index}"
            );
            assert_eq!(folded, set.root());
        }
    }

    #[test]
    fn a_corrupted_path_hashes_elsewhere() {
        let set = registered_set(3);
        let proof = set.proof(2);
        let mut body = serde_json::json!({ "proof": {
            "root": hex::encode(proof.root),
            "rate_commitment": hex::encode(proof.leaf),
            "path_elements": proof.path_elements.iter().map(hex::encode).collect::<Vec<_>>(),
            "identity_path_index": proof.path_indices,
        }});
        assert!(crate::zone::stub::corrupt_proof_path(&mut body));
        let elements: Vec<[u8; 32]> = body["proof"]["path_elements"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                hex::decode(e.as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap()
            })
            .collect();
        let computed = path_root(&proof.leaf, &elements, &proof.path_indices).unwrap();
        assert_ne!(computed, proof.root);
    }

    #[test]
    fn a_path_of_the_wrong_shape_is_refused() {
        let set = registered_set(2);
        let p = set.proof(1);
        let short = &p.path_elements[1..];
        assert!(path_root(&p.leaf, short, &p.path_indices).is_err());
        assert!(path_root(&p.leaf, &p.path_elements, &p.path_indices[1..]).is_err());
        let mut bits = p.path_indices.clone();
        bits[3] = 2;
        assert!(path_root(&p.leaf, &p.path_elements, &bits).is_err());
        let mut elements = p.path_elements.clone();
        elements[0] = [0xff; 32];
        assert!(path_root(&p.leaf, &elements, &p.path_indices).is_err());
        assert!(path_root(&[0xff; 32], &p.path_elements, &p.path_indices).is_err());
    }

    fn membership(leaf_index: u64, seed: u64) -> Membership {
        Membership {
            leaf_index,
            id_commitment: fr_to_bytes_le(&Fr::from(seed)),
            rate_limit: 100,
            grace_period_start_timestamp_ms: 10_000,
            grace_period_duration_sec: 5,
            removed: false,
        }
    }

    #[test]
    fn an_empty_tree_is_the_top_of_the_zero_ladder() {
        assert_eq!(
            root(&BTreeMap::new()),
            fr_to_bytes_le(&zero_ladder()[CIRCUIT_DEPTH])
        );
    }

    #[test]
    fn a_membership_leaves_the_tree_when_its_grace_period_ends() {
        let m = [membership(0, 7)];
        assert_eq!(live_leaves(&m, 14_999).unwrap().len(), 1);
        assert!(live_leaves(&m, 15_000).unwrap().is_empty());
    }

    #[test]
    fn a_removed_membership_holds_no_leaf() {
        let mut m = membership(3, 7);
        m.removed = true;
        assert!(live_leaves(&[m], 0).unwrap().is_empty());
    }

    #[test]
    fn bad_input_is_refused() {
        assert!(live_leaves(&[membership(LEAF_CAPACITY, 1)], 0).is_err());
        assert!(live_leaves(&[membership(4, 1), membership(4, 2)], 0).is_err());
        let mut m = membership(0, 1);
        m.id_commitment = [0xff; 32];
        assert!(live_leaves(&[m], 0).is_err());
    }

    #[test]
    fn the_fold_agrees_with_the_reader() {
        let ids: Vec<[u8; 32]> = (1..=5u64).map(|s| fr_to_bytes_le(&Fr::from(s))).collect();
        let events: Vec<RlnEvent> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| {
                RlnEvent::Registered(Registered {
                    tree_id: [9; 32],
                    id_commitment: *id,
                    rate_limit: 100,
                    expiry_timestamp_ms: 15_000,
                    leaf_index: i as u64,
                })
            })
            .collect();
        let mut set = MembershipSet::from_events(CIRCUIT_DEPTH, &events).unwrap();
        let mut memberships: Vec<Membership> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| Membership {
                id_commitment: *id,
                ..membership(i as u64, 0)
            })
            .collect();
        assert_eq!(root(&live_leaves(&memberships, 0).unwrap()), set.root());

        set.apply(&RlnEvent::Slashed(Slashed {
            tree_id: [9; 32],
            id_commitment: ids[1],
        }))
        .unwrap();
        memberships[1].removed = true;
        assert_eq!(root(&live_leaves(&memberships, 0).unwrap()), set.root());

        set.expire(15_000);
        assert_eq!(
            root(&live_leaves(&memberships, 15_000).unwrap()),
            set.root()
        );
    }
}
