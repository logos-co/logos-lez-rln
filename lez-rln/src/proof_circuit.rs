//! The RLN circuit this repo proves against.
//!
//! The membership tree lives with its readers, rebuilt from the registration
//! program's events (`crate::zone`), at [`rln_layouts::MEMBERSHIP_TREE_DEPTH`].
//! That is the depth of the circuit zerokit embeds, so a proof's path and
//! root are the tree's own, with no lifting to another shape.

use std::sync::LazyLock;

use rln::prelude::{
    ArkGroth16Backend, DEFAULT_TREE_DEPTH, Fr, Hasher, PoseidonHash, RLN, RLNBuilder, Stateless,
};

/// The depth of the circuit we prove against: zerokit's embedded
/// single-message-id circuit.
pub const CIRCUIT_DEPTH: usize = DEFAULT_TREE_DEPTH;

const _: () = assert!(
    rln_layouts::MEMBERSHIP_TREE_DEPTH == CIRCUIT_DEPTH,
    "readers build the membership tree at the depth of the circuit that proves membership in it"
);

/// `zero_ladder()[h]` is the root of an all-empty subtree of height `h`, so
/// index 0 is the zero leaf itself.
pub fn zero_ladder() -> &'static [Fr] {
    static LADDER: LazyLock<Vec<Fr>> = LazyLock::new(|| {
        let mut ladder = vec![Fr::from(0u64)];
        for height in 1..=CIRCUIT_DEPTH {
            let below = ladder[height - 1];
            ladder.push(Hasher::<PoseidonHash>::hash_pair(below, below));
        }
        ladder
    });
    &LADDER
}

/// The stateless engine over zerokit's embedded circuit, built once.
pub fn engine() -> &'static RLN<Stateless, ArkGroth16Backend<PoseidonHash>> {
    static ENGINE: LazyLock<RLN<Stateless, ArkGroth16Backend<PoseidonHash>>> =
        LazyLock::new(|| RLNBuilder::stateless().build());
    &ENGINE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ladder_folds_empty_subtrees() {
        let ladder = zero_ladder();
        assert_eq!(ladder.len(), CIRCUIT_DEPTH + 1);
        assert_eq!(ladder[0], Fr::from(0u64));
        for height in 1..=CIRCUIT_DEPTH {
            assert_eq!(
                ladder[height],
                Hasher::<PoseidonHash>::hash_pair(ladder[height - 1], ladder[height - 1])
            );
        }
    }
}
