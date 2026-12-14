//! Program-Derived Account derivations for the RLN registration program.
//!
//! Every PDA address is `for_public_pda(program, seed)` with the seed from
//! `rln_layouts` (`config_seed`, `membership_seed`): the one definition the
//! guest checks its receivers against and the host uses both to address
//! actors and to admit the ones that do not exist yet.

use nssa::AccountId;
use nssa_core::program::PdaSeed;
pub use rln_layouts::{config_seed, membership_seed};

pub use crate::{
    fr_bytes::{
        FieldElement, FieldElementError, NonZeroFieldElement, validate_commitment,
        validate_field_element,
    },
    spel_seeds::{combine_seeds, derive_pda, label_seed},
};

/// Config account: `seeds = [literal("config"), arg("tree_id")]`.
pub fn derive_config_account(program_id: &AccountId, tree_id: &[u8; 32]) -> AccountId {
    AccountId::for_public_pda(program_id, &PdaSeed::new(config_seed(tree_id)))
}

/// Validated membership PDA seed for a non-zero BN254 `Fr` commitment.
pub fn membership_seed_for(tree_id: &[u8; 32], id_commitment: NonZeroFieldElement) -> [u8; 32] {
    membership_seed(tree_id, id_commitment.as_bytes())
}

/// Validates `id_commitment` as a non-zero BN254 `Fr` element before computing
/// its membership PDA seed.
pub fn try_membership_seed(
    tree_id: &[u8; 32],
    id_commitment: &[u8; 32],
) -> Result<[u8; 32], FieldElementError> {
    let commitment = validate_commitment(id_commitment)?;
    Ok(membership_seed_for(tree_id, commitment))
}

/// Membership account from an already-validated non-zero BN254 `Fr` commitment:
/// `seeds = [literal("membership"), arg("tree_id"), arg("id_commitment")]`.
pub fn derive_membership_account_for(
    program_id: &AccountId,
    tree_id: &[u8; 32],
    id_commitment: NonZeroFieldElement,
) -> AccountId {
    AccountId::for_public_pda(
        program_id,
        &PdaSeed::new(membership_seed_for(tree_id, id_commitment)),
    )
}

/// Validates `id_commitment` as a non-zero BN254 `Fr` element and derives its
/// membership account PDA.
pub fn try_derive_membership_account(
    program_id: &AccountId,
    tree_id: &[u8; 32],
    id_commitment: &[u8; 32],
) -> Result<AccountId, FieldElementError> {
    let commitment = validate_commitment(id_commitment)?;
    Ok(derive_membership_account_for(
        program_id, tree_id, commitment,
    ))
}

/// Membership account: `seeds = [literal("membership"), arg("tree_id"), arg("id_commitment")]`.
///
/// Panics if `id_commitment` is zero or not a canonical BN254 `Fr` element; use
/// [`try_derive_membership_account`] or [`derive_membership_account_for`] for
/// fallible or type-safe derivation.
pub fn derive_membership_account(
    program_id: &AccountId,
    tree_id: &[u8; 32],
    id_commitment: &[u8; 32],
) -> AccountId {
    try_derive_membership_account(program_id, tree_id, id_commitment)
        .unwrap_or_else(|e| panic!("invalid id_commitment for membership PDA: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_program_id() -> AccountId {
        AccountId::new([1u8; 32])
    }

    fn tree_id_a() -> [u8; 32] {
        let mut t = [0u8; 32];
        t[0] = 7;
        t
    }

    #[test]
    fn pda_derivation_is_deterministic() {
        let p = mock_program_id();
        let t = tree_id_a();
        assert_eq!(derive_config_account(&p, &t), derive_config_account(&p, &t));
        assert_eq!(
            derive_membership_account(&p, &t, &[2u8; 32]),
            derive_membership_account(&p, &t, &[2u8; 32]),
        );
    }

    #[test]
    fn different_tree_ids_produce_different_pdas() {
        let p = mock_program_id();
        let mut t2 = tree_id_a();
        t2[1] = 9;
        assert_ne!(
            derive_config_account(&p, &tree_id_a()),
            derive_config_account(&p, &t2)
        );
    }

    #[test]
    fn all_pda_types_are_distinct() {
        let p = mock_program_id();
        let t = tree_id_a();
        let config = derive_config_account(&p, &t);
        let mem = derive_membership_account(&p, &t, &[3u8; 32]);
        assert_ne!(config, mem, "PDA types must be distinct");
    }

    #[test]
    fn membership_pdas_differ_by_commitment() {
        let p = mock_program_id();
        let t = tree_id_a();
        assert_ne!(
            derive_membership_account(&p, &t, &[1u8; 32]),
            derive_membership_account(&p, &t, &[2u8; 32]),
        );
    }

    #[test]
    fn membership_pdas_differ_by_tree() {
        let p = mock_program_id();
        let mut t2 = tree_id_a();
        t2[1] = 9;
        assert_ne!(
            derive_membership_account(&p, &tree_id_a(), &[5u8; 32]),
            derive_membership_account(&p, &t2, &[5u8; 32]),
        );
    }

    #[test]
    fn membership_seed_matches_derive() {
        let p = mock_program_id();
        let t = tree_id_a();
        let id = [4u8; 32];
        let seed = try_membership_seed(&t, &id).expect("valid commitment");
        let from_seed = AccountId::for_public_pda(&p, &PdaSeed::new(seed));
        assert_eq!(from_seed, derive_membership_account(&p, &t, &id));
    }

    #[test]
    fn pda_helpers_reject_zero_and_out_of_field_commitments() {
        let p = mock_program_id();
        let t = tree_id_a();
        let modulus_le: [u8; 32] = [
            0x01, 0x00, 0x00, 0xf0, 0x93, 0xf5, 0xe1, 0x43, 0x91, 0x70, 0xb9, 0x79, 0x48, 0xe8,
            0x33, 0x28, 0x5d, 0x58, 0x81, 0x81, 0xb6, 0x45, 0x50, 0xb8, 0x29, 0xa0, 0x31, 0xe1,
            0x72, 0x4e, 0x64, 0x30,
        ];
        let mut max_valid = modulus_le;
        max_valid[0] = 0x00; // modulus - 1

        assert_eq!(
            try_membership_seed(&t, &[0u8; 32]),
            Err(FieldElementError::Zero)
        );
        assert_eq!(
            try_derive_membership_account(&p, &t, &[0u8; 32]),
            Err(FieldElementError::Zero)
        );
        assert_eq!(
            try_membership_seed(&t, &modulus_le),
            Err(FieldElementError::OutOfField)
        );
        assert_eq!(
            try_derive_membership_account(&p, &t, &modulus_le),
            Err(FieldElementError::OutOfField)
        );
        assert_eq!(
            try_derive_membership_account(&p, &t, &[0xff; 32]),
            Err(FieldElementError::OutOfField)
        );

        let valid = validate_commitment(&max_valid).expect("modulus - 1 is valid");
        assert_eq!(
            try_derive_membership_account(&p, &t, &max_valid).unwrap(),
            derive_membership_account_for(&p, &t, valid)
        );
    }

    #[test]
    #[should_panic(expected = "invalid id_commitment")]
    fn derive_membership_account_panics_on_zero_commitment() {
        let _ = derive_membership_account(&mock_program_id(), &tree_id_a(), &[0u8; 32]);
    }

    #[test]
    #[should_panic(expected = "invalid id_commitment")]
    fn derive_membership_account_panics_on_out_of_field_commitment() {
        let _ = derive_membership_account(&mock_program_id(), &tree_id_a(), &[0xff; 32]);
    }
}
