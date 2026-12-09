//! Erase an expired membership (`Erase`), wait for its state to be cleared,
//! and print what it held.
//!
//! ```text
//! erase_member --id-commitment <64 hex>
//! ```
//!
//! The id commitment is little-endian hex as the crate stores it, with an
//! optional `0x`: `register_member`'s `ID_COMMITMENT`. The program accepts an
//! Erase only once the membership has expired (`now_ms >= expiry`, the end of
//! the grace period), clears the membership and returns its rate limit to the
//! pool. Readers remove the leaf at expiry. Only the membership's holder, the
//! account that paid for its registration, may erase it: the holder signs the
//! transaction and pays only the fee.
//!
//! Environment, as for `register_member`:
//! - `LEE_WALLET_HOME_DIR`: `wallet_config.json` names the sequencer, the storage holds the
//!   holder's key; `LEE_WALLET_PASSWORD` if it is sealed;
//! - `LEZ_RLN_TREE_ID_HEX`, or `LEZ_RLN_REGISTRY_OWNER` (and `LEZ_RLN_TREE_LABEL`): the registry;
//! - `LEZ_RLN_REGISTRATION_PROGRAM_ID`, else the `~/.logos-lez-rln/programs_<tree>.json` that
//!   `run_setup` writes;
//! - `LEZ_RLN_PAYER`: the membership's holder, funded, whose key the wallet holds;
//! - `LEZ_RLN_ACCOUNT_WAIT_ATTEMPTS`: 500 ms polls for the effect (default 360);
//!   `LEZ_RLN_GAS_LIMIT`: the declared gas (default 10M).
//!
//! On success prints `CONFIG_ACCOUNT`, `TX_HASH`, the erased membership's
//! `LEAF_INDEX` and `RATE_LIMIT`, and `MEMBERSHIP=removed`, one `KEY=value` per
//! line. Exit 1 when there is no such membership, `LEZ_RLN_PAYER` is not its
//! holder (nothing is sent), or the transaction reverts (fee charged, no
//! effect), is not in a block in time, or leaves the membership in place;
//! exit 2 on bad arguments or environment.

use logos_lez_rln::{
    fr_bytes::field_bytes_from_hex,
    rln::{
        client::{
            TxOutcome, await_outcome, erase_membership, init_wallet, read_chain_time_ms,
            read_membership, resolve_payer, tree_id_from_env, wait_account_attempts,
        },
        derive_config_account, program_ids_or_exit,
    },
};
use nssa::AccountId;

const USAGE: &str = "usage: erase_member --id-commitment <64 hex>";

fn usage_error(message: &str) -> ! {
    eprintln!("erase_member: {message}\n{USAGE}");
    std::process::exit(2)
}

fn fail(message: &str) -> ! {
    eprintln!("erase_member: {message}");
    std::process::exit(1)
}

fn parse_args() -> [u8; 32] {
    let mut id_commitment = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            "--id-commitment" => {
                let raw = args
                    .next()
                    .unwrap_or_else(|| usage_error("--id-commitment needs a value"));
                id_commitment = Some(
                    field_bytes_from_hex(&raw)
                        .unwrap_or_else(|e| usage_error(&format!("--id-commitment: {e}"))),
                );
            }
            _ => usage_error(&format!("unexpected argument {arg}")),
        }
    }
    id_commitment.unwrap_or_else(|| usage_error("--id-commitment is required"))
}

#[tokio::main]
async fn main() {
    let id_commitment = parse_args();

    let tree_id = tree_id_from_env();
    let programs = program_ids_or_exit(&tree_id);
    let payer = resolve_payer();
    let mut wallet_core = init_wallet().await;
    let config_account_id = derive_config_account(&programs.registration, &tree_id);

    let before = read_membership(&wallet_core, &programs, &tree_id, &id_commitment)
        .await
        .unwrap_or_else(|| {
            fail(&format!(
                "no membership for id commitment {} in tree {}",
                hex::encode(id_commitment),
                hex::encode(tree_id)
            ))
        });
    let holder = AccountId::new(before.holder);
    if holder != payer {
        fail(&format!(
            "the membership's holder is {holder}, and only the holder may erase it; \
             LEZ_RLN_PAYER names {payer}"
        ));
    }

    let hash = erase_membership(
        &mut wallet_core,
        &programs,
        &tree_id,
        &id_commitment,
        &payer,
    )
    .await;
    eprintln!("erase_member: sent tx {hash}");

    let outcome = await_outcome(&wallet_core, hash, async || {
        read_membership(&wallet_core, &programs, &tree_id, &id_commitment)
            .await
            .is_none()
            .then_some(())
    })
    .await;
    match outcome {
        Ok(()) => {}
        Err(TxOutcome::Reverted(block)) => {
            let claim_ms = read_chain_time_ms(&wallet_core).await;
            fail(&format!(
                "tx {hash} reverted in block {block} (fee charged, no effect). The membership \
                 expires at {} ms; a message sent now claims now_ms {claim_ms}. The \
                 sequencer's log names the reason.",
                before.expiry_timestamp_ms()
            ))
        }
        Err(TxOutcome::Included(block)) => fail(&format!(
            "tx {hash} is in block {block} but the membership is still there"
        )),
        Err(TxOutcome::Pending) => fail(&format!(
            "tx {hash} was accepted but after {} s is not in a block; it may still land",
            wait_account_attempts() / 2
        )),
    }

    println!("CONFIG_ACCOUNT={config_account_id}");
    println!("TX_HASH={hash}");
    println!("LEAF_INDEX={}", before.leaf_index);
    println!("RATE_LIMIT={}", before.rate_limit);
    println!("MEMBERSHIP=removed");
}
