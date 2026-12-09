//! Renew a membership inside its grace period (`Extend`), wait for the
//! renewal to land, and print the membership's new dates.
//!
//! ```text
//! extend_member --id-commitment <64 hex>
//! ```
//!
//! The id commitment is little-endian hex as the crate stores it, with an
//! optional `0x`: `register_member`'s `ID_COMMITMENT`. The program accepts an
//! Extend only inside the grace period (`grace_period_start <= now_ms <
//! expiry`) and moves the grace period start out by one grace period plus one
//! active period. Only the membership's holder, the account that paid for its
//! registration, may renew it. Renewal costs what registering the membership's
//! rate limit costs: the holder signs and pays that and the fee.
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
//! On success prints `CONFIG_ACCOUNT`, `TX_HASH`, `LEAF_INDEX`, the new
//! `GRACE_PERIOD_START_TIMESTAMP_MS` and `EXPIRY_TIMESTAMP_MS`, and
//! `PREVIOUS_EXPIRY_TIMESTAMP_MS`, one `KEY=value` per line. Exit 1 when there
//! is no such membership, `LEZ_RLN_PAYER` is not its holder (nothing is sent),
//! or the transaction reverts (fee charged, no effect), is not in a block in
//! time, or moves the dates otherwise; exit 2 on bad arguments or environment.

use logos_lez_rln::{
    fr_bytes::field_bytes_from_hex,
    rln::{
        client::{
            TxOutcome, await_outcome, extend_membership, init_wallet, read_chain_time_ms,
            read_membership, resolve_payer, tree_id_from_env, wait_account_attempts,
        },
        derive_config_account, program_ids_or_exit,
    },
};
use nssa::AccountId;
use rln_layouts::secs_to_millis;

const USAGE: &str = "usage: extend_member --id-commitment <64 hex>";

fn usage_error(message: &str) -> ! {
    eprintln!("extend_member: {message}\n{USAGE}");
    std::process::exit(2)
}

fn fail(message: &str) -> ! {
    eprintln!("extend_member: {message}");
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
            "the membership's holder is {holder}, and only the holder may renew it; \
             LEZ_RLN_PAYER names {payer}"
        ));
    }
    let renewed_start = before
        .grace_period_start_timestamp_ms
        .saturating_add(secs_to_millis(before.grace_period_duration_sec))
        .saturating_add(secs_to_millis(before.active_duration_sec));

    let hash = extend_membership(
        &mut wallet_core,
        &programs,
        &tree_id,
        &id_commitment,
        &payer,
    )
    .await;
    eprintln!("extend_member: sent tx {hash}");

    let outcome = await_outcome(&wallet_core, hash, async || {
        read_membership(&wallet_core, &programs, &tree_id, &id_commitment)
            .await
            .filter(|membership| {
                membership.grace_period_start_timestamp_ms != before.grace_period_start_timestamp_ms
            })
    })
    .await;
    let after = match outcome {
        Ok(after) => after,
        Err(TxOutcome::Reverted(block)) => {
            let claim_ms = read_chain_time_ms(&wallet_core).await;
            fail(&format!(
                "tx {hash} reverted in block {block} (fee charged, no effect). The grace \
                 period is [{}, {}) ms; a message sent now claims now_ms {claim_ms}. The \
                 sequencer's log names the reason.",
                before.grace_period_start_timestamp_ms,
                before.expiry_timestamp_ms()
            ))
        }
        Err(TxOutcome::Included(block)) => fail(&format!(
            "tx {hash} is in block {block} but the grace period start did not move from {}",
            before.grace_period_start_timestamp_ms
        )),
        Err(TxOutcome::Pending) => fail(&format!(
            "tx {hash} was accepted but after {} s is not in a block; it may still land",
            wait_account_attempts() / 2
        )),
    };
    if after.grace_period_start_timestamp_ms != renewed_start {
        fail(&format!(
            "tx {hash} moved the grace period start from {} to {}, not to {renewed_start}",
            before.grace_period_start_timestamp_ms, after.grace_period_start_timestamp_ms
        ));
    }

    println!("CONFIG_ACCOUNT={config_account_id}");
    println!("TX_HASH={hash}");
    println!("LEAF_INDEX={}", after.leaf_index);
    println!(
        "GRACE_PERIOD_START_TIMESTAMP_MS={}",
        after.grace_period_start_timestamp_ms
    );
    println!("EXPIRY_TIMESTAMP_MS={}", after.expiry_timestamp_ms());
    println!(
        "PREVIOUS_EXPIRY_TIMESTAMP_MS={}",
        before.expiry_timestamp_ms()
    );
}
