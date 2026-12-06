//! Slash a membership by revealing its identity secret (`Slash`), wait for
//! its state to be cleared, and print what it held.
//!
//! ```text
//! slash_member --id-commitment <64 hex> --identity-secret <64 hex | ->
//! ```
//!
//! `--identity-secret -` reads the secret from the first line of stdin, which
//! keeps it out of the process table. Both values are little-endian hex as the
//! crate stores them, with an optional `0x`: `register_member`'s `ID_COMMITMENT` and
//! `IDENTITY_SECRET_HASH` (that is the identity secret, whose Poseidon hash is
//! the id commitment). The program accepts a Slash at any time when
//! `id_commitment == Poseidon(identity_secret)`, clears the membership and
//! returns its rate limit to the pool. Readers remove the leaf on the
//! `Slashed` event. Any funded account may slash; the payer pays only the fee.
//!
//! Environment, as for `register_member`:
//! - `LEE_WALLET_HOME_DIR`: `wallet_config.json` names the sequencer, the storage holds the payer's
//!   key; `LEE_WALLET_PASSWORD` if it is sealed;
//! - `LEZ_RLN_TREE_ID_HEX`, or `LEZ_RLN_REGISTRY_OWNER` (and `LEZ_RLN_TREE_LABEL`): the registry;
//! - `LEZ_RLN_REGISTRATION_PROGRAM_ID`, else the `~/.logos-lez-rln/programs_<tree>.json` that
//!   `run_setup` writes;
//! - `LEZ_RLN_PAYER`: a funded account whose key the wallet holds;
//! - `LEZ_RLN_ACCOUNT_WAIT_ATTEMPTS`: 500 ms polls for the effect (default 360);
//!   `LEZ_RLN_GAS_LIMIT`: the declared gas (default 10M).
//!
//! On success prints `CONFIG_ACCOUNT`, `TX_HASH`, the slashed membership's
//! `LEAF_INDEX` and `RATE_LIMIT`, and `MEMBERSHIP=removed`, one `KEY=value` per
//! line. Exit 1 when there is no such membership, or the transaction reverts
//! (fee charged, no effect), is not in a block in time, or leaves the
//! membership in place; exit 2 on bad arguments or environment.

use logos_lez_rln::{
    fr_bytes::field_bytes_from_hex,
    rln::{
        client::{
            TxOutcome, await_outcome, init_wallet, read_membership, resolve_payer,
            slash_membership, tree_id_from_env, wait_account_attempts,
        },
        derive_config_account, program_ids_or_exit,
    },
};

const USAGE: &str = "usage: slash_member --id-commitment <64 hex> --identity-secret <64 hex | ->";

fn usage_error(message: &str) -> ! {
    eprintln!("slash_member: {message}\n{USAGE}");
    std::process::exit(2)
}

fn fail(message: &str) -> ! {
    eprintln!("slash_member: {message}");
    std::process::exit(1)
}

/// The first line of stdin, trimmed.
fn stdin_line() -> String {
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .unwrap_or_else(|e| usage_error(&format!("--identity-secret -: stdin: {e}")));
    line.trim().to_owned()
}

/// `(id_commitment, identity_secret)`.
fn parse_args() -> ([u8; 32], [u8; 32]) {
    let mut id_commitment = None;
    let mut identity_secret = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let (slot, from_stdin) = match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            "--id-commitment" => (&mut id_commitment, false),
            "--identity-secret" => (&mut identity_secret, true),
            _ => usage_error(&format!("unexpected argument {arg}")),
        };
        let mut raw = args
            .next()
            .unwrap_or_else(|| usage_error(&format!("{arg} needs a value")));
        if from_stdin && raw == "-" {
            raw = stdin_line();
        }
        *slot = Some(
            field_bytes_from_hex(&raw).unwrap_or_else(|e| usage_error(&format!("{arg}: {e}"))),
        );
    }
    (
        id_commitment.unwrap_or_else(|| usage_error("--id-commitment is required")),
        identity_secret.unwrap_or_else(|| usage_error("--identity-secret is required")),
    )
}

#[tokio::main]
async fn main() {
    let (id_commitment, identity_secret) = parse_args();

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

    let hash = slash_membership(
        &mut wallet_core,
        &programs,
        &tree_id,
        &identity_secret,
        &id_commitment,
        &payer,
    )
    .await;
    eprintln!("slash_member: sent tx {hash}");

    let outcome = await_outcome(&wallet_core, hash, async || {
        read_membership(&wallet_core, &programs, &tree_id, &id_commitment)
            .await
            .is_none()
            .then_some(())
    })
    .await;
    match outcome {
        Ok(()) => {}
        Err(TxOutcome::Reverted(block)) => fail(&format!(
            "tx {hash} reverted in block {block} (fee charged, no effect). The program \
             refuses an identity secret whose Poseidon hash is not the id commitment; the \
             sequencer's log names the reason."
        )),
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
