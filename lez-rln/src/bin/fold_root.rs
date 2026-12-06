//! The membership tree's root, folded from memberships read off the chain
//! (`logos_lez_rln::fold`): no events, no zone, no indexer.
//!
//! ```text
//! fold_root --now-ms <head block timestamp> [--json] [<memberships.json> | -]
//! ```
//!
//! Input (a file, or stdin when absent or `-`): a JSON array, one object per
//! registration of the registry, with its `MembershipState` fields:
//!
//! ```json
//! [{"leaf_index": 0, "id_commitment": "<64 hex, little-endian as stored>", "rate_limit": 100,
//!   "grace_period_start_timestamp_ms": 1801000000000, "grace_period_duration_sec": 604800,
//!   "removed": false}]
//! ```
//!
//! `removed` (default false) marks a slashed or erased registration; leaving
//! it out of the array folds the same root. A membership is expired, and its
//! leaf out of the tree, from `grace_period_start_timestamp_ms +
//! grace_period_duration_sec` on (`rln_layouts::is_expired`), so `--now-ms`
//! is the timestamp of the block the compared root was read at.
//!
//! Prints the root on stdout: 64 hex, little-endian, as the zone's JSON
//! carries it. With `--json`, `{"root": <hex>, "expired": [<leaf index>...]}`
//! instead: the memberships not removed whose grace period has ended at
//! `--now-ms`, in input order. Exit 2 on bad input.

use std::io::Read;

use logos_lez_rln::fold::{Membership, expired, live_leaves, root};
use serde_json::{Value, json};

const USAGE: &str = "usage: fold_root --now-ms <ms> [--json] [<memberships.json> | -]";

fn fail(message: &str) -> ! {
    eprintln!("fold_root: {message}");
    std::process::exit(2)
}

fn uint(entry: &Value, key: &str, at: usize) -> u64 {
    entry
        .get(key)
        .and_then(Value::as_u64)
        .unwrap_or_else(|| fail(&format!("[{at}].{key}: expected an unsigned integer")))
}

fn membership(entry: &Value, at: usize) -> Membership {
    let raw = entry
        .get("id_commitment")
        .and_then(Value::as_str)
        .unwrap_or_else(|| fail(&format!("[{at}].id_commitment: expected a hex string")));
    let id_commitment = hex::decode(raw.trim_start_matches("0x"))
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .unwrap_or_else(|| fail(&format!("[{at}].id_commitment: expected 32 bytes in hex")));
    let grace_period_duration_sec = u32::try_from(uint(entry, "grace_period_duration_sec", at))
        .unwrap_or_else(|_| fail(&format!("[{at}].grace_period_duration_sec: exceeds u32")));
    let removed = match entry.get("removed") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(removed)) => *removed,
        Some(_) => fail(&format!("[{at}].removed: expected a boolean")),
    };
    Membership {
        leaf_index: uint(entry, "leaf_index", at),
        id_commitment,
        rate_limit: uint(entry, "rate_limit", at),
        grace_period_start_timestamp_ms: uint(entry, "grace_period_start_timestamp_ms", at),
        grace_period_duration_sec,
        removed,
    }
}

fn main() {
    let mut now_ms: Option<u64> = None;
    let mut input: Option<String> = None;
    let mut as_json = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return;
            }
            "--json" => as_json = true,
            "--now-ms" => {
                let raw = args
                    .next()
                    .unwrap_or_else(|| fail(&format!("--now-ms takes a value\n{USAGE}")));
                now_ms = Some(
                    raw.parse()
                        .unwrap_or_else(|e| fail(&format!("--now-ms: {e}"))),
                );
            }
            _ if input.is_none() => input = Some(arg),
            _ => fail(&format!("unexpected argument {arg}\n{USAGE}")),
        }
    }
    let now_ms = now_ms.unwrap_or_else(|| fail(&format!("give --now-ms\n{USAGE}")));

    let text = match input.as_deref() {
        None | Some("-") => {
            let mut text = String::new();
            std::io::stdin()
                .read_to_string(&mut text)
                .unwrap_or_else(|e| fail(&format!("stdin: {e}")));
            text
        }
        Some(path) => {
            std::fs::read_to_string(path).unwrap_or_else(|e| fail(&format!("{path}: {e}")))
        }
    };
    let entries: Vec<Value> = match serde_json::from_str(&text) {
        Ok(Value::Array(entries)) => entries,
        Ok(_) => fail("expected a JSON array of memberships"),
        Err(e) => fail(&format!("not JSON: {e}")),
    };
    let memberships: Vec<Membership> = entries
        .iter()
        .enumerate()
        .map(|(at, entry)| membership(entry, at))
        .collect();
    let leaves = live_leaves(&memberships, now_ms).unwrap_or_else(|e| fail(&e));
    let folded = hex::encode(root(&leaves));
    if as_json {
        let gone: Vec<u64> = memberships
            .iter()
            .filter(|m| !m.removed && expired(m, now_ms))
            .map(|m| m.leaf_index)
            .collect();
        println!("{}", json!({ "root": folded, "expired": gone }));
    } else {
        println!("{folded}");
    }
}
