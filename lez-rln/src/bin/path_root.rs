//! The root a Merkle path hashes to (`logos_lez_rln::fold::path_root`): an
//! independent check that a path served by the zone or the allocation client
//! folds to its root.
//!
//! ```text
//! path_root [<proof.json> | -]
//! ```
//!
//! Input (a file, or stdin when absent or `-`): one JSON object, the zone's
//! `proof` object as served on `/merkle_proof` or the client's `proof`:
//!
//! ```json
//! {"root": "<64 hex, optional>", "rate_commitment": "<64 hex, the leaf>",
//!  "path_elements": ["<64 hex>", "...20 siblings, leaf level first"],
//!  "identity_path_index": [0, 1, "...20 bits, bit i is bit i of the leaf index"]}
//! ```
//!
//! `leaf_index` (below 2^20) may stand in for `identity_path_index`; with both
//! they must agree. A `depth` (zone v3 states it in every proof) must be 20.
//! Hex is little-endian as the crate stores it, with an optional `0x`. Other
//! keys are ignored.
//!
//! Prints the computed root on stdout: 64 hex, little-endian. If the input has
//! a `root` the path does not hash to, still prints the computed root and
//! exits 1. Exit 2 on bad input.

use std::io::Read;

use logos_lez_rln::{fold::path_root, proof_circuit::CIRCUIT_DEPTH};
use serde_json::{Map, Value};

const USAGE: &str = "usage: path_root [<proof.json> | -]";

fn fail(message: &str) -> ! {
    eprintln!("path_root: {message}");
    std::process::exit(2)
}

fn hex32(value: &Value, what: &str) -> [u8; 32] {
    value
        .as_str()
        .and_then(|raw| hex::decode(raw.trim_start_matches("0x")).ok())
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .unwrap_or_else(|| fail(&format!("{what}: expected 32 bytes in hex")))
}

fn field<'a>(object: &'a Map<String, Value>, key: &str) -> &'a Value {
    object
        .get(key)
        .filter(|value| !value.is_null())
        .unwrap_or_else(|| fail(&format!("{key}: missing")))
}

fn main() {
    let mut input: Option<String> = None;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return;
            }
            _ if input.is_none() => input = Some(arg),
            _ => fail(&format!("unexpected argument {arg}\n{USAGE}")),
        }
    }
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
    let object = match serde_json::from_str(&text) {
        Ok(Value::Object(object)) => object,
        Ok(_) => fail("expected a JSON object"),
        Err(e) => fail(&format!("not JSON: {e}")),
    };

    if let Some(depth) = object.get("depth").filter(|value| !value.is_null())
        && depth.as_u64() != Some(CIRCUIT_DEPTH as u64)
    {
        fail(&format!(
            "depth: the path is of a depth-{depth} tree; this tool folds depth {CIRCUIT_DEPTH}"
        ));
    }
    let leaf = hex32(field(&object, "rate_commitment"), "rate_commitment");
    let path_elements: Vec<[u8; 32]> = field(&object, "path_elements")
        .as_array()
        .unwrap_or_else(|| fail("path_elements: expected an array"))
        .iter()
        .enumerate()
        .map(|(at, element)| hex32(element, &format!("path_elements[{at}]")))
        .collect();

    let bits: Option<Vec<u8>> = object
        .get("identity_path_index")
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_array()
                .unwrap_or_else(|| fail("identity_path_index: expected an array"))
                .iter()
                .enumerate()
                .map(|(at, bit)| match bit.as_u64() {
                    Some(bit @ (0 | 1)) => bit as u8,
                    _ => fail(&format!("identity_path_index[{at}]: expected 0 or 1")),
                })
                .collect()
        });
    let leaf_index: Option<u64> = object
        .get("leaf_index")
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_u64()
                .filter(|&index| index < 1u64 << CIRCUIT_DEPTH)
                .unwrap_or_else(|| {
                    fail(&format!(
                        "leaf_index: expected an unsigned integer below 2^{CIRCUIT_DEPTH}"
                    ))
                })
        });
    let from_index = |index: u64| -> Vec<u8> {
        (0..CIRCUIT_DEPTH)
            .map(|i| ((index >> i) & 1) as u8)
            .collect()
    };
    let bits = match (bits, leaf_index) {
        (Some(bits), Some(index)) => {
            if bits != from_index(index) {
                fail("leaf_index and identity_path_index disagree");
            }
            bits
        }
        (Some(bits), None) => bits,
        (None, Some(index)) => from_index(index),
        (None, None) => fail("give identity_path_index or leaf_index"),
    };
    let given = object
        .get("root")
        .filter(|value| !value.is_null())
        .map(|value| hex32(value, "root"));

    let computed = path_root(&leaf, &path_elements, &bits).unwrap_or_else(|e| fail(&e));
    println!("{}", hex::encode(computed));
    if let Some(given) = given
        && given != computed
    {
        eprintln!(
            "path_root: the path hashes to {}, not to its root {}",
            hex::encode(computed),
            hex::encode(given)
        );
        std::process::exit(1);
    }
}
