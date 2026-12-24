//! A local stand-in for the RLN zone: part of its HTTP API, served from a LEZ
//! chain's registration program without Bedrock.
//!
//! ```text
//! zone_stub --port <port> [--tree-id <64 hex>]... [--program <account id>]
//!           [--source sequencer|indexer] [--sequencer-url <url>] [--indexer-url <url>]
//!           [--host <ip>] [--poll-ms <ms>]
//!           [--adopt-after-blocks <n>] [--finalize-after-blocks <m>] [--fault-control]
//!           [--active-duration-sec <s> --grace-duration-sec <s>]
//! ```
//!
//! Routes, with the zone's JSON bodies (zone v3, `zone::stub`):
//! - `GET /health`: `ok`.
//! - `GET /roots/{window_size}`, `GET /merkle_proof/{leaf_index | id_commitment hex}`: the first
//!   registry given.
//! - `GET /registry/{registry}/roots/{window_size}`, `GET
//!   /registry/{registry}/merkle_proof/{leaf}`: any registry given, named by its tree id or its
//!   config account, 64 hex.
//!
//! A batch is `pending` until `--adopt-after-blocks` more blocks are read,
//! `adopted` until `--finalize-after-blocks`, then `finalized`
//! (`zone::stub::Settlement`); both default to 0, and m below n is refused.
//!
//! Faults, for tests. With `--fault-control` (it has no variable), `GET
//! /stub/faults` answers the state and `POST /stub/faults` merges a JSON
//! object into it and answers the state:
//! - `"answer"`: `"normal"`; `"error"`, where every other route answers 503 `{"error": "zone_stub
//!   fault"}`; or `"silent"`, where every other route holds the request unanswered. When `answer`
//!   leaves `silent`, each held request's connection is closed without an answer.
//! - `"proof"`: `"normal"`, or `"bad_path"`, where a `/merkle_proof` body's path stops hashing to
//!   its root and keeps its shape (`zone::stub::corrupt_proof_path`).
//!
//! The state also holds `held` (requests held now), `settlement`, `poll_ms`
//! and `served`: per route (`health`, `roots`, `roots_history`, `merkle_proof`, `other`) and
//! per outcome (`normal`, `error`, `silent`, `bad_path`), the requests
//! answered since start. Faults never apply to `/stub/faults`.
//!
//! Sources:
//! - `sequencer` (the default; `--sequencer-url`): every block from genesis on, with the program's
//!   events rebuilt from the public transactions whose root message goes to it (`zone::sequencer`).
//!   The program refuses a `Register`, `Extend`, `Slash` or `Erase` another program sends, so no
//!   such call is missed.
//! - `indexer` (`--indexer-url`): the events themselves, up to the indexer's last finalized block;
//!   the indexer needs a Bedrock node. Expiry is applied at the blocks that carry events and at the
//!   head. Events carry no durations, so `--active-duration-sec` and `--grace-duration-sec` give
//!   the registries' (the sequencer source reads them from each registry's `Initialize`); a
//!   member's `/merkle_proof` answers 503 until they are known.
//!
//! Each flag has a variable, which the flag overrides: `LEZ_RLN_TREE_ID_HEX` (comma-separated),
//! `LEZ_RLN_REGISTRATION_PROGRAM_ID` (else the first tree's `programs_<tree>.json` record),
//! `LEZ_RLN_ZONE_STUB_SOURCE`, `LEZ_RLN_SEQUENCER_URL`, `LEZ_RLN_INDEXER_URL`,
//! `LEZ_RLN_ZONE_STUB_HOST` (default 127.0.0.1), `LEZ_RLN_ZONE_STUB_PORT`,
//! `LEZ_RLN_ZONE_STUB_POLL_MS` (default 1000), `LEZ_RLN_ZONE_STUB_ACTIVE_DURATION_SEC`,
//! `LEZ_RLN_ZONE_STUB_GRACE_DURATION_SEC`.
//!
//! An unreachable source is retried at the next poll; an event the reader refuses stops the stub,
//! since the tree it serves would be wrong from there on.

use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{ConnectInfo, Path, Query, Request, State, connect_info::Connected},
    http::{StatusCode, header::CONTENT_LENGTH},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    serve::IncomingStream,
};
use jsonrpsee::ws_client::WsClient;
use logos_lez_rln::{
    rln::{
        client::parse_account_id,
        derive_config_account,
        program_ids::{REGISTRATION_PROGRAM_ID_ENV, hex_id, known_program_ids},
    },
    zone::{
        EventAt,
        indexer::{self, INDEXER_URL_ENV},
        sequencer::{self, BLOCK_RANGE, EventRebuilder, SEQUENCER_URL_ENV, SequencerClient},
        stub::{Durations, ErrorReply, Settlement, ZoneTree, corrupt_proof_path},
    },
};
use nssa::AccountId;
use nssa_core::GENESIS_BLOCK_ID;
use serde_json::{Map, Value, json};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::watch,
};

const USAGE: &str = "usage: zone_stub --port <port> [--tree-id <64 hex>]... [--program <account id>] \
                     [--source sequencer|indexer] [--sequencer-url <url>] [--indexer-url <url>] \
                     [--host <ip>] [--poll-ms <ms>] [--adopt-after-blocks <n>] \
                     [--finalize-after-blocks <m>] [--fault-control] \
                     [--active-duration-sec <s> --grace-duration-sec <s>]";

fn fail(message: &str) -> ! {
    eprintln!("zone_stub: {message}");
    std::process::exit(2)
}

enum Source {
    Sequencer(String),
    Indexer(String),
}

struct Config {
    source: Source,
    program: AccountId,
    trees: Vec<[u8; 32]>,
    listen: SocketAddr,
    poll: Duration,
    settlement: Settlement,
    /// Given for the indexer source; the sequencer source reads each
    /// registry's from its `Initialize`.
    durations: Option<Durations>,
    fault_control: bool,
}

fn parse_tree_id(raw: &str) -> Result<[u8; 32], String> {
    hex::decode(raw.trim())
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| format!("a tree id is 64 hex characters: {raw}"))
}

fn config() -> Config {
    let mut flags: HashMap<String, String> = HashMap::new();
    let mut trees: Vec<String> = Vec::new();
    let mut fault_control = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            "--fault-control" => fault_control = true,
            "--tree-id"
            | "--program"
            | "--source"
            | "--sequencer-url"
            | "--indexer-url"
            | "--host"
            | "--port"
            | "--poll-ms"
            | "--adopt-after-blocks"
            | "--finalize-after-blocks"
            | "--active-duration-sec"
            | "--grace-duration-sec" => {
                let value = args
                    .next()
                    .unwrap_or_else(|| fail(&format!("{arg} takes a value\n{USAGE}")));
                if arg == "--tree-id" {
                    trees.push(value);
                } else {
                    flags.insert(arg, value);
                }
            }
            _ => fail(&format!("unknown argument {arg}\n{USAGE}")),
        }
    }
    let value = |flag: &str, var: &str| {
        flags
            .get(flag)
            .cloned()
            .or_else(|| std::env::var(var).ok().filter(|v| !v.is_empty()))
    };

    if trees.is_empty()
        && let Ok(list) = std::env::var("LEZ_RLN_TREE_ID_HEX")
    {
        trees = list.split(',').map(str::to_string).collect();
    }
    let trees: Vec<[u8; 32]> = trees
        .iter()
        .map(|raw| parse_tree_id(raw).unwrap_or_else(|e| fail(&e)))
        .collect();
    if trees.is_empty() {
        fail(&format!(
            "name a registry: --tree-id or LEZ_RLN_TREE_ID_HEX\n{USAGE}"
        ));
    }

    let program = match flags.get("--program") {
        Some(raw) => parse_account_id(raw).unwrap_or_else(|e| fail(&format!("--program is {e}"))),
        None => known_program_ids(&trees[0])
            .unwrap_or_else(|e| fail(&e))
            .registration
            .unwrap_or_else(|| {
                fail(&format!(
                    "name the registration program: --program, {REGISTRATION_PROGRAM_ID_ENV}, or \
                     the tree's programs_<tree>.json record"
                ))
            }),
    };

    let source = match value("--source", "LEZ_RLN_ZONE_STUB_SOURCE").as_deref() {
        None | Some("sequencer") => Source::Sequencer(
            value("--sequencer-url", SEQUENCER_URL_ENV).unwrap_or_else(|| {
                fail(&format!(
                    "the sequencer source needs --sequencer-url or {SEQUENCER_URL_ENV}"
                ))
            }),
        ),
        Some("indexer") => {
            Source::Indexer(value("--indexer-url", INDEXER_URL_ENV).unwrap_or_else(|| {
                fail(&format!(
                    "the indexer source needs --indexer-url or {INDEXER_URL_ENV}"
                ))
            }))
        }
        Some(other) => fail(&format!("--source is sequencer or indexer, not {other}")),
    };
    let seconds = |flag: &str, var: &str| -> u32 {
        value(flag, var)
            .unwrap_or_else(|| {
                fail(&format!(
                    "the indexer source needs {flag} or {var}: its events carry no durations"
                ))
            })
            .parse()
            .unwrap_or_else(|e| fail(&format!("{flag}: {e}")))
    };
    let durations = match source {
        Source::Sequencer(_) => None,
        Source::Indexer(_) => Some(Durations {
            active_sec: seconds(
                "--active-duration-sec",
                "LEZ_RLN_ZONE_STUB_ACTIVE_DURATION_SEC",
            ),
            grace_sec: seconds(
                "--grace-duration-sec",
                "LEZ_RLN_ZONE_STUB_GRACE_DURATION_SEC",
            ),
        }),
    };

    let host: IpAddr = value("--host", "LEZ_RLN_ZONE_STUB_HOST")
        .unwrap_or_else(|| "127.0.0.1".into())
        .parse()
        .unwrap_or_else(|e| fail(&format!("--host: {e}")));
    let port: u16 = value("--port", "LEZ_RLN_ZONE_STUB_PORT")
        .unwrap_or_else(|| {
            fail(&format!(
                "give a port: --port or LEZ_RLN_ZONE_STUB_PORT\n{USAGE}"
            ))
        })
        .parse()
        .unwrap_or_else(|e| fail(&format!("--port: {e}")));
    let poll_ms: u64 = value("--poll-ms", "LEZ_RLN_ZONE_STUB_POLL_MS")
        .map_or(Ok(1_000), |raw| raw.parse())
        .unwrap_or_else(|e| fail(&format!("--poll-ms: {e}")));
    let blocks = |flag: &str, var: &str| -> u64 {
        value(flag, var)
            .map_or(Ok(0), |raw| raw.parse())
            .unwrap_or_else(|e| fail(&format!("{flag}: {e}")))
    };
    let settlement = Settlement::new(
        blocks(
            "--adopt-after-blocks",
            "LEZ_RLN_ZONE_STUB_ADOPT_AFTER_BLOCKS",
        ),
        blocks(
            "--finalize-after-blocks",
            "LEZ_RLN_ZONE_STUB_FINALIZE_AFTER_BLOCKS",
        ),
    )
    .unwrap_or_else(|e| fail(&e));

    Config {
        source,
        program,
        trees,
        listen: SocketAddr::new(host, port),
        poll: Duration::from_millis(poll_ms.max(1)),
        settlement,
        durations,
        fault_control,
    }
}

/// The registries served, each reachable by its tree id and its config
/// account.
struct Registries {
    trees: Vec<ZoneTree>,
    by_key: HashMap<[u8; 32], usize>,
}

impl Registries {
    fn new(
        program: &AccountId,
        tree_ids: &[[u8; 32]],
        settlement: Settlement,
        durations: Option<Durations>,
    ) -> Self {
        let mut by_key = HashMap::new();
        for (index, tree_id) in tree_ids.iter().enumerate() {
            by_key.insert(*tree_id, index);
            by_key.insert(*derive_config_account(program, tree_id).value(), index);
        }
        let tree = |id: &[u8; 32]| {
            let mut tree = ZoneTree::new(*id).with_settlement(settlement);
            if let Some(durations) = durations {
                tree.set_durations(durations);
            }
            tree
        };
        Self {
            trees: tree_ids.iter().map(tree).collect(),
            by_key,
        }
    }

    /// The membership durations of every registry whose `Initialize` the
    /// rebuilder has read.
    fn learn_durations(&mut self, rebuilder: &EventRebuilder) {
        for tree in &mut self.trees {
            if let Some((active_sec, grace_sec)) = rebuilder.durations_sec(&tree.tree_id()) {
                tree.set_durations(Durations {
                    active_sec,
                    grace_sec,
                });
            }
        }
    }

    /// Apply one block to every registry.
    fn apply_block(
        &mut self,
        block_id: u64,
        timestamp_ms: u64,
        events: &[EventAt],
    ) -> Result<(), String> {
        for tree in &mut self.trees {
            tree.apply_block(block_id, timestamp_ms, events)
                .map_err(|e| format!("registry {}: {e}", hex::encode(tree.tree_id())))?;
        }
        if !events.is_empty() {
            eprintln!(
                "zone_stub: block {block_id}: {} event(s); {}",
                events.len(),
                self.trees
                    .iter()
                    .map(|t| format!(
                        "{}… root {}",
                        &hex::encode(t.tree_id())[..8],
                        hex::encode(t.set().root())
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        Ok(())
    }
}

type Shared = Arc<RwLock<Registries>>;

fn reply(result: Result<Value, ErrorReply>) -> Response {
    let (status, body) = match result {
        Ok(body) => (200, body),
        Err(error) => error,
    };
    (
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        Json(body),
    )
        .into_response()
}

fn with_registry(
    shared: &Shared,
    registry: Option<&str>,
    answer: impl FnOnce(&ZoneTree) -> Result<Value, ErrorReply>,
) -> Response {
    let registries = shared.read().expect("registries lock");
    let index = match registry {
        None => Some(0),
        Some(raw) => parse_tree_id(raw.trim_start_matches("0x"))
            .ok()
            .and_then(|key| registries.by_key.get(&key).copied()),
    };
    reply(match index {
        Some(index) => answer(&registries.trees[index]),
        None => Err((404, json!({ "error": "no such registry" }))),
    })
}

async fn summary(State(shared): State<Shared>) -> Json<Value> {
    let registries = shared.read().expect("registries lock");
    let list: Vec<Value> = registries
        .trees
        .iter()
        .map(|tree| {
            json!({
                "tree_id": hex::encode(tree.tree_id()),
                "root": hex::encode(tree.set().root()),
            })
        })
        .collect();
    Json(json!({
        "api_version": 1,
        "registries": list,
        "endpoints": [
            "/",
            "/roots/{window_size}?registry={registry}",
            "/roots/history?registry={registry}&from_ms={from_ms}&to_ms={to_ms}",
            "/merkle_proof/{leaf_index or id_commitment}?registry={registry}",
            "/health"
        ],
    }))
}

async fn roots(
    State(shared): State<Shared>,
    Path(window_size): Path<usize>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_registry(&shared, query.get("registry").map(String::as_str), |tree| {
        Ok(tree.roots_json(window_size))
    })
}

fn parse_history_params(
    query: &HashMap<String, String>,
) -> Result<(u64, u64, Option<usize>, Option<usize>), ErrorReply> {
    let required_u64 = |key: &str| -> Result<u64, ErrorReply> {
        let raw = query
            .get(key)
            .ok_or_else(|| (400, json!({ "error": format!("missing {key}") })))?;
        raw.parse::<u64>()
            .map_err(|_| (400, json!({ "error": format!("invalid {key}: {raw}") })))
    };
    let optional_usize = |key: &str| -> Result<Option<usize>, ErrorReply> {
        query
            .get(key)
            .map(|raw| {
                raw.parse::<usize>()
                    .map_err(|_| (400, json!({ "error": format!("invalid {key}: {raw}") })))
            })
            .transpose()
    };
    Ok((
        required_u64("from_ms")?,
        required_u64("to_ms")?,
        optional_usize("window")?,
        optional_usize("limit")?,
    ))
}

async fn roots_history(
    State(shared): State<Shared>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let (from_ms, to_ms, window, limit) = match parse_history_params(&query) {
        Ok(params) => params,
        Err(err) => return reply(Err(err)),
    };
    with_registry(&shared, query.get("registry").map(String::as_str), |tree| {
        tree.roots_history_json(from_ms, to_ms, window, limit)
    })
}

async fn registry_roots_history(
    State(shared): State<Shared>,
    Path(registry): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let (from_ms, to_ms, window, limit) = match parse_history_params(&query) {
        Ok(params) => params,
        Err(err) => return reply(Err(err)),
    };
    with_registry(&shared, Some(&registry), |tree| {
        tree.roots_history_json(from_ms, to_ms, window, limit)
    })
}

async fn merkle_proof(
    State(shared): State<Shared>,
    Path(leaf): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    with_registry(&shared, query.get("registry").map(String::as_str), |tree| {
        tree.merkle_proof_json(&leaf)
    })
}

async fn registry_roots(
    State(shared): State<Shared>,
    Path((registry, window_size)): Path<(String, usize)>,
) -> Response {
    with_registry(&shared, Some(&registry), |tree| {
        Ok(tree.roots_json(window_size))
    })
}

async fn registry_merkle_proof(
    State(shared): State<Shared>,
    Path((registry, leaf)): Path<(String, String)>,
) -> Response {
    with_registry(&shared, Some(&registry), |tree| {
        tree.merkle_proof_json(&leaf)
    })
}

/// What the zone routes answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Normal,
    Error,
    Silent,
}

impl Answer {
    fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Error => "error",
            Self::Silent => "silent",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        [Self::Normal, Self::Error, Self::Silent]
            .into_iter()
            .find(|a| a.as_str() == raw)
    }
}

/// What a `/merkle_proof` body's path is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProofFault {
    Normal,
    BadPath,
}

impl ProofFault {
    fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::BadPath => "bad_path",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        [Self::Normal, Self::BadPath]
            .into_iter()
            .find(|p| p.as_str() == raw)
    }
}

struct Faults {
    answer: watch::Sender<Answer>,
    proof: Mutex<ProofFault>,
    held: AtomicUsize,
    served: Mutex<BTreeMap<&'static str, BTreeMap<&'static str, u64>>>,
    settlement: Settlement,
    poll_ms: u128,
}

impl Faults {
    fn new(settlement: Settlement, poll: Duration) -> Self {
        Self {
            answer: watch::Sender::new(Answer::Normal),
            proof: Mutex::new(ProofFault::Normal),
            held: AtomicUsize::new(0),
            served: Mutex::new(BTreeMap::new()),
            settlement,
            poll_ms: poll.as_millis(),
        }
    }

    fn count(&self, route: &'static str, outcome: &'static str) {
        *self
            .served
            .lock()
            .expect("served lock")
            .entry(route)
            .or_default()
            .entry(outcome)
            .or_default() += 1;
    }

    fn proof(&self) -> ProofFault {
        *self.proof.lock().expect("proof lock")
    }

    fn state(&self) -> Value {
        json!({
            "answer": self.answer.borrow().as_str(),
            "proof": self.proof().as_str(),
            "held": self.held.load(Ordering::SeqCst),
            "served": *self.served.lock().expect("served lock"),
            "settlement": {
                "adopt_after_blocks": self.settlement.adopt_after_blocks(),
                "finalize_after_blocks": self.settlement.finalize_after_blocks(),
            },
            "poll_ms": self.poll_ms,
        })
    }

    /// Merge `body` into the state: every key is checked before any applies.
    fn merge(&self, body: &[u8]) -> Result<(), String> {
        let fields: Map<String, Value> = match serde_json::from_slice(body) {
            Ok(Value::Object(fields)) => fields,
            Ok(_) => return Err("expected a JSON object".into()),
            Err(e) => return Err(format!("not JSON: {e}")),
        };
        let mut answer = None;
        let mut proof = None;
        for (key, value) in &fields {
            let raw = value.as_str().unwrap_or_default();
            match key.as_str() {
                "answer" => {
                    answer = Some(Answer::parse(raw).ok_or_else(|| {
                        format!("answer is \"normal\", \"error\" or \"silent\", not {value}")
                    })?);
                }
                "proof" => {
                    proof = Some(ProofFault::parse(raw).ok_or_else(|| {
                        format!("proof is \"normal\" or \"bad_path\", not {value}")
                    })?);
                }
                other => return Err(format!("unknown key {other:?}")),
            }
        }
        if let Some(proof) = proof {
            *self.proof.lock().expect("proof lock") = proof;
        }
        if let Some(answer) = answer {
            self.answer.send_replace(answer);
        }
        Ok(())
    }
}

/// A request counted as held while this lives.
struct Held<'a>(&'a AtomicUsize);

impl<'a> Held<'a> {
    fn new(count: &'a AtomicUsize) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(count)
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn route_of(path: &str) -> &'static str {
    if path == "/health" {
        "health"
    } else if path.contains("/roots/history") {
        "roots_history"
    } else if path.contains("/roots/") {
        "roots"
    } else if path.contains("/merkle_proof/") {
        "merkle_proof"
    } else {
        "other"
    }
}

/// The faults in front of every zone route.
async fn apply_faults(
    State(faults): State<Arc<Faults>>,
    ConnectInfo(connection): ConnectInfo<Connection>,
    request: Request,
    next: Next,
) -> Response {
    let route = route_of(request.uri().path());
    let answer = *faults.answer.borrow();
    match answer {
        Answer::Error => {
            faults.count(route, "error");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "zone_stub fault" })),
            )
                .into_response();
        }
        Answer::Silent => {
            faults.count(route, "silent");
            let _held = Held::new(&faults.held);
            let mut changes = faults.answer.subscribe();
            let _ = changes.wait_for(|a| *a != Answer::Silent).await;
            // The answer below is never written: the connection fails it.
            connection.close();
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        Answer::Normal => {}
    }
    let proof = faults.proof();
    let response = next.run(request).await;
    if route != "merkle_proof" || proof == ProofFault::Normal || response.status() != StatusCode::OK
    {
        faults.count(route, "normal");
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, usize::MAX).await else {
        faults.count(route, "normal");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let outcome = if corrupt_proof_path(&mut value) {
        "bad_path"
    } else {
        "normal"
    };
    faults.count(route, outcome);
    parts.headers.remove(CONTENT_LENGTH);
    let body = serde_json::to_vec(&value).map_or_else(|_| bytes, Bytes::from);
    Response::from_parts(parts, Body::from(body))
}

async fn get_faults(State(faults): State<Arc<Faults>>) -> Json<Value> {
    Json(faults.state())
}

async fn post_faults(State(faults): State<Arc<Faults>>, body: Bytes) -> Response {
    match faults.merge(&body) {
        Ok(()) => Json(faults.state()).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

/// One accepted connection, which a held request closes: from then on its
/// reads and writes fail, so hyper drops it without writing an answer.
#[derive(Debug, Clone)]
struct Connection(Arc<AtomicBool>);

impl Connection {
    fn close(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

struct ConnectionIo {
    stream: TcpStream,
    closed: Arc<AtomicBool>,
}

impl ConnectionIo {
    fn closed(&self) -> Option<io::Error> {
        self.closed
            .load(Ordering::SeqCst)
            .then(|| io::Error::from(io::ErrorKind::ConnectionAborted))
    }
}

impl AsyncRead for ConnectionIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.closed() {
            Some(e) => Poll::Ready(Err(e)),
            None => Pin::new(&mut self.stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ConnectionIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.closed() {
            Some(e) => Poll::Ready(Err(e)),
            None => Pin::new(&mut self.stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.closed() {
            Some(e) => Poll::Ready(Err(e)),
            None => Pin::new(&mut self.stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Connected<IncomingStream<'_, Listener>> for Connection {
    fn connect_info(stream: IncomingStream<'_, Listener>) -> Self {
        stream.remote_addr().clone()
    }
}

struct Listener(TcpListener);

impl axum::serve::Listener for Listener {
    type Addr = Connection;
    type Io = ConnectionIo;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.0.accept().await {
                Ok((stream, _)) => {
                    let closed = Arc::new(AtomicBool::new(false));
                    return (
                        ConnectionIo {
                            stream,
                            closed: closed.clone(),
                        },
                        Connection(closed),
                    );
                }
                Err(e) => {
                    eprintln!("zone_stub: accept: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(Connection(Arc::new(AtomicBool::new(false))))
    }
}

fn router(shared: Shared, faults: Arc<Faults>, fault_control: bool) -> Router {
    let zone =
        zone_router(shared).layer(middleware::from_fn_with_state(faults.clone(), apply_faults));
    if !fault_control {
        return zone;
    }
    zone.merge(
        Router::new()
            .route("/stub/faults", get(get_faults).post(post_faults))
            .with_state(faults),
    )
}

fn zone_router(shared: Shared) -> Router {
    Router::new()
        .route("/", get(summary))
        .route("/health", get(|| async { "ok" }))
        .route("/roots/history", get(roots_history))
        .route("/roots/{window_size}", get(roots))
        .route("/merkle_proof/{leaf}", get(merkle_proof))
        .route(
            "/registry/{registry}/roots/history",
            get(registry_roots_history),
        )
        .route(
            "/registry/{registry}/roots/{window_size}",
            get(registry_roots),
        )
        .route(
            "/registry/{registry}/merkle_proof/{leaf}",
            get(registry_merkle_proof),
        )
        .with_state(shared)
}

/// Why a poll stopped: a source that did not answer is asked again at the
/// next poll; a block the reader refuses ends the stub.
enum Stop {
    Retry(String),
    Fatal(String),
}

async fn sequencer_step(
    client: &SequencerClient,
    rebuilder: &mut EventRebuilder,
    next: &mut u64,
    shared: &Shared,
) -> Result<(), Stop> {
    let tip = sequencer::last_block(client).await.map_err(Stop::Retry)?;
    while *next <= tip {
        let to = tip.min(next.saturating_add(BLOCK_RANGE - 1));
        let blocks = sequencer::fetch_blocks(client, *next, to)
            .await
            .map_err(Stop::Retry)?;
        let rebuilt = blocks
            .iter()
            .map(|block| rebuilder.block(block))
            .collect::<Result<Vec<_>, _>>()
            .map_err(Stop::Fatal)?;
        let mut registries = shared.write().expect("registries lock");
        for block in rebuilt {
            registries
                .apply_block(block.block_id, block.timestamp_ms, &block.events)
                .map_err(Stop::Fatal)?;
        }
        registries.learn_durations(rebuilder);
        *next = to + 1;
    }
    Ok(())
}

async fn poll_sequencer(url: String, program: AccountId, shared: Shared, every: Duration) {
    let client = sequencer::connect(&url).unwrap_or_else(|e| fail(&e));
    let mut rebuilder = EventRebuilder::new(program);
    let mut next = GENESIS_BLOCK_ID;
    loop {
        match sequencer_step(&client, &mut rebuilder, &mut next, &shared).await {
            Ok(()) => {}
            Err(Stop::Retry(e)) => eprintln!("zone_stub: {e}; retrying"),
            Err(Stop::Fatal(e)) => fail(&e),
        }
        tokio::time::sleep(every).await;
    }
}

async fn indexer_step(
    client: &WsClient,
    program: &AccountId,
    next: &mut u64,
    shared: &Shared,
) -> Result<(), Stop> {
    let Some(tip) = indexer::last_block(client).await.map_err(Stop::Retry)? else {
        return Ok(());
    };
    if tip < *next {
        return Ok(());
    }
    let mut blocks: BTreeMap<u64, Vec<EventAt>> = BTreeMap::new();
    for at in indexer::fetch_events(client, program, *next, tip)
        .await
        .map_err(Stop::Retry)?
    {
        blocks.entry(at.block_id).or_default().push(at);
    }
    blocks.entry(tip).or_default();
    let mut stamped = Vec::with_capacity(blocks.len());
    for (block_id, events) in blocks {
        let timestamp_ms = indexer::block_timestamp_ms(client, block_id)
            .await
            .map_err(Stop::Retry)?;
        stamped.push((block_id, timestamp_ms, events));
    }
    let mut registries = shared.write().expect("registries lock");
    for (block_id, timestamp_ms, events) in stamped {
        registries
            .apply_block(block_id, timestamp_ms, &events)
            .map_err(Stop::Fatal)?;
    }
    *next = tip + 1;
    Ok(())
}

async fn poll_indexer(url: String, program: AccountId, shared: Shared, every: Duration) {
    let mut client: Option<WsClient> = None;
    let mut next = GENESIS_BLOCK_ID;
    loop {
        if client.is_none() {
            client = indexer::connect(&url)
                .await
                .map_err(|e| eprintln!("zone_stub: {e}; retrying"))
                .ok();
        }
        if let Some(connected) = &client {
            match indexer_step(connected, &program, &mut next, &shared).await {
                Ok(()) => {}
                Err(Stop::Retry(e)) => {
                    eprintln!("zone_stub: {e}; reconnecting");
                    client = None;
                }
                Err(Stop::Fatal(e)) => fail(&e),
            }
        }
        tokio::time::sleep(every).await;
    }
}

#[tokio::main]
async fn main() {
    let config = config();
    let shared: Shared = Arc::new(RwLock::new(Registries::new(
        &config.program,
        &config.trees,
        config.settlement,
        config.durations,
    )));
    let faults = Arc::new(Faults::new(config.settlement, config.poll));
    let listener = TcpListener::bind(config.listen)
        .await
        .unwrap_or_else(|e| fail(&format!("cannot listen on {}: {e}", config.listen)));
    let (source, url) = match &config.source {
        Source::Sequencer(url) => ("sequencer", url),
        Source::Indexer(url) => ("indexer", url),
    };
    println!(
        "zone_stub: http://{} from the {source} at {url}, program {}",
        config.listen,
        hex_id(&config.program)
    );
    for (index, tree_id) in config.trees.iter().enumerate() {
        println!(
            "zone_stub: registry {} (config account {}){}",
            hex::encode(tree_id),
            hex_id(&derive_config_account(&config.program, tree_id)),
            if index == 0 { ", also at /" } else { "" }
        );
    }
    let poller = match config.source {
        Source::Sequencer(url) => tokio::spawn(poll_sequencer(
            url,
            config.program,
            shared.clone(),
            config.poll,
        )),
        Source::Indexer(url) => tokio::spawn(poll_indexer(
            url,
            config.program,
            shared.clone(),
            config.poll,
        )),
    };
    if config.fault_control {
        println!("zone_stub: faults at http://{}/stub/faults", config.listen);
    }
    let app = router(shared, faults, config.fault_control);
    let served = axum::serve(
        Listener(listener),
        app.into_make_service_with_connect_info::<Connection>(),
    );
    tokio::select! {
        result = served => result.unwrap_or_else(|e| fail(&format!("server: {e}"))),
        _ = poller => fail("the poller stopped"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_shared() -> (Shared, AccountId, [u8; 32], [u8; 32]) {
        let program = AccountId::new([0xAA; 32]);
        let tree_a = [0x11; 32];
        let tree_b = [0x22; 32];
        let shared: Shared = Arc::new(RwLock::new(Registries::new(
            &program,
            &[tree_a, tree_b],
            Settlement::default(),
            Some(Durations {
                active_sec: 3600,
                grace_sec: 600,
            }),
        )));
        (shared, program, tree_a, tree_b)
    }

    #[tokio::test]
    async fn summary_reports_api_version_and_registries() {
        let (shared, _, tree_a, tree_b) = test_shared();
        let Json(body) = summary(State(shared)).await;
        assert_eq!(body["api_version"], 1);
        let regs = body["registries"].as_array().unwrap();
        assert_eq!(regs.len(), 2);
        assert_eq!(regs[0]["tree_id"], hex::encode(tree_a));
        assert_eq!(regs[1]["tree_id"], hex::encode(tree_b));
    }

    #[tokio::test]
    async fn query_param_routes_to_named_registry_by_tree_or_config_pda() {
        let (shared, program, _, tree_b) = test_shared();
        let config_b = derive_config_account(&program, &tree_b);

        // Unknown registry returns 404.
        let resp = roots(
            State(shared.clone()),
            Path(5),
            Query(HashMap::from([(
                "registry".to_string(),
                hex::encode([0xFF; 32]),
            )])),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // Named by tree_id or config PDA returns 200.
        for key in [hex::encode(tree_b), hex_id(&config_b)] {
            let resp = roots(
                State(shared.clone()),
                Path(5),
                Query(HashMap::from([("registry".to_string(), key.clone())])),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);

            // Merkle proof for non-existent leaf on known registry returns 404 "no such
            // membership".
            let resp = merkle_proof(
                State(shared.clone()),
                Path("0".to_string()),
                Query(HashMap::from([("registry".to_string(), key)])),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        }
    }

    #[tokio::test]
    async fn roots_history_route_handles_params_errors_and_named_registries() {
        let (shared, program, _, tree_b) = test_shared();
        let config_b = derive_config_account(&program, &tree_b);

        // Missing from_ms -> 400.
        let resp = roots_history(
            State(shared.clone()),
            Query(HashMap::from([("to_ms".to_string(), "2000".to_string())])),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Inverted range (from_ms > to_ms) -> 400.
        let resp = roots_history(
            State(shared.clone()),
            Query(HashMap::from([
                ("from_ms".to_string(), "3000".to_string()),
                ("to_ms".to_string(), "2000".to_string()),
            ])),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Valid range by config PDA -> 200.
        let resp = roots_history(
            State(shared.clone()),
            Query(HashMap::from([
                ("registry".to_string(), hex_id(&config_b)),
                ("from_ms".to_string(), "1000".to_string()),
                ("to_ms".to_string(), "2000".to_string()),
                ("window".to_string(), "5".to_string()),
            ])),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);

        // `/registry/{registry}/roots/history` path variant -> 200.
        let resp = registry_roots_history(
            State(shared),
            Path(hex::encode(tree_b)),
            Query(HashMap::from([
                ("from_ms".to_string(), "1000".to_string()),
                ("to_ms".to_string(), "2000".to_string()),
            ])),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn route_of_tracks_roots_history_separately_from_roots() {
        assert_eq!(route_of("/health"), "health");
        assert_eq!(route_of("/roots/history"), "roots_history");
        assert_eq!(route_of("/registry/0011/roots/history"), "roots_history");
        assert_eq!(route_of("/roots/5"), "roots");
        assert_eq!(route_of("/registry/0011/roots/5"), "roots");
        assert_eq!(route_of("/merkle_proof/0"), "merkle_proof");
        assert_eq!(route_of("/"), "other");
    }
}
