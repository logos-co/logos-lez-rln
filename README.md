# logos-lez-rln

This repository contains the LEZ program for the RLN (Rate-Limiting Nullifiers) membership registry.

## Prerequisites

- Rust
```bash
# Install rustup
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

# Add nightly toolchain (required for guest unit tests)
rustup toolchain install nightly
```
- [RISC Zero toolchain](https://dev.risczero.com/api/zkvm/install)
- Docker (for guest program compilation)

The Rust toolchain is pinned via `rust-toolchain.toml`. LEZ
(`logos-execution-zone`) is consumed as **git dependencies pinned by tag** in
`lez-rln/Cargo.toml` and `lez-rln/methods/guest/Cargo.toml` — a fresh clone
builds with no sibling checkouts to place by hand. `dev.sh` pins the host
manifest's tag in `LEZ_REF`, and a plan names it (`LEZ_TAG`): move those three
together. The guest manifest keeps the tag the deployed program binaries were
built from and moves only when the guests are rebuilt and redeployed; the host
may be on a later tag while `lee_core` is the same source at both.

## Usage
### Build

```bash
# from the repo root: the guest programs, in docker (cargo-risczero 3.1.0).
# The image is named because 3.1.0's default, r0.1.97.0, cannot compile the
# Poseidon dependency.
RISC0_DOCKER_CONTAINER_TAG=r0.1.88.0 \
  cargo risczero build --manifest-path lez-rln/methods/guest/Cargo.toml
# strip the user ELF inside both .bin files (no local guest build)
(cd lez-rln/methods && touch build.rs && RISC0_SKIP_BUILD=1 cargo build --release)
# the host tools
(cd lez-rln && cargo build)
```

The guest build starts at the repo root. A panic location embeds its source
file's path below the docker context, so the directory the build is started
in is part of the image id: from `lez-rln/` the same source gives other
image ids. CI and the deployed programs use the root. Everything under the
root that is not a `target/` goes into the docker context, untracked files
included; an export of the commit (`git archive`) builds the same binaries
without them.

The artifacts land in
`lez-rln/methods/guest/target/riscv32im-risc0-zkvm-elf/docker/`.
`methods/build.rs` strips the user ELF inside them; building the host crate
does not run it, so strip after every `cargo risczero build`. The kernel ELF
is left untouched — the program loader only accepts the canonical
`risc0_zkos_v1compat` kernel.

### Test

```bash
cd lez-rln
(cd methods/guest && cargo +nightly test --lib)          # guest unit tests
cargo test                                                # host unit tests
CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true RISC0_DEV_MODE=1 \
  cargo test --release --features rc5-state-tests         # in-process state tests + cycle harness
bash ../tools/e2e-local.sh                                # lifecycle against a local sequencer
```

`tools/e2e-local.sh` boots the pinned sequencer with `dev.sh`, funds a payer at
genesis, and runs `lez-rln/tests/local_sequencer.rs`: deploy, init, three
registrations, a refused duplicate, slash, extend and erase. After each step
it rebuilds the tree from the program's events, checks its root, and verifies
an RLN proof made from it. The events come from `LEZ_RLN_INDEXER_URL` when set,
else from the sequencer's own blocks, so no indexer is needed. It stamps
memberships with second-long durations so the two time-gated steps clear
within a minute of chain time; expect it to take a few minutes. A guest built
locally rather than in docker is named by `LEZ_RLN_GUEST_DIR` (its `release/`
dir), which every tool reads `rln_registration.bin` from. On macOS the state tests need
`DYLD_FRAMEWORK_PATH=/Library/Developer/CommandLineTools/Library/Frameworks`
(see `lez-rln/CLAUDE.md`).

### Run end-to-end against a sequencer

Terminal 1:

```bash
./dev.sh   # fetches the pinned sequencer source into a cache on first run, then starts it
```

Terminal 2:

```bash
source dev/env.sh
cd lez-rln
cargo run --bin run_setup        # deploys programs, initializes the registry
cargo run --bin register_member  # registers a single identity (--count N to batch)
cargo run --bin run_rln_proof    # generate + verify RLN proof against on-chain root
```

`run_rln_proof` registers an identity, rebuilds the membership tree from the
program's events (it needs `LEZ_RLN_INDEXER_URL`), generates an RLN proof via
zerokit against that tree's root, and verifies it.

`run_setup` creates the registry its payer owns under `LEZ_RLN_TREE_LABEL`
(unset: the empty label) and prints the tree id. The other tools name the
tree either by that id (`LEZ_RLN_TREE_ID_HEX`) or by its owner and label
(`LEZ_RLN_REGISTRY_OWNER=<account id>`, `LEZ_RLN_TREE_LABEL`).
`LEZ_RLN_ZONE_CHANNEL_ID_HEX` (64 hex characters) names the Zone channel on
Bedrock that carries the registry's batches; `run_setup` writes it into the
config for the registry's life and prints it. Unset, the registry names no
channel (all zeros), which is enough for a local chain with no zone behind it.

`extend_member --id-commitment <hex>`, `slash_member --id-commitment <hex>
--identity-secret <hex>` and `erase_member --id-commitment <hex>` send one
`Extend`, `Slash` or `Erase` for a membership of that tree, wait for its effect
and print `KEY=value` lines; the flags take `register_member`'s `ID_COMMITMENT`
and `IDENTITY_SECRET_HASH` (`--identity-secret -` reads it from stdin, off the
process table). The program takes an Extend only inside the grace
period and an Erase only once the membership has expired, and both only from
the membership's holder, the account that paid for its registration:
`LEZ_RLN_PAYER` must name it and the wallet must hold its key. Anyone who
holds the identity secret may slash. Exit 1 when the membership is missing,
the payer is not the holder of a membership it extends or erases (nothing is
sent), or the transaction reverts (fee charged), does not land, or has
another effect; 2 on bad input.

### Wallets

The host tools open a `WalletCore` from `LEE_WALLET_HOME_DIR`
(`wallet_config.json` + `storage.json`). A storage may be sealed with a
password: the tools read `LEE_WALLET_PASSWORD` and never prompt, and an unset
or empty variable means an unencrypted file (the default for every throwaway
wallet here). A storage written by a wallet before LEZ v0.4.0 does not work
here: older ones no longer parse, and a v0.4.0-rc3 one holds other keys for
the same accounts — so re-mint such wallets. The same 64 hex characters as an
account secret name a different account on v0.4.0 than on rc3.

`mint_payer` prints two lines, the payer's account id and its **initial key**:
the key type byte `00` followed by the account's 32-byte key commitment, 66 hex
characters, the text a LEZ genesis file takes in `identified.key`. `dev.sh`
funds the payer at genesis from the initial key
(`LEZ_RLN_GENESIS_FUND=<66 hex>`); `run_setup` and the registration tools take
the **account id** (`LEZ_RLN_PAYER`).

## Structure

- `rln-layouts/` - Shared layouts, events, constants, and PDA seed construction (no_std, used by both host and guest)
- `methods/guest/` - the zkVM guest program (rln_registration)
- `src/rln/` - RLN client library (PDA derivation, transactions)
- `src/zone/` - the membership tree rebuilt from the program's events; the events from an indexer
  or rebuilt from a sequencer's blocks; the RLN zone's JSON shapes `zone_stub` serves
- `src/bin/` - CLI tools

## Execution model

LEZ runs a program as **actors**: one `(account, program)` pair per message
delivery, each a zkVM session that sees only that actor's own state and the
message, and returns its new state plus the messages it sends on. A
transaction submits one root message to one actor and declares every actor
the program will touch. Sync messages run in emission order, each to
completion before the next; a panic anywhere fails the whole transaction.

An actor reads what it owns and asks for the rest: the config knows its price,
treasury, rate bounds and next leaf index; a membership knows its rate limit,
dates and leaf. Nothing is claimed. What one actor tells another is accepted only
from the actor it must come from — a `Release` from anyone but the member's
own membership, or an `InitMembership` from anyone but the tree's config, is
refused — because the protocol lets any transaction message any actor.
The other way round, `Register`, `Extend`, `Slash` and `Erase` are accepted
only as the root message of a transaction, from no actor at all: a message
another program sends while a transaction runs is in no block, so a reader of
the chain's blocks would never see what it changed.

Authorization is per account: a signer, or a PDA whose owning program sends
to it with the PDA's seed. An actor that does not exist yet (a new config or membership PDA) is admitted by
that seed as **evidence** in the transaction, or by the seed on the message
that reaches it; a declared account that neither exists, signs, nor is
seeded fails the transaction.

Chain time is the including block's timestamp. A time-dependent message
carries `now_ms`, the submitter's reading of it, and pins the transaction to
blocks whose timestamp lies in `[now_ms, now_ms + CLOCK_CLAIM_TOLERANCE_MS)`;
a claim behind chain time only shortens the member's own window, and one
ahead is never included.

The leaf index is never sent for a registration. The config assigns it from
its own `next_index`, which only ever advances, and records it in the new
membership; registrations against one config run one after another, so two
built from the same chain state both land, at consecutive indices. Register
refuses once `next_index` reaches `LEAF_CAPACITY` (2^20).

Each account holds one state per program. Registration state lives in the
registration program's state of its PDAs, balances in the native program's.
A program can write only its own states.

## Events and the off-chain tree

There is no Merkle tree on chain. Every successful action emits one
`ProgramEvent` (`rln-layouts/src/events.rs`), and a reader — the RLN zone, or
`src/zone` here — rebuilds the depth-20 membership tree from them. LEZ keeps
the events of public execution only, attributes them to the program's
account, returns them in depth-first order of the messages that emitted them,
and drops them with a transaction that fails. The LEZ indexer serves them
(`getEvents`, `subscribeToEvents`); the sequencer's RPC does not.

`selector` is the first 8 bytes of `sha256("rln_registration::<Event>")`;
`data` is the borsh encoding of the struct: fixed-width little-endian fields
in this order, no length prefixes, ids 32 bytes.

| Event | Selector | Emitted by | Fields | Size |
|---|---|---|---|---|
| `Registered` | `b7ab5ade1703cde8` | config, at Register | `tree_id`, `id_commitment`, `rate_limit` u64, `expiry_timestamp_ms` u64, `leaf_index` u64 | 88 B |
| `Extended` | `631ffa56866231d2` | membership, at Extend | `tree_id`, `id_commitment`, `expiry_timestamp_ms` u64 | 72 B |
| `Slashed` | `19e9a783dd521a1b` | membership, at Slash | `tree_id`, `id_commitment` | 64 B |
| `Erased` | `88af4b20b9dcb6aa` | membership, at Erase | `tree_id`, `id_commitment` | 64 B |

`expiry_timestamp_ms` is the end of the grace period
(`MembershipState::expiry_timestamp_ms`). One program serves several
registries, each named by `tree_id` first in every event; a reader keeps one
tree per `tree_id` and applies its events in LEZ block order:

- `Registered`: insert `poseidon(id_commitment, rate_limit)` at `leaf_index`. Per `tree_id` the
  indices run 0, 1, 2… in the order the transactions ran, so a gap is a missed event.
- `Slashed`: remove the leaf.
- expiry: remove the leaf once the chain's time reaches `expiry_timestamp_ms`.
- `Extended`: keep the new expiry; put the leaf back if expiry had already removed it.
- `Erased`: no tree change (Erase is refused before expiry); a reader still holding the leaf
  removes it.

An index is never reused, so the tree is a function of the events alone.

### Without an indexer: events from the sequencer's blocks, and `zone_stub`

The LEZ v0.4.1 indexer reads its blocks from Bedrock, so a standalone `dev.sh`
sequencer has none. `src/zone/sequencer.rs` rebuilds the events from the
sequencer's own blocks instead (`getBlockRange`; each user transaction has a
receipt saying whether it applied). For a successful transaction whose root
message goes to the program: `Initialize` fixes a registry's durations,
`Register` is `Registered` at the registry's count of earlier successful
Registers (only a Register moves the config's `next_index`, by one) with
expiry `now_ms + active + grace`, `Extend` is `Extended` one grace plus one
active period later, `Slash` and `Erase` are `Slashed` and `Erased`. The
program refuses those four from another program, so no such call emits an
event to miss. **It reads public transactions only**, not privacy-preserving
ones. It is a stand-in for local chains, where every transaction against the
program comes from this crate's tools.

`zone_stub` (`src/bin/zone_stub.rs`) serves the RLN zone's HTTP API over those
events, with the zone's JSON bodies (zone v3, `logos-rln-membership-zone`
`2e77fb2`, at depth 20): `GET /roots/{window_size}`,
`GET /merkle_proof/{leaf_index | id_commitment hex}` and `GET /health`, for the
first registry given, and `/registry/{tree id | config account}/...` for each.
Every LEZ block that changes a tree is one batch (`channel_status`); there is no
Bedrock behind it. A batch is `finalized` at once, unless `--adopt-after-blocks n
--finalize-after-blocks m` keep it `pending` for n more blocks and `adopted`
until m. A membership is `in_tree` until slashed or erased (`ended`, `ended_at`)
or expired (no `ended`); `status` follows the head's clock. The membership
durations come from each registry's `Initialize` (the indexer source takes
`--active-duration-sec` and `--grace-duration-sec`).

```bash
cargo run --bin zone_stub -- --port 3160 --sequencer-url http://127.0.0.1:3157/ \
    --tree-id <64 hex> [--tree-id ...] [--program <id>]    # or --source indexer --indexer-url <url>
```

The program defaults to `LEZ_RLN_REGISTRATION_PROGRAM_ID`, then the first
tree's `~/.logos-lez-rln/programs_<tree>.json`. `src/zone/fixtures/` holds the
zone's own bodies (from `rln_zone_query`), which the stub's tests compare
shapes with.

For tests, `--fault-control` adds `GET`/`POST /stub/faults`: the zone routes
can answer 503 (`"answer": "error"`), hold every request (`"silent"`), or serve
a proof path that does not hash to its root (`"proof": "bad_path"`). The state
counts the requests served per route and outcome. The flags and the body are
in `src/bin/zone_stub.rs`.

`fold_root --now-ms <head block ms> [--json] [file]` folds a registry's root
from its memberships' state fields alone (`src/fold.rs`: no events, no
reader), with expiry applied at that time: an independent check of a reader's
or a zone's root on a chain where every leaf is known.

`path_root [file]` hashes a Merkle path (`rate_commitment`, `path_elements`,
`identity_path_index` or `leaf_index`, as in the zone's `/merkle_proof` `proof`)
to its root and prints it; exit 1 when the input's `root` differs, 2 on bad input
or a `depth` other than 20 (`fold::path_root`).

## RLN Registration Program

The registration program manages membership: payment, the rate-limit pool,
leaf indices and the events readers rebuild the tree from.

### Accounts

All accounts are PDAs derived from the registration program's account id — the
header account the deployer created, recorded in the deployment descriptor —
and a 32-byte `tree_id`. The tree id is not chosen: the program computes it
as `SHA-256("tree" || owner || label)` from the account that signed
`Initialize` and a 32-byte label, so a registry has an owner, an owner can
hold one registry per label, and nobody can initialize a registry that is
not theirs. Each PDA's address is
`for_public_pda(program, SHA-256(seed_1 || seed_2 || ...))` where each seed is
zero-padded to 32 bytes (string labels) or passed through (32-byte args).

| Account          | Seeds                                       | Contents                                              |
|------------------|---------------------------------------------|-------------------------------------------------------|
| Config           | `["config", tree_id]`                       | Tree ID, price, treasury, rate limit tracking, membership durations, rate bounds, next leaf index, Zone channel id (168 B) |
| Membership       | `["membership", tree_id, id_commitment]`    | Per-identity rate limit, dates, leaf index and holder (96 B) |

The treasury is deliberately **not** a PDA. A PDA is spendable only by its
owning program, and this program has no message that would spend it — so a
PDA treasury would accrue revenue nothing could ever move. It is a plain
account named in the config instead. A registration declares the treasury's
native actor (the price is credited to it in the same transaction), and a
declared account must exist on chain: `run_setup` moves one unit into the
treasury so that every later transaction can name it.

### Messages

Messages are the Borsh `Message` enum in `rln-layouts/src/instruction.rs`,
shared by the guest (`methods/guest/src/program.rs`, entry point
`methods/guest/src/bin/rln_registration.rs`) and the host. The doc comment
there says which actor each entry message is for and which messages are
internal to the program's own actors.

**Initialize** (to the owner's own account, which signs) — Writes the config
PDA of the registry that account owns under the message's label: tree ID,
price, treasury, rate-limit cap and bounds, membership durations, the id of
the Zone channel on Bedrock that carries the registry's batches (stored for
readers, never read by the program), and `next_index` 0. A program is told
who signed only for the account a message is
delivered to, so the message enters at the owner's account, where the tree id
is computed, and the program forwards it to that tree's config, which accepts
it from nowhere else. One-shot: a non-empty state is refused.

**Register** (to the config) — Atomic payment + registration, in one asset.
The config checks the rate against its bounds and capacity and that a leaf
index is left, takes `next_index` as the member's leaf, then sends in order: a
native transfer of `rate_limit * price_per_unit` from the paying account to the
treasury; `InitMembership` to the new membership PDA (refused on a non-empty
state, which is what makes an `id_commitment` unique, and reverts the whole
transaction, index and event included). It emits `Registered`. The payer
signs the transaction and is also its fee payer, so one account and one
balance cover the whole thing, and `now_ms` dates the membership and pins the
validity window. The payer must have signed, and the membership records it as
its **holder**. Root message only.

**Slash** (to the membership) — Anyone can remove a spammer by providing their
`identity_secret`: no signature is asked for, not even the holder's. The
membership verifies `id_commitment = hash(identity_secret)`, clears itself,
emits `Slashed`, and sends `Release` to the config, which uncounts the rate
limit. Root message only.

**Extend** (to the membership) — Renews an existing membership's active
period (a membership in its grace period can be extended rather than
re-registered), emits `Extended` with the new expiry, then sends
`ChargeRenewal` to the config, which moves the registration price from the
payer to the treasury. Only the holder may call it: the message's payer must
be the membership's holder and must have signed. It costs the same as
registering that membership's rate limit: free renewal would let a holder pin
its membership's share of the rate-limit budget indefinitely. Root message
only.

**Erase** (to the membership) — Removes an expired membership, emits `Erased`,
and through `Release` returns the member's rate limit to the pool. Its leaf
index stays used. Only the holder may call it: the transaction must be signed
by the membership's holder, whose native balance it declares as a signer.
Root message only.

There is no faucet and no free-registration path. A faucet is not expressible
for the native asset — no program can mint it — so balance arrives only at
genesis, over the L1 bridge, or by transfer. See
`tools/deployments/README.md` for the profile workflow.

### Rate Limits

Each registration consumes rate limit from a global pool (`current_total_rate_limit` in config). The rate limit per member must lie within the registry's own bounds, set at `Initialize` (`min_rate_limit..=max_rate_limit`; `run_setup` defaults to 100..=600, `LEZ_RLN_MIN_RATE_LIMIT` / `LEZ_RLN_MAX_RATE_LIMIT` override). Slashing returns the member's rate limit to the pool.

## Testnet deployments

Reusable on-chain deployments (one RLN tree + its wallet) are captured as
**deployment profiles** under `deployments/<name>/` and managed by the shared
tooling in [`tools/deployments/`](tools/deployments/README.md):
`provision.sh` deploys a fresh tree (`--payer` is required — it pays the deploy
fees and becomes the deployment's `payer_account`), `stage.sh` stages an
existing profile into the flat files consumers expect, and `verify.sh` guards
against guest drift. See that README for the profile format and the
run-against-existing / redeploy-fresh workflows.

`plan.sh` and `deploy.sh` are for a deployment whose ids must be known before
its chain exists, such as the registry id a network preset names: the first
computes every id from a secret, the second makes a chain hold exactly that
plan. The same README lists what to know before relying on one.

**Security note:** a profile's `storage.json` contains signing keys and may be
committed to a repo. That warning is stronger now than it was: the key it
carries no longer unlocks test tokens with no value, it unlocks an account
holding **native** balance — the same asset that pays every fee on the chain.
Treat any key in a committed profile as public, fund it only with what a run
needs, and do not reuse this pattern for any environment with real value.
