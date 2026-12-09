# Deployment profiles (shared tooling)

Canonical home for the RLN deployment layer. Every sim that vendors `logos-lez-rln`
(mix_lez_chat, mixnet-logos-core, the dst-libp2p Docker pipeline, …) calls these
scripts instead of re-implementing staging.

A **deployment** = one on-chain RLN instance, fully captured by two files:

```
deployments/<name>/
  deployment.json   # tree_id + sequencer + the registration program id + derived config + payer/treasury
  storage.json      # the wallet (holds the payer's keypair); unencrypted, written by a v0.4.0 wallet
```

**RLN 0.5 deploys one program.** The registration program keeps no tree: it
gives each registration the next leaf index and emits one event per action,
and readers (the RLN zone; `zone_stub` on a local chain) rebuild the depth-20
tree from the events. There is no merkle program, so a plan, a descriptor and
`env.sh` name `registration_program_id` alone; `merkle_program_id`,
`merkle_image_id`, `tree_main_account` and `LEZ_RLN_MERKLE_PROGRAM_ID` are
gone. The live 0.4 deployment keeps its two programs and its record
(`expected/devnet-0.4.json`, unchanged); `plan.sh` and `deploy.sh` refuse to
hold a 0.5 plan to it. The 0.5 testnet deployment is named `testnet-0.5` and
has no expected file yet. Never plan 0.5 under a 0.4 name: the same secret and
name derive the same program header account, which the 0.4 program already
holds, immutable, so that deploy can only be refused.

`deployment.json`:

```json
{
  "name": "<name>",
  "tree_id": "<64 hex>",
  "sequencer": "<url>",
  "registration_program_id": "<64 hex>",
  "config_account": "<base58>",
  "payer_account": "<base58>",
  "treasury_account": "<base58>",
  "min_rate_limit": 100,
  "max_rate_limit": 600,
  "payer_public_key": "<66 hex>",
  "treasury_public_key": "<66 hex>",
  "owner_account": "<base58>",
  "tree_label": "<label>",
  "zone_channel_id": "<64 hex>"
}
```

A descriptor written by `plan.sh` / `deploy.sh` also carries `registry_id`
(`logos:<network>:<64 hex of the config account>`, what a network preset
names) and, until it is deployed, `"planned": true`.

**A registry names its Zone channel.** `zone_channel_id` is the id of the
channel on Bedrock that carries the registry's batches. `Initialize` writes it
into the config, where a reader of the registry finds it, and it stays for the
registry's life; the program itself never reads it, and no id depends on it.
All zeros means the registry names no channel, which is what a registry gets
when none is given: fine on a local chain with no zone behind it, permanent
everywhere. Several registries may name the same channel.

**A tree id is not chosen.** A registry belongs to the account that signed its
`Initialize` (`owner_account`), and its tree id is what the registration
program makes of that account and a label:
`SHA-256("tree" ‖ owner ‖ label)`, label zero-padded to 32 bytes. Nobody else
can initialize that registry, and the same owner and label always name the
same one. Descriptors from before this rule name neither field; they describe
registries of the earlier program.

**The program id is recorded, not derived.** A program's account id is the header account its
deployer created and signed in `run_setup`; it is not a function of the guest `.bin`.
`run_setup` writes it to `~/.logos-lez-rln/programs_<tree_hex>.json`, `provision.sh`
copies it into `registration_program_id`, and `stage.sh`'s `env.sh` exports it as
`LEZ_RLN_REGISTRATION_PROGRAM_ID`, which every tool reads in preference to the record.

`tree_id` and the registration program id together determine `config`, a **derived** PDA of
`(registration_program_id, tree_id)`; `payer_account` is a **pointer
into the wallet**. `treasury_account` is neither — it is a plain account created at
provisioning time, so the descriptor is the only record of where a registry's revenue
accrues. A stale `config` can't silently disagree with the ids (`verify.sh`). All scripts are
bash+jq (no Python) so they run in-sim and in image builds.

## Paying for a membership

There is one asset and one way to pay. A membership costs
`rate_limit x price_per_unit` of **native** balance, debited from the account that
signs the `Register` transaction — which is also that transaction's fee payer.
One account, one balance, no holding to derive and nothing to claim first.

That account is `payer_account`, and it must already hold native balance:
**no program can mint native**, so it arrives at genesis (`mint_payer` prints the
payer's id and initial key, the key type byte `00` followed by the account's
32-byte key commitment, 66 hex characters; `dev.sh`'s `LEZ_RLN_GENESIS_FUND`
takes the initial key), over the L1 bridge, or by a transfer from something already funded
(`fund_account`; an account that has never existed on chain is credited by
`--to-public-key`). Budget roughly
`rate_limit x price_per_unit + 6.5e8` per registration — the fee reserve dwarfs
the price, so an account sized only for the price cannot transact at all.

The account that pays for a registration is recorded in the membership as its
**holder**, and from then on only the holder may renew it (`Extend`, at the
registration price again) or erase it once it has expired (`Erase`): both
transactions must be signed by the holder, so `extend_member` and
`erase_member` need the wallet that holds its key and `LEZ_RLN_PAYER` naming
it. `Slash` is open to whoever holds the identity secret. The program takes
`Register`, `Extend`, `Erase` and `Slash` only as the root message of a
transaction, never from another program.

There is no funding policy to choose any more, and no free-registration quota:
the RLNTOK payment token, the RLNREC credit token, the faucet and `RegisterFree`
were all removed together. A descriptor carrying `funding`, `supply_holding` or
`payment_account` predates that change and is not merely stale — its config
account belongs to a program that no longer exists, and every offset in it
decodes to something plausible and wrong. `stage.sh` refuses it.

## Consumer contract

```bash
bash tools/deployments/stage.sh <deployment_dir> <out_dir>
```

Emits the flat files `run_setup`/`register_member`/node daemons already expect
(`storage.json.seed`, `wallet_config.json`, `config_account.txt`,
`payer_account.txt`, `treasury_account.txt`, `env.sh`). `env.sh` exports
`LEE_WALLET_HOME_DIR`, `LEZ_RLN_TREE_ID_HEX`, `LEZ_RLN_PAYER` and the program id.
Requires the program id as a 64-hex field, asserts the wallet has
`key_chain.accounts`, and that it actually contains the descriptor's payer account —
a mismatched wallet fails at stage time, not at runtime. The treasury is only ever
credited, so no wallet need hold it.

## Workflows

**Run against an existing deployment** — drop a `deployments/<name>/` in and `stage.sh` it.

**Redeploy fresh** (needs `run_setup` + `derive_accounts` built):
```bash
(cd lez-rln && PYO3_PYTHON=$(command -v python3) cargo build --release --bin run_setup --bin derive_accounts)

# fresh wallet. --payer is required: it pays the deploy fees, becomes the
# deployment's payer_account and, unless LEZ_RLN_REGISTRY_OWNER names another
# account of the wallet, owns the registry. Deploy and init transactions declare
# their simulated gas plus 25%, so the payer's balance must cover that x base fee.
# The registry's label defaults to the name; the tree id is read back.
bash tools/deployments/provision.sh --name my-run --payer <account-id>

# reuse a program already on the chain: export its header id first.
LEZ_RLN_REGISTRATION_PROGRAM_ID=<64hex> \
  bash tools/deployments/provision.sh --name my-run --payer <account-id>

# a registry with its own rate-limit range (config state, per registry; the
# defaults are 100..=600). deployment.json records it as min_rate_limit /
# max_rate_limit.
LEZ_RLN_MIN_RATE_LIMIT=20 LEZ_RLN_MAX_RATE_LIMIT=100 \
  bash tools/deployments/provision.sh --name mix --payer <account-id>

# a registry a zone is to read: name its Zone channel (the channel id, 64 hex).
# deployment.json records it as zone_channel_id; unset, the registry names none.
LEZ_RLN_ZONE_CHANNEL_ID_HEX=<64hex> \
  bash tools/deployments/provision.sh --name my-run --payer <account-id>

# reuse another sim's wallet (shared accounts), a label of its own, write into a consumer repo:
bash tools/deployments/provision.sh --name shared --payer <account-id> --label shared-2 \
     --adopt-wallet /path/to/other/storage.json --outdir /path/to/consumer/deployments
```

## Planned deployments — ids known before the chain exists

`provision.sh` learns a deployment's ids by deploying it. `plan.sh` computes
them first, from a secret, and `deploy.sh` then makes a chain hold exactly
that plan. This is how a network preset can name a registry before the
network is up.

```bash
(cd lez-rln && PYO3_PYTHON=$(command -v python3) cargo build --release \
   --bin plan_deployment --bin deploy_plan --bin derive_accounts)

# once: the deployment secret. Keep it; never commit it.
(umask 077; openssl rand -hex 32 > ~/secrets/testnet-x.secret)
# optional: a payer key of its own (see "Two files" below)
(umask 077; openssl rand -hex 32 > ~/secrets/testnet-x.payer)

# any time, no chain needed: every id, as public descriptors
bash tools/deployments/plan.sh --secret-file ~/secrets/testnet-x.secret \
     --payer-key-file ~/secrets/testnet-x.payer \
     --name testnet-x --reference <network> --sequencer <url> \
     --registry relay:100:600:<relay zone channel id> \
     --registry mix:20:100:<mix zone channel id>

# when the chain is up and the payer is funded
bash tools/deployments/deploy.sh --plan-dir deployments/testnet-x \
     --secret-file ~/secrets/testnet-x.secret \
     --payer-key-file ~/secrets/testnet-x.payer --check    # checks only
bash tools/deployments/deploy.sh --plan-dir deployments/testnet-x \
     --secret-file ~/secrets/testnet-x.secret \
     --payer-key-file ~/secrets/testnet-x.payer
```

`plan.sh` writes `deployments/<name>/plan.json` and one planned descriptor per
registry, `deployments/<name>-<label>/deployment.json`, with the `registry_id`
a preset needs. `deploy.sh` turns each into a deployed
`{deployment.json, storage.json}`.

**Each registry gets its Zone channel from its own `--registry`.** The
argument is `<label>[:<min rate>:<max rate>][:<zone channel id>]`, the channel
id 64 hex characters, so the two registries of one deployment name two
channels (or the same one twice). A registry whose argument ends without a
channel id takes `LEZ_RLN_ZONE_CHANNEL_ID_HEX` from `plan.sh`'s environment,
and with that unset names no channel, which `plan.sh` says on stderr.
`plan.json` records the id per registry (`registries[].zone_channel_id`) and
`deploy.sh` initializes with exactly that: it reads no variable for it, and
refuses a registry it finds initialized with another channel. A `plan.json`
written before registries named a channel has no such field and is refused;
run `plan.sh` again with the same arguments, which gives the same ids.

Every transaction of a deploy costs one poll interval, 30 s by default,
whatever the block time: the wallet sleeps that long before it looks for the
transaction again. On a local chain pass its block time
(`deploy.sh --poll-interval 1s`).

**Two files.** `--secret-file` is the deployment secret: the program header
keys, the registries' owner and the treasuries derive from it, and with them
every id. `--payer-key-file` is optional and holds the account secret of the
account that pays, 64 hex characters like the secret, but the secret itself:
nothing is derived from it, so it can be the key of an account that is
already funded. Without it the payer is one more key the deployment secret
derives. The ids are the same either way; the plan only names another
`payer_account` / `payer_public_key` to fund, and `deploy.sh` needs the same
file to sign with. The two files must differ: the payer's key is stored in
the deployed `storage.json`. The same 64 hex characters name a different
account on each LEZ line, so a payer key file funded for a plan made on the
v0.4.0-rc3 line is another, unfunded account here.

**Ids differ between LEZ lines.** A plan made on this line (LEZ v0.4.0) for a
secret, name and label gives other ids than the plan the v0.4.0-rc3 line gives
for the same ones, because each line derives its keys and accounts with its
own LEZ and builds its guest programs against it. A plan is only good on the
line that made it.

**The tools sign for LEZ v0.4.1 chains.** A chain of an earlier v0.4.0 tag has
the same ids but refuses these tools with "Method not found", before anything
is spent. `--check` only reads, and does not notice.

**Or one env file.** `--env-file <file>` takes the place of both flags, on
`plan.sh` and on `deploy.sh`:

```bash
# ~/secrets/testnet-x.env, mode 600
LEZ_RLN_DEPLOY_SECRET=<64 hex>
LEZ_RLN_PAYER_KEY=<64 hex>        # optional; leave the line out for the secret's own payer
```

```bash
bash tools/deployments/plan.sh --env-file ~/secrets/testnet-x.env \
     --name testnet-x --reference <network> --sequencer <url> \
     --registry relay:100:600:<relay zone channel id> \
     --registry mix:20:100:<mix zone channel id>
bash tools/deployments/deploy.sh --plan-dir deployments/testnet-x \
     --env-file ~/secrets/testnet-x.env
```

The file is read as text and never sourced, so nothing in it runs, and other
names in it are skipped (`tools/deployments/env-file.sh`). Refused: a value
that is not 64 hex characters, a name given twice, a payer key equal to the
secret, and a file its group or others can read. The values are not exported
and are on no command line: each goes to an owner-only file in a temporary
directory, which the tools read as they read the two key files and which is
removed when the script exits. A script that is killed leaves that directory
behind.

**Handing a deployment to someone else.** Two things travel: the public plan
and the env file. Both values in the file are random. The first is the
deployment secret: the program header key, the owner and the treasuries
derive from it. The second is the account secret of the payer, an ordinary LEZ
account, funded by the initial key `plan.sh` prints:

```bash
(umask 077; set -C; printf 'LEZ_RLN_DEPLOY_SECRET=%s\nLEZ_RLN_PAYER_KEY=%s\n' \
   "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > ~/secrets/testnet-x.env)
```

`set -C` refuses a file that exists: its payer may hold funds. The two
values cannot be one, and the second line can be left out: the payer is then
one more key of the secret, another account under each name.

Plan with it, then send `deployments/<name>/plan.json` (public: these are the
values to expect) and, over a private channel, the env file. The other side
needs this repo at the same commit, the three tools built, and the guest
binary built as the top-level `README.md` says: it is not in the repo, and
`plan.json` names its image id. Then:

```bash
bash tools/deployments/deploy.sh --plan-dir deployments/<name> --env-file <file> --check
bash tools/deployments/deploy.sh --plan-dir deployments/<name> --env-file <file>
```

The chain ends up holding that plan, or the run refuses before it sends
anything: a `plan.json` the secret does not derive, another guest image, a
planned account that holds something else, a payer that is not funded there.
The registry parameters are the plan's, whatever their environment says. The
`storage.json` a deploy writes is a key file (the payer, the owner, the
treasuries): hand it on as carefully as the env file.

**A deployment whose values are on record.** `tools/deployments/expected/<name>.json`
states what a plan of that name must say, and both scripts hold a run to it:
`plan.sh` before it writes anything, `deploy.sh` before it asks the chain
anything (`tools/deployments/expected.sh`). A run that gives another program
id, config account, tree id, owner, treasury, rate bound, price, duration,
Zone channel id (when the file holds one) or guest image is refused with
every difference named: another secret, another
label, a parameter changed by an argument or by a `LEZ_RLN_*` variable, a
guest binary that is missing or is not the recorded one. `--allow-image-change`
is refused for it too. The payer, the reference and the sequencer are a run's
own and are not on record, so the same deployment is planned for any chain
and paid by any account.

`expected/devnet-0.4.json` is the RLN 0.4 testnet deployment: the ids and the
two program images the chain holds, taken from its read-back
(`deployed.json`), with memberships active for 90 days. It records a merkle
program, and these tools plan none, so a plan under that name is refused as
one of another release, before any value is compared. It is kept as the
record of what is live, for the 0.4 tools.

To record another deployment, plan it once and keep the fields that must not
move:

```bash
jq '{format: "lez-rln-expected-deployment", version: 1, name: .name,
     plan: ({registration_program_id, registration_program_account, registration_image_id,
             owner_account, owner_public_key, registries})}' \
   deployments/<name>/plan.json > tools/deployments/expected/<name>.json
```

A name with no file is planned and deployed unchecked.

**Where the ids come from.** Every key derives from the secret, the name and
a role (`lez-rln/src/rln/deploy_keys.rs`). A program lives at the account its
header key signs for, the registries' owner is another derived key, and a
tree id is the owner's under the registry's label. So:

```
registry id = PDA(registration program, "config", tree id)
            = f(secret, name, label)
```

Nothing of the chain goes into it — no chain id, genesis or block — and
nothing of the code: a program's id is its header account, whatever image is
deployed there.

**What to know before relying on a plan.**

- *The secret is the deployment.* Lost before the deploy, the planned ids can
  never be reached. Leaked before the deploy, someone else can deploy their
  code at your program account or initialize your registries. After the
  deploy the header key is spent (the program is immutable), and the
  owner key can only make further registries of its own.
- *Mistakes are permanent.* A program is deployed immutable and `Initialize`
  is one-shot. `deploy.sh` therefore checks every planned account before it
  sends anything and refuses to continue past anything unexpected; use
  `--check` first. A program fix after launch means a new name, new ids and a
  new preset.
- *A header key signs only its own deploy.* The tools never use it for
  anything else, and neither should you: a signature authorizes the actors the
  transaction declares as signers.
- *Parameters are not part of the id.* Rate bounds, durations, price,
  treasury and Zone channel id are in `plan.json`, and `deploy.sh` initializes
  with exactly those and reads them back; changing them does not change the
  id. A preset's rate limit has to lie inside the planned bounds.
- *The code is not part of the id.* `plan.json` records the image id of the
  guest binary present when it was made, and `deploy.sh` refuses another
  unless told `--allow-image-change`. `LEZ_RLN_GUEST_DIR` names the directory
  of the `rln_registration.bin` the tools read, in place of
  `lez-rln/methods/guest/target/riscv32im-risc0-zkvm-elf/docker/`.
- *A name is one deployment.* The name is part of every key the secret
  derives, so a rehearsal under another name shares no account with the real
  one. Use that: a LEZ transaction names no chain, so one signed on a
  rehearsal chain could be replayed where the same accounts are funded. A
  payer key of its own is one account under every name: fund it on one chain
  only, or its rehearsal transactions can be replayed at its expense.
- *A reset chain reproduces the same ids,* which keeps presets valid but
  leaves every keystore holding memberships the new chain does not have.
  Clear them, or plan the reset under a new name.
- *The ids hold for the pinned LEZ* (`plan.json`'s `lez`): a LEZ that derives
  account ids, PDAs or program addresses differently gives other ids.
  `deploy.sh` recomputes the plan with the build it runs and refuses a
  `plan.json` that differs.
- *Funding.* The plan names a payer and its initial key (the key type byte
  `00` and the account's 32-byte key commitment, 66 hex characters), for a
  genesis to fund: the key in `--payer-key-file`, else one derived from the secret. Any
  other funded account can pay instead: name it with `--payer` and give its
  key as a key file (`--payer-key-file`) or in a wallet (`--adopt-wallet`).
  No id depends on who pays, and `deploy.sh` refuses a payer it holds no key
  for before it sends anything.
- *One sender per payer.* A transaction names its payer's nonce, read from
  the chain when it is sent. A payer key that something else sends from
  during the deploy (a relay, another deploy) can lose a transaction to it;
  the run stops, and running `deploy.sh` again finishes it.

## verify.sh — descriptor consistency guard

```bash
bash tools/deployments/verify.sh deployments/<name>
```

Re-derives `config_account` from the descriptor's `registration_program_id` and `tree_id`
(via `derive_accounts`, reusing the real PDA math) and diffs the descriptor's cache. When
the descriptor names `owner_account` and `tree_label`, the tree id must be the one that
owner holds under that label. A planned descriptor passes without a wallet. If
`~/.logos-lez-rln/programs_<tree_hex>.json` exists it must name the descriptor's
program id; otherwise that cross-check is skipped and says so. Then it runs `stage.sh`'s
wallet binding. A program id cannot be re-derived from the guest binary, so this does not
detect a rebuilt guest: `run_setup` checks that the program header carries the local
binary's image id when it deploys or reuses the program.
Staging itself trusts the descriptor (so it needs no toolchain); `verify.sh` is the
dev/CI gate that keeps the cached `config` honest.
