#!/usr/bin/env bash
# Pre-generate a deployment: every id it will have, before any of it is on chain.
# FEATURE: deployment-profile tooling — the planned (deterministic) entry point.
#
#   bash plan.sh --secret-file <file> --name <deployment> --reference <network> \
#                --sequencer <url> \
#                --registry <label>[:<min rate>:<max rate>][:<zone channel id>] \
#                [--registry ...] [--payer-key-file <file>] [--outdir <dir>]
#   bash plan.sh --env-file <file> --name ... (in place of the two key files)
#
# Each registry names the Zone channel on Bedrock that carries its batches: the
# channel id, 64 hex characters, as the last part of its --registry. Two
# registries of one deployment take two --registry arguments, each with its
# own id (or the same one, if one channel carries both). A registry that gives
# none takes LEZ_RLN_ZONE_CHANNEL_ID_HEX from the environment, and with that
# unset names no channel (all zeros), which plan_deployment says on stderr.
# Initialize writes the id into the config for the registry's life.
#
# The ids are a function of three things: the deployment secret (a file of 64
# hex characters, `openssl rand -hex 32`), the deployment's name, and each
# registry's label. Nothing is read from a chain or a wallet, so this runs
# before the network exists and gives the same answer every time.
#
# Two files, two jobs. --secret-file is the deployment secret: the program
# header keys, the registries' owner and the treasuries derive from it, and
# with them every id. --payer-key-file is optional and holds the account secret
# of the account that pays for the deploy: 64 hex characters too, but that
# account's own secret, not one to derive from. Without it the payer is one more key
# of the deployment secret. No id depends on the payer, so the same ids come
# out with or without it; the plan only names another account to fund.
#
# One file instead: --env-file holds both values, as LEZ_RLN_DEPLOY_SECRET
# and, optional, LEZ_RLN_PAYER_KEY (env-file.sh). It is read as text, never
# sourced, and takes the place of both flags.
#
# Writes, under <outdir> (default: this repo's deployments/):
#
#   <name>/plan.json               the whole plan; deploy.sh deploys exactly it
#   <name>-<label>/deployment.json one planned descriptor per registry
#
# A planned descriptor has the fields of a deployed one plus
# `"planned": true`, `registry_id` (logos:<reference>:<64 hex>, what a network
# preset names), `owner_account`, `tree_label` and `zone_channel_id`.
# Everything written is public: account ids, initial keys and channel ids.
# The secret never leaves its file.
#
# What a plan fixes, and what it does not:
#   - The program id, tree ids and config accounts are fixed. Nobody else can
#     deploy at that program account (the header key comes from the secret)
#     or initialize those registries (the registration program takes the tree
#     id from the account that signed Initialize).
#   - The registry parameters (rate bounds, durations, price, treasury, Zone
#     channel id) are recorded here and deploy.sh initializes with them; the
#     ids do not depend on them.
#   - The code is not part of any id. plan.json records the image id of the
#     guest binary present when it was made, and deploy.sh refuses another.
#     RLN 0.5 deploys one program, the registration program; there is no
#     merkle program.
#   - The ids hold for a LEZ that derives addresses as the pinned one does
#     (plan.json's `lez`).
#   - A name with values on record (tools/deployments/expected/<name>.json)
#     is planned only with exactly those: expected.sh. A 0.4 name (devnet-0.4)
#     is refused outright: its file records two programs.
#
# The name is part of every key the secret derives: give a rehearsal on
# another chain another name, and it shares no account with the real
# deployment. A payer key of its own is the exception: it is one account
# under every name, so do not fund it on two chains.
set -euo pipefail

usage(){ echo "usage: plan.sh (--secret-file <file> [--payer-key-file <file>] | --env-file <file>) --name <deployment> --reference <network> --sequencer <url> --registry <label>[:<min>:<max>][:<zone channel id>] [--registry ...] [--outdir <dir>]" >&2; }

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"                    # logos-lez-rln root
LEZ="$REPO/lez-rln"
. "$HERE/env-file.sh"
. "$HERE/expected.sh"
SECRET=""; PAYER_KEY=""; ENV_FILE=""; NAME=""; REFERENCE=""; SEQUENCER=""; OUTROOT="$REPO/deployments"; REGISTRIES=()
while [ $# -gt 0 ]; do case "$1" in
  --secret-file) SECRET="$2"; shift 2;;
  --payer-key-file) PAYER_KEY="$2"; shift 2;;
  --env-file) ENV_FILE="$2"; shift 2;;
  --name) NAME="$2"; shift 2;;
  --reference) REFERENCE="$2"; shift 2;;
  --sequencer) SEQUENCER="$2"; shift 2;;
  --registry) REGISTRIES+=("$2"); shift 2;;
  --outdir) OUTROOT="$2"; shift 2;;
  -h|--help) usage; exit 0;;
  *) echo "unknown arg: $1" >&2; exit 1;;
esac; done
ENVDIR=""; DRAFT=""; trap '[ -z "$ENVDIR" ] || rm -rf "$ENVDIR"; [ -z "$DRAFT" ] || rm -f "$DRAFT"' EXIT
if [ -n "$ENV_FILE" ]; then
  [ -z "$SECRET" ] && [ -z "$PAYER_KEY" ] || { echo "plan: FAIL: --env-file holds both secrets; give it without --secret-file and --payer-key-file" >&2; exit 1; }
  ENVDIR=$(mktemp -d)
  secrets_from_env_file plan "$ENV_FILE" "$ENVDIR"
  SECRET="$ENVDIR/deploy.secret"
  [ ! -f "$ENVDIR/payer.key" ] || PAYER_KEY="$ENVDIR/payer.key"
fi
[ -n "$SECRET" ] && [ -n "$NAME" ] && [ -n "$REFERENCE" ] && [ -n "$SEQUENCER" ] && [ ${#REGISTRIES[@]} -gt 0 ] || { usage; exit 1; }
[ -f "$SECRET" ] || { echo "plan: FAIL: no secret file at $SECRET (make one: (umask 077; openssl rand -hex 32 > $SECRET))" >&2; exit 1; }
if [ -n "$PAYER_KEY" ]; then
  [ -f "$PAYER_KEY" ] || { echo "plan: FAIL: no payer key file at $PAYER_KEY (make one: (umask 077; openssl rand -hex 32 > $PAYER_KEY))" >&2; exit 1; }
  # The payer's key ends up in the deployed wallet (storage.json), which is
  # handed around; the deployment secret must not be readable from there.
  ! cmp -s "$SECRET" "$PAYER_KEY" || { echo "plan: FAIL: --payer-key-file is the deployment secret; the payer needs a key of its own" >&2; exit 1; }
fi
# The reference becomes part of every registry id, and keystores file
# memberships under that id: the lez module's table takes this alphabet.
[[ "$REFERENCE" =~ ^[-_a-z0-9]{1,32}$ ]] || { echo "plan: FAIL: --reference must match [-_a-z0-9]{1,32}: $REFERENCE" >&2; exit 1; }
command -v jq >/dev/null || { echo "plan: FAIL: jq not found" >&2; exit 1; }

BIN_DIR="${LEZ_RLN_BIN_DIR:-$LEZ/target/release}"
PLAN_BIN="$BIN_DIR/plan_deployment"
[ -x "$PLAN_BIN" ] || { echo "plan: FAIL: missing $PLAN_BIN — build: (cd $LEZ && PYO3_PYTHON=\$(command -v python3) cargo build --release --bin plan_deployment)" >&2; exit 1; }

SECRET="$(cd "$(dirname "$SECRET")" && pwd)/$(basename "$SECRET")"
# Only the flag names a payer key: one inherited from the caller's shell
# would change who the plan asks a genesis to fund.
unset LEZ_RLN_PAYER_KEY_FILE
PAYER_NOTE="a key of the deployment secret"
if [ -n "$PAYER_KEY" ]; then
  PAYER_KEY="$(cd "$(dirname "$PAYER_KEY")" && pwd)/$(basename "$PAYER_KEY")"
  export LEZ_RLN_PAYER_KEY_FILE="$PAYER_KEY"
  PAYER_NOTE="the key in $PAYER_KEY"
  [ -z "$ENV_FILE" ] || PAYER_NOTE="LEZ_RLN_PAYER_KEY of $ENV_FILE"
fi
ARGS=(); for r in "${REGISTRIES[@]}"; do ARGS+=(--registry "$r"); done
export DYLD_FRAMEWORK_PATH="${DYLD_FRAMEWORK_PATH:-/Library/Developer/CommandLineTools/Library/Frameworks}"
# From lez-rln/, so the guest binary is found and its image id recorded
# (LEZ_RLN_GUEST_DIR names another directory to read it from).
RAW=$(cd "$LEZ" && LEZ_RLN_DEPLOY_SECRET_FILE="$SECRET" LEZ_RLN_DEPLOY_NAME="$NAME" "$PLAN_BIN" "${ARGS[@]}")
# Before anything is written: a deployment whose values are on record gets
# exactly those, or no plan.
DRAFT=$(mktemp); echo "$RAW" > "$DRAFT"
expected_values_check plan "$NAME" "$DRAFT" || { echo "plan: nothing was written" >&2; exit 1; }

SEQUENCER="${SEQUENCER%/}/"
PLAN_DIR="$OUTROOT/$NAME"; mkdir -p "$PLAN_DIR"
echo "$RAW" | jq --arg ref "$REFERENCE" --arg seq "$SEQUENCER" '. + {reference:$ref, sequencer:$seq}' > "$PLAN_DIR/plan.json"

COUNT=$(jq '.registries | length' "$PLAN_DIR/plan.json")
for ((i = 0; i < COUNT; i++)); do
  LABEL=$(jq -r --argjson i "$i" '.registries[$i].label' "$PLAN_DIR/plan.json")
  DEP_DIR="$OUTROOT/$NAME-$LABEL"; mkdir -p "$DEP_DIR"
  if [ -f "$DEP_DIR/deployment.json" ] && ! jq -e '.planned == true' "$DEP_DIR/deployment.json" >/dev/null; then
    echo "plan: FAIL: $DEP_DIR/deployment.json describes a deployed registry; not overwriting it" >&2; exit 1
  fi
  jq --argjson i "$i" '.registries[$i] as $r | {
      name: (.name + "-" + $r.label), planned: true,
      tree_id: $r.tree_id, sequencer: .sequencer,
      registration_program_id: .registration_program_id,
      config_account: $r.config_account,
      payer_account: .payer_account, treasury_account: $r.treasury_account,
      min_rate_limit: $r.min_rate_limit, max_rate_limit: $r.max_rate_limit,
      payer_public_key: .payer_public_key, treasury_public_key: $r.treasury_public_key,
      owner_account: .owner_account, tree_label: $r.label,
      zone_channel_id: $r.zone_channel_id,
      registry_id: ("logos:" + .reference + ":" + $r.config_account_hex)
    }' "$PLAN_DIR/plan.json" > "$DEP_DIR/deployment.json"
  echo "plan: $(jq -r .registry_id "$DEP_DIR/deployment.json")  zone channel $(jq -r .zone_channel_id "$DEP_DIR/deployment.json")  ($DEP_DIR/deployment.json)"
done

echo "plan: registration program $(jq -r .registration_program_id "$PLAN_DIR/plan.json")"
echo "plan: fund at genesis      initial key $(jq -r .payer_public_key "$PLAN_DIR/plan.json") (account $(jq -r .payer_account "$PLAN_DIR/plan.json"), $PAYER_NOTE), or pay from another account: deploy.sh --payer"
if jq -e '.registration_image_id == null' "$PLAN_DIR/plan.json" >/dev/null; then
  echo "plan: no guest binary found, so the plan holds a deploy to no particular image"
fi
KEYS_HINT="--secret-file <file>${PAYER_KEY:+ --payer-key-file <file>}"
[ -z "$ENV_FILE" ] || KEYS_HINT="--env-file <file>"
echo "plan: DONE — $PLAN_DIR/plan.json; deploy with: bash $HERE/deploy.sh --plan-dir $PLAN_DIR $KEYS_HINT"
