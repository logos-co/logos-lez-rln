#!/usr/bin/env bash
# The two secrets of a planned deployment, read from one env file.
# FEATURE: deployment-profile tooling — sourced by plan.sh and deploy.sh.
#
#   LEZ_RLN_DEPLOY_SECRET=<64 hex>    the deployment secret (--secret-file)
#   LEZ_RLN_PAYER_KEY=<64 hex>        optional: the payer's account secret (--payer-key-file)
#
# The file is read as text and never sourced: nothing in it runs. A line is
# NAME=VALUE, optionally after `export`, with the value in quotes or a
# `# comment` after it; every other line is skipped. Each name counts once,
# and a value that is not 64 hex characters is refused, an empty one
# included: leave the payer line out for the deployment secret's own payer.
# A file its group or others can read is refused.
#
# The values never enter the environment or a command line: the tools read
# key files, so each value goes to a file of its own in <dir>, which the
# caller makes private (mktemp -d) and removes when it exits.
#
#   secrets_from_env_file <tag> <env file> <dir>
#
# writes <dir>/deploy.secret and, when the file names a payer key,
# <dir>/payer.key, in lowercase. An error names the file and the variable,
# never a value.

secrets_from_env_file(){
  local tag="$1" file="$2" dir="$3" line name value mode secret="" payer=""
  local named='^[[:space:]]*(export[[:space:]]+)?(LEZ_RLN_DEPLOY_SECRET|LEZ_RLN_PAYER_KEY)[[:space:]]*=(.*)$'
  local hex64="^[[:space:]]*[\"']?([0-9a-fA-F]{64})[\"']?([[:space:]]+#.*)?[[:space:]]*\$"
  [ -f "$file" ] || { echo "$tag: FAIL: no env file at $file" >&2; return 1; }
  mode=$(ls -Lld "$file")
  [ "${mode:4:6}" = "------" ] || { echo "$tag: FAIL: $file is readable by more than its owner (chmod 600 it)" >&2; return 1; }
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    [[ "$line" =~ $named ]] || continue
    name="${BASH_REMATCH[2]}"; value="${BASH_REMATCH[3]}"
    [[ "$value" =~ $hex64 ]] || { echo "$tag: FAIL: $name in $file is not 64 hex characters" >&2; return 1; }
    value="${BASH_REMATCH[1]}"
    if [ "$name" = LEZ_RLN_DEPLOY_SECRET ]; then
      [ -z "$secret" ] || { echo "$tag: FAIL: $file names $name twice" >&2; return 1; }
      secret="$value"
    else
      [ -z "$payer" ] || { echo "$tag: FAIL: $file names $name twice" >&2; return 1; }
      payer="$value"
    fi
  done < "$file"
  [ -n "$secret" ] || { echo "$tag: FAIL: $file names no LEZ_RLN_DEPLOY_SECRET" >&2; return 1; }
  secret=$(printf '%s' "$secret" | tr 'A-F' 'a-f')
  if [ -n "$payer" ]; then
    payer=$(printf '%s' "$payer" | tr 'A-F' 'a-f')
    # The payer's key is stored in the deployed wallet (storage.json), which
    # is handed around; the deployment secret must not be readable from there.
    [ "$payer" != "$secret" ] || { echo "$tag: FAIL: LEZ_RLN_PAYER_KEY in $file is the deployment secret; the payer needs a key of its own" >&2; return 1; }
  fi
  (
    umask 077
    printf '%s\n' "$secret" > "$dir/deploy.secret"
    [ -z "$payer" ] || printf '%s\n' "$payer" > "$dir/payer.key"
  )
}
