#!/usr/bin/env bash
# The values a named deployment is expected to have.
# FEATURE: deployment-profile tooling — sourced by plan.sh and deploy.sh.
#
# tools/deployments/expected/<name>.json states, under `plan`, what a plan of
# that name must say: any key of plan.json, and under `registries` any key of
# a registry, matched by label; the labels themselves must be the same set. A
# key the file does not hold is a run's own and is not checked: the payer, the
# reference, the sequencer. A deployment with no such file is not checked.
#
#   expected_values_file <deployment name>      prints the file's path, or nothing
#   expected_values_check <tag> <deployment name> <plan json>
#
# The check returns 1, after naming every value that differs, for a plan that
# is not the expected one.

EXPECTED_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/expected"

expected_values_file(){
  [ ! -f "$EXPECTED_DIR/$1.json" ] || echo "$EXPECTED_DIR/$1.json"
}

expected_values_check(){
  local tag="$1" name="$2" plan="$3" file differences
  file=$(expected_values_file "$name")
  [ -n "$file" ] || return 0
  jq -e --arg n "$name" '.format == "lez-rln-expected-deployment" and .version == 1 and .name == $n and (.plan | type == "object")' "$file" >/dev/null \
    || { echo "$tag: FAIL: $file is not the expected values of deployment '$name' (format lez-rln-expected-deployment, version 1)" >&2; return 1; }
  differences=$(jq -rn --slurpfile expected "$file" --slurpfile plan "$plan" '
    $expected[0].plan as $e | $plan[0] as $p
    | ( $e | to_entries[] | select(.key != "registries") | select($p[.key] != .value)
        | "  \(.key): expected \(.value | tojson), this run gives \($p[.key] | tojson)" ),
      ( ($e.registries // [] | map(.label) | sort) as $want | ($p.registries | map(.label) | sort) as $got
        | select($want != $got) | "  registries: expected the labels \($want | tojson), this run gives \($got | tojson)" ),
      ( ($e.registries // [])[] as $er | ($p.registries[] | select(.label == $er.label)) as $pr
        | $er | to_entries[] | select($pr[.key] != .value)
        | "  \($er.label).\(.key): expected \(.value | tojson), this run gives \($pr[.key] | tojson)" )') \
    || { echo "$tag: FAIL: cannot compare with $file" >&2; return 1; }
  if [ -n "$differences" ]; then
    echo "$tag: FAIL: these are not the values expected of deployment '$name' ($file):" >&2
    echo "$differences" >&2
    echo "$tag: the deployment secret, the name and the registry labels decide the ids, the --registry arguments and the LEZ_RLN_* variables the parameters, the guest binaries the image ids" >&2
    return 1
  fi
  echo "$tag: the values are the ones expected of deployment '$name'"
}
