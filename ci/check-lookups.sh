#!/usr/bin/env bash
# Tests bin/catalog against the examples:
#   - `json` on the example catalog equals expected.json;
#   - `check` fails on every invalid catalog and shows its expected message;
#   - a few lookups give the answers a reader of catalog.yml would expect.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
catalog="$repo/bin/catalog"
examples="$repo/examples/catalog"
failures=0
fail() { echo "FAIL $*" >&2; failures=$((failures + 1)); }
run() { "$catalog" -f "$examples/catalog.yml" "$@"; }

if diff <(run json | jq -S .) <(jq -S . "$examples/expected.json") >/dev/null; then
  echo "ok   json equals expected.json"
else
  fail "json differs from expected.json"
  diff <(run json | jq -S .) <(jq -S . "$examples/expected.json") | head -20 >&2 || true
fi

for f in "$examples"/invalid/*.yml; do
  want=$(sed -n 's/^# expect-error: //p' "$f" | head -n 1)
  if out=$("$catalog" -f "$f" check 2>&1); then
    fail "$(basename "$f"): check succeeded"
  elif ! grep -qF -- "$want" <<<"$out"; then
    fail "$(basename "$f"): expected \"$want\", got: $out"
  fi
done
echo "ok   check fails on every invalid catalog with its message"

expect() { # expect <description> <needle> <command...>
  local what=$1 needle=$2; shift 2
  if out=$(run "$@" 2>&1) && grep -qF -- "$needle" <<<"$out"; then
    echo "ok   $what"
  else
    fail "$what: \"$needle\" not in output of '$*': $out"
  fi
}

expect "check summarises" "ok: 4 apps, 2 routed resources, 7 instances, 13 names, 4 sign-in registrations" check
expect "host lists a second instance on the same host" "wiki-02-prod" host apps-01
expect "host finds guests by node" "resolver-01-prod" host pve-01
expect "a short alias resolves to its instance" "alias → wiki-01-prod.svc.example.org" name wiki
expect "an instance name points at its peer" "the NetBird peer wiki-01-prod" name wiki-01-prod
expect "instance shows the ACME target" "_acme-challenge → tracker-staging-svc-example-org.acme.example.com" instance tracker-01-staging
expect "access lists what a general group reaches" "tracker-user to app-tracker (tcp)" access contractors
expect "access lists what a role's own group reaches" "wiki-admin to app-wiki (tcp)" access wiki-admin
expect "a role that opens everything says so" "machines-admin to res-machines (all)" access machines-admin
expect "app lists the roles with their groups" "user: tcp/443, user group wiki-user, also held by staff" app wiki
expect "routed lists a network by its range" "192.0.2.128/25" routed
expect "a routed device has a name and an address" "routed device → 192.0.2.50" name printer
expect "groups lists a role's group" "role admin of resource machines" groups
expect "groups lists a general group with its origin" "general, directory" groups
expect "sign-in lists redirect URIs" "https://wiki-next.svc.example.org/oauth/callback" sign-in wiki
expect "conventions are listed" "staging: {app}-{env}" conventions
expect "hosts lists guest nodes" "pve-02 (guest node)" hosts
expect "--json answers in JSON" '"vm_id": 202' --json instance resolver-02-prod

if out=$(run app nope 2>&1); then fail "app nope: succeeded"; else echo "ok   unknown names fail: $out"; fi

# The caller's environment must not change the answer: tofu settings meant for
# other roots, and a CDPATH that makes `cd` print where it went.
if out=$(TF_CLI_ARGS="-no-such-flag" TF_CLI_ARGS_plan="-var x=1" run check 2>&1) && grep -qF "ok: 4 apps" <<<"$out"; then
  echo "ok   the caller's TF_CLI_ARGS do not reach the evaluation"
else
  fail "TF_CLI_ARGS reached the evaluation: $out"
fi
if out=$(cd "$repo" && CDPATH="$repo" bash bin/catalog -f examples/catalog/catalog.yml check 2>&1) && grep -qF "ok: 4 apps" <<<"$out"; then
  echo "ok   a CDPATH of the caller changes nothing"
else
  fail "CDPATH changed the answer: $out"
fi
# A PATH with everything the command uses but column.
tools=$(mktemp -d)
trap 'rm -rf "$tools"' EXIT
for tool in bash env sed dirname basename mktemp rm cat tofu jq; do ln -s "$(command -v "$tool")" "$tools/$tool"; done
if out=$(PATH="$tools" run check 2>&1); then
  fail "check succeeded without column: $out"
elif grep -qF "catalog: needs column" <<<"$out"; then
  echo "ok   a missing tool is named"
else
  fail "a missing tool is not named: $out"
fi

if ((failures)); then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "all lookup checks passed"
