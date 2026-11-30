#!/usr/bin/env bash
# Checks the example register and bin/secrets:
#   - examples/secrets/secrets/register.yml passes the JSON Schema;
#   - every examples/secrets/invalid/*.yml
#       fails `tofu plan` (against invalid/inventory.json) with the message in
#       its "# expect-error:" header,
#       passes or fails the JSON Schema as its "# schema:" header says
#         (valid = only the module catches it: a cross-field rule),
#       and has a run in the module's tofu test file;
#   - bin/secrets, on a copy of the example in a new git repository with a
#     fixed commit date: `json` equals expected.json (so the keys and dates it
#     reads from the SOPS files and their history are the ones in
#     inventory.json), lookups answer, credentials kept elsewhere (also.json)
#     join them, `audit` compares with the listings in listings/, and each
#     change that should break a rule or an audit does.
#
# Needs tofu, jq, git and check-jsonschema (CHECK_JSONSCHEMA overrides the
# command, e.g. "pipx run check-jsonschema==0.33.0"). No sops, no key: the
# example's files are only read, never decrypted.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
examples="$repo/examples/secrets"
schema="$repo/schema/secrets.v1.schema.json"
tests="$repo/tofu/modules/secrets/tests/secrets.tftest.hcl"
secrets="$repo/bin/secrets"
read -r -a check_jsonschema <<<"${CHECK_JSONSCHEMA:-check-jsonschema}"

failures=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL $*" >&2; failures=$((failures + 1)); }

header() { sed -n "s/^# $1: //p" "$2" | head -n 1; }
schema_ok() { "${check_jsonschema[@]}" --schemafile "$schema" "$1" >/dev/null 2>&1; }

# ── The register and the invalid registers ──────────────────────────────────
tofu -chdir="$examples" init -input=false -backend=false >/dev/null

if schema_ok "$examples/secrets/register.yml"; then
  echo "ok   register.yml passes the schema"
else
  fail "register.yml does not pass the schema"
  "${check_jsonschema[@]}" --schemafile "$schema" "$examples/secrets/register.yml" || true
fi

for f in "$examples"/invalid/*.yml; do
  name=$(basename "$f")
  want_error=$(header expect-error "$f")
  want_output=$(header expect-output "$f")
  want_schema=$(header schema "$f")
  if [[ -z $want_error || -z $want_output || -z $want_schema ]]; then
    fail "$name: needs expect-error, expect-output and schema headers"
    continue
  fi

  if out=$(tofu -chdir="$examples" plan -input=false -json -var "register_file=invalid/$name" \
    -var inventory_file=invalid/inventory.json 2>"$tmp/stderr"); then
    fail "$name: plan succeeded"
    continue
  fi
  details=$(jq -Rr 'fromjson? | select(.type == "diagnostic" and .diagnostic.severity == "error") | .diagnostic.detail' <<<"$out")
  [[ ! -s $tmp/stderr ]] || details+=$'\n'"$(cat "$tmp/stderr")"
  if grep -qF -- "$want_error" <<<"$details"; then
    echo "ok   $name fails the plan: $want_error"
  else
    fail "$name: expected \"$want_error\", got: $details"
  fi

  if schema_ok "$f"; then got_schema=valid; else got_schema=invalid; fi
  if [[ $got_schema == "$want_schema" ]]; then
    echo "ok   $name is $got_schema for the schema"
  else
    fail "$name: schema says $got_schema, header says $want_schema"
  fi

  run="invalid_$(basename "$name" .yml | tr - _)"
  if ! grep -q "run \"$run\"" "$tests" ||
    ! awk -v run="run \"$run\"" -v want="expect_failures = [output.$want_output]" \
      'index($0, run) { inside = 1 } inside && index($0, want) { found = 1 } inside && /^}/ { inside = 0 } END { exit !found }' "$tests"; then
    fail "$name: no run \"$run\" expecting output.$want_output in $(basename "$tests")"
  fi
done

# ── bin/secrets on a copy of the example ────────────────────────────────────
# A repository of its own, so the dates come from this commit and not from
# the kit's history.
copy="$tmp/example"
mkdir "$copy"
(cd "$examples" && tar -cf - --exclude .terraform --exclude .terraform.lock.hcl .) | (cd "$copy" && tar -xf -)
export SECRETS_TODAY=2026-12-01
commit() { # commit <date> <message>
  git -C "$copy" add -A
  GIT_AUTHOR_DATE="$1T12:00:00+00:00" GIT_COMMITTER_DATE="$1T12:00:00+00:00" \
    git -C "$copy" -c user.name=ci -c user.email=ci@example.org commit -q -m "$2"
}
git -C "$copy" init -q
commit 2026-06-01 example
run() { (cd "$copy" && "$secrets" "$@"); }

if diff <(run json | jq -S 'del(.files)') <(jq -S . "$examples/expected.json") >/dev/null; then
  echo "ok   json equals expected.json"
else
  fail "json differs from expected.json"
  diff <(run json | jq -S 'del(.files)') <(jq -S . "$examples/expected.json") | head -20 >&2 || true
fi

expect() { # expect <description> <needle> <command...>
  local what=$1 needle=$2; shift 2
  if out=$(run "$@" 2>&1) && grep -qF -- "$needle" <<<"$out"; then
    echo "ok   $what"
  else
    fail "$what: \"$needle\" not in output of '$*': $out"
  fi
}
expect_failure() { # expect_failure <description> <needle> <command...>
  local what=$1 needle=$2; shift 2
  if out=$(run "$@" 2>&1); then
    fail "$what: '$*' succeeded: $out"
  elif grep -qF -- "$needle" <<<"$out"; then
    echo "ok   $what"
  else
    fail "$what: \"$needle\" not in output of '$*': $out"
  fi
}

expect "check summarises" "ok: 7 credentials, 9 keys in 2 SOPS files, 5 issuers" check
expect "files lists the keys of a SOPS file" "SYNC_NETBIRD_TOKEN, TF_VAR_cloud_token, TF_VAR_dns_token" files
expect "list shows the expiry in days" "2027-06-01 (182 days)" list
expect "list shows who an account belongs to" "user (alex)" list
expect "show finds a credential by one of its keys" "credential backup_s3" show backup_s3_secret_key
expect "show fills in the issuer's way to renew" "Project production → Security → API tokens → backup" show backup_s3
expect "show says how to store the new value" "then:     sops edit group_vars/all.sops.yaml" show backup_s3
expect "a credential's own renew replaces the issuer's" "restic key add" show backup_repo_password
expect "{keys} names the keys" "store it as site_licence_key" show site_licence_key
expect "due is quiet when nothing expires soon" "nothing expires within 30 days" due
expect_failure "due fails when something expires" "in 182 days" due 200
expect "person lists what hangs on a personal account" "registry_pull" person alex
expect "ics has an event per expiry" "DTSTART;VALUE=DATE:20270601" ics
expect "ics sets the reminder" "TRIGGER:-P14D" ics 14
expect "--json answers in JSON" '"label": "sync-2026"' --json show SYNC_NETBIRD_TOKEN
expect_failure "unknown names fail" 'no credential or key "nope"' show nope

# Credentials kept elsewhere: what OpenTofu makes and rotates.
expect "--also counts them apart" "7 credentials, 9 keys in 2 SOPS files, 5 issuers, 2 kept elsewhere" --also also.json check
expect_failure "--also adds them to due, the timestamp cut to a date" "netbird_setup_key  2026-12-20  in 19 days" --also also.json due
expect "--also adds them to list" "netbird_sync_rotating  netbird   sync" --also also.json list
expect "show says where one is and how it is renewed" "netbird_setup_key in tofu state: netbird_setup_key.hosts" --also also.json show netbird_setup_key
expect "ics has their expiries" "DTSTART;VALUE=DATE:20261220" --also also.json ics
also() { printf '%s\n' "$1" >"$tmp/also.json"; }
also '{"wiki_sso": {"issuer": "directory", "expires": "2027-03-01"}}'
expect_failure "one of an undeclared issuer fails" "issuer must be declared under issuers: wiki_sso: directory" --also "$tmp/also.json" check
also '{"backup_s3_secret_key": {"issuer": "netbird", "expires": "2027-03-01"}}'
expect_failure "one with a name of the register fails" "must not have the name of a credential or a key in the register: backup_s3_secret_key" --also "$tmp/also.json" check
also '{"sync_again": {"issuer": "netbird", "account": "sync", "label": "sync-2026", "expires": "2027-03-01"}}'
expect_failure "one with a label of the register fails" "a label must be unique on its account: netbird/sync: sync-2026 (SYNC_NETBIRD_TOKEN, sync_again)" --also "$tmp/also.json" check
also '{"netbird_setup_key": {"issuer": "netbird", "expires": "next year"}}'
expect_failure "one without a date fails" "also.netbird_setup_key.expires: next year" --also "$tmp/also.json" check
also '{"netbird_setup_key": "2026-12-20"}'
expect_failure "a file of another shape is refused" "must be {" --also "$tmp/also.json" check

# The audit: the register and also.json against what the issuers list.
audit() { run --also also.json audit "$@"; }
listing() { printf '%s\n' "$1" >"$tmp/listing.json"; }
if out=$(audit listings/netbird.json listings/registry.json 2>&1); then
  echo "ok   audit passes on the example's listings"
  for needle in \
    "sync          sync-2026  2027-06-01     SYNC_NETBIRD_TOKEN     ok" \
    "sync          rotating   2027-03-01     netbird_sync_rotating  ok" \
    "alex          laptop     2027-01-15     -                      other account" \
    "netbird_setup_key      not compared (no account or label)" \
    "3 credentials          no listing, compare by hand, last checked 2026-06-01" \
    "alex-example  pull       -              registry_pull          ok"; do
    if grep -qF -- "$needle" <<<"$out"; then echo "ok   audit says: $needle"; else fail "audit: \"$needle\" not in: $out"; fi
  done
  grep -qE '^(self|vendor) ' <<<"$out" && fail "audit lists an issuer without accounts: $out"
else
  fail "audit fails on the example's listings: $out"
fi
listing '{"netbird": [{"account": "sync", "label": "sync-2026", "expires": "2027-06-01"}, {"account": "sync", "label": "rotating", "expires": "2027-03-01"}, {"account": "sync", "label": "left-over", "expires": null}]}'
if out=$(audit "$tmp/listing.json" 2>&1); then fail "audit passes with a credential nobody knows: $out"
elif grep -qF "left-over  -              -                      not known here" <<<"$out"; then echo "ok   audit fails on a credential at the issuer that is not known here"
else fail "audit: no 'not known here' in: $out"; fi
listing '{"netbird": [{"account": "sync", "label": "rotating", "expires": "2027-03-01"}]}'
if out=$(audit "$tmp/listing.json" 2>&1); then fail "audit passes with a credential the issuer does not have: $out"
elif grep -qF "SYNC_NETBIRD_TOKEN     not at the issuer" <<<"$out"; then echo "ok   audit fails on a credential that is not at the issuer"
else fail "audit: no 'not at the issuer' in: $out"; fi
listing '{"netbird": [{"account": "sync", "label": "sync-2026", "expires": "2027-01-01"}, {"account": "sync", "label": "rotating", "expires": "2027-03-02T00:30:00Z"}]}'
if out=$(audit "$tmp/listing.json" 2>&1); then fail "audit passes with another expiry: $out"
elif grep -qF "SYNC_NETBIRD_TOKEN     expiry differs, here 2027-06-01" <<<"$out" && grep -qF "netbird_sync_rotating  ok" <<<"$out"; then
  echo "ok   audit fails on an expiry that differs, and lets one day pass"
else fail "audit: expiries compared wrongly: $out"; fi
listing '{"netbird": []}'
if out=$(audit "$tmp/listing.json" 2>&1); then fail "audit passes on an empty listing: $out"
elif [[ $(grep -c "not at the issuer" <<<"$out") -eq 2 ]]; then echo "ok   an empty listing is a listing: both credentials are missing"
else fail "audit: empty listing: $out"; fi
listing '{"directory": []}'
expect_failure "a listing of an undeclared issuer is refused" "the register declares no issuer directory" --also also.json audit "$tmp/listing.json"
expect "audit answers in JSON, with the issuer's own fields" '"last_used": "2026-11-30"' --also also.json --json audit listings/netbird.json
# Each change below should break one rule; the copy is restored after each.
restore() { git -C "$copy" reset -q --hard && git -C "$copy" clean -q -fd; }

printf 'NEW_TOKEN=plain\n' >"$copy/secrets/new.enc.env"
expect_failure "a plain file under a SOPS rule fails" "not encrypted: secrets/new.enc.env" check
restore

printf 'EXTRA_TOKEN=ENC[x]\n' >>"$copy/secrets/controller.enc.env"
expect_failure "a key without a credential fails" "no credential in the register: EXTRA_TOKEN (secrets/controller.enc.env)" check
restore

grep -v '^TF_VAR_dns_token=' "$copy/secrets/controller.enc.env" >"$tmp/env" && cp "$tmp/env" "$copy/secrets/controller.enc.env"
expect_failure "a credential without its key fails" "not stored anywhere: TF_VAR_dns_token: TF_VAR_dns_token" check
restore

cp "$copy/group_vars/all.sops.yaml" "$copy/copy.yaml"
expect_failure "an encrypted file outside the rules fails" "no rule in .sops.yaml covers them: copy.yaml" check
restore

sed 's/^      age1[a-z0-9]*,$/      age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq,/' "$copy/.sops.yaml" >"$tmp/sops" && cp "$tmp/sops" "$copy/.sops.yaml"
expect_failure "recipients that differ from .sops.yaml fail" "run sops updatekeys" check
restore

printf 'ADDED_BY_HAND=plain\n' >>"$copy/secrets/controller.enc.env"
expect_failure "a plain value in an encrypted file fails" "plain text: secrets/controller.enc.env: ADDED_BY_HAND" check
restore

# A value renewed after the entry was checked: `checked` is 2026-06-01.
sed 's/^SYNC_NETBIRD_TOKEN=.*/SYNC_NETBIRD_TOKEN=ENC[renewed]/' "$copy/secrets/controller.enc.env" >"$tmp/env" && cp "$tmp/env" "$copy/secrets/controller.enc.env"
commit 2026-09-01 "renew the sync token"
expect_failure "a value renewed after checked fails" "SYNC_NETBIRD_TOKEN (changed 2026-09-01, checked 2026-06-01)" check
expect "lookups still answer while a rule is broken" "1 rule(s) are broken" show SYNC_NETBIRD_TOKEN
expect "list shows the new date of the last change" "2026-09-01" list
expect "the other values keep their date" "unchanged since 2026-06-01" show TF_VAR_cloud_token

if ((failures)); then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "all secrets checks passed"
