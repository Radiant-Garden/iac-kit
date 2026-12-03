#!/usr/bin/env bash
# Checks the example register and bin/secrets:
#   - examples/secrets/secrets/register.yml passes the JSON Schema;
#   - every examples/secrets/invalid/*.yml
#       fails `tofu plan` (against invalid/inventory.json) with the message in
#       its "# expect-error:" header,
#       passes or fails the JSON Schema as its "# schema:" header says
#         (valid = only the module catches it: a cross-field rule),
#       and has a run in the module's tofu test file;
#   - bin/secrets, on a copy of the example in a new git repository with
#     fixed commit dates: `json` equals expected.json (so the keys and dates it
#     reads from the SOPS files and their history are the ones in
#     inventory.json), every command answers with the right exit status,
#     credentials kept elsewhere (also.json) join them, `audit` compares with
#     the listings in listings/, and each change that should break a rule or
#     an audit does, also where git, a file name or the caller's environment
#     is unusual.
#
# Needs tofu, jq, git and check-jsonschema (CHECK_JSONSCHEMA overrides the
# command, e.g. "pipx run check-jsonschema==0.33.0"). No sops, no key: the
# example's files are only read, never decrypted. Writes to a temporary
# directory only.
#
# The checks are in groups that don't depend on each other. Each group runs
# in a shell of its own, with a temporary directory and a copy of the example
# of its own, and all of them at once; their output is printed in the order
# of the groups when they are done.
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
fail() { echo "FAIL $*"; failures=$((failures + 1)); }
export SECRETS_TODAY=2026-12-01

header() { sed -n "s/^# $1: //p" "$2" | head -n 1; }
schema_ok() { "${check_jsonschema[@]}" --schemafile "$schema" "$1" >/dev/null 2>&1; }


# ── Helpers ─────────────────────────────────────────────────────────────────
# A repository of its own, so the dates come from its commits and not from
# the kit's history.
commit() { # commit <author date> <message> [committer date]
  git -C "$copy" add -A
  GIT_AUTHOR_DATE="$1" GIT_COMMITTER_DATE="${3:-$1}" \
    git -C "$copy" -c user.name=ci -c user.email=ci@example.org commit -q -m "$2"
}
fresh_copy() {
  mkdir "$copy"
  (cd "$examples" && tar -cf - --exclude .terraform --exclude .terraform.lock.hcl .) | (cd "$copy" && tar -xf -)
  git -C "$copy" init -q
  commit 2026-06-01T12:00:00+00:00 example
}
restore() { git -C "$copy" reset -q --hard && git -C "$copy" clean -q -fd; }
also() { printf '%s\n' "$1" >"$tmp/also.json"; }
listing() { printf '%s\n' "$1" >"$tmp/${2:-listing}.json"; }
# A git that fails for the subcommand named in FAIL_GIT, first in PATH.
fake_git() {
  mkdir "$tmp/fakegit"
  printf '#!/bin/sh\nfor a in "$@"; do if [ "$a" = "${FAIL_GIT:-}" ]; then echo "fatal: simulated" >&2; exit 128; fi; done\nexec "%s" "$@"\n' \
    "$(command -v git)" >"$tmp/fakegit/git"
  chmod +x "$tmp/fakegit/git"
}

# try [-C dir] <command...>: runs bin/secrets in the copy (or in dir) and
# keeps the status in $rc, stdout in $out and stderr in $err. Runs of spaces
# are squeezed, so a needle does not depend on how wide `column` made a table.
try() {
  local dir=$copy
  if [[ ${1:-} == -C ]]; then dir=$2; shift 2; fi
  rc=0
  out=$(cd "$dir" && "$secrets" "$@" 2>"$tmp/err") || rc=$?
  out=$(tr -s ' ' <<<"$out")
  err=$(tr -s ' ' <"$tmp/err")
  ran="secrets $*"
}
# is <description> <status> <out|err|-> <needle>: the last try had this exit
# status, and this text in that stream ("-": only the status is checked).
is() {
  local what=$1 want=$2 stream=$3 needle=$4 text
  if [[ $rc -ne $want ]]; then
    fail "$what: '$ran' exited $rc, not $want: $out $err"
  elif [[ $stream == - ]]; then
    echo "ok   $what"
  else
    if [[ $stream == out ]]; then text=$out; else text=$err; fi
    if grep -qF -- "$needle" <<<"$text"; then echo "ok   $what"; else fail "$what: \"$needle\" not in std$stream of '$ran': $text"; fi
  fi
}
# lacks <description> <out|err> <needle>: the last try did not say this.
lacks() {
  local text
  if [[ $2 == out ]]; then text=$out; else text=$err; fi
  if grep -qF -- "$3" <<<"$text"; then fail "$1: \"$3\" in std$2 of '$ran': $text"; else echo "ok   $1"; fi
}


# ── The groups ──────────────────────────────────────────────────────────────

# The register and the invalid registers; every <parts>-th file, from <part>.
group_registers() { # group_registers <part> <parts>
  local part=$1 parts=$2
  export TF_DATA_DIR="$tmp/terraform"
  tofu -chdir="$examples" init -input=false -backend=false >/dev/null

  if ((part == 0)); then
    if schema_ok "$examples/secrets/register.yml"; then
      echo "ok   register.yml passes the schema"
    else
      fail "register.yml does not pass the schema"
      "${check_jsonschema[@]}" --schemafile "$schema" "$examples/secrets/register.yml" || true
    fi
  fi

  n=0
  for f in "$examples"/invalid/*.yml; do
    n=$((n + 1))
    ((n % parts == part)) || continue
    name=$(basename "$f")
    want_error=$(header expect-error "$f")
    want_output=$(header expect-output "$f")
    want_schema=$(header schema "$f")
    if [[ -z $want_error || -z $want_output || -z $want_schema ]]; then
      fail "$name: needs expect-error, expect-output and schema headers"
      continue
    fi

    if out=$(tofu -chdir="$examples" plan -input=false -lock=false -json -var "register_file=invalid/$name" \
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
}

# Every command on the example as it is.
group_lookups() {
  fresh_copy
  if diff <(cd "$copy" && "$secrets" json | jq -S 'del(.files)') <(jq -S . "$examples/expected.json") >/dev/null; then
    echo "ok   json equals expected.json"
  else
    fail "json differs from expected.json"
    diff <(cd "$copy" && "$secrets" json | jq -S 'del(.files)') <(jq -S . "$examples/expected.json") | head -20 >&2 || true
  fi

  try check
  is "check summarises" 0 out "ok: 7 credentials, 9 keys in 2 SOPS files, 5 issuers"
  lacks "check has no note while every key is mentioned somewhere" err "note:"
  try files
  is "files lists the keys of a SOPS file" 0 out "SYNC_NETBIRD_TOKEN, TF_VAR_cloud_token, TF_VAR_dns_token"
  try list
  is "list shows the expiry in days" 0 out "2027-06-01 (182 days)"
  is "list shows who an account belongs to" 0 out "user (alex)"
  is "list shows the date of the last change" 0 out "never 2026-06-01"
  try show backup_s3_secret_key
  is "show finds a credential by one of its keys" 0 out "credential backup_s3"
  try show backup_s3
  is "show fills in the issuer's way to renew" 0 out "Project production → Security → API tokens → backup"
  is "show says how to store the new value" 0 out "then: sops edit group_vars/all.sops.yaml"
  try show backup_repo_password
  is "a credential's own renew replaces the issuer's" 0 out "restic key add"
  try show site_licence_key
  is "{keys} names the keys" 0 out "store it as site_licence_key"
  try show nope
  is "an unknown name is not found" 1 err 'no credential or key "nope"'
  try due
  is "due is quiet when nothing expires soon" 0 out "nothing to renew within 30 days"
  try due 200
  is "due fails when something expires" 1 out "SYNC_NETBIRD_TOKEN 2027-06-01 in 182 days netbird"
  try due 182
  is "due counts the last day of the window" 1 out "in 182 days"
  try due 181
  is "...and not the day after it" 0 out "nothing to renew within 181 days"
  SECRETS_TODAY=2027-06-01 try due
  is "due counts the day of expiry as due" 1 out "in 0 days"
  SECRETS_TODAY=2027-06-03 try due
  is "due says since when something is expired" 1 out "expired 2 days ago"
  try person alex
  is "person lists what hangs on a personal account" 0 out "registry_pull registry alex-example pull group_vars/all.sops.yaml"
  try person nope
  is "an unknown person is not found" 1 err 'no person "nope"'
  try json '.credentials | keys | length'
  is "json takes a filter" 0 out "7"

  # The calendar: one event per dated expiry, CRLF on every line, no line over
  # 75 octets, continuation lines start with a space.
  try ics 14
  is "ics has an event per expiry" 0 out "DTSTART;VALUE=DATE:20270601"
  is "ics sets the reminder" 0 out "TRIGGER:-P14D"
  is "ics has a stable UID" 0 out "UID:secrets-example-SYNC_NETBIRD_TOKEN"
  ics=$(cd "$copy" && "$secrets" ics | od -An -c | tr -d ' \n')
  if (cd "$copy" && "$secrets" ics) | LC_ALL=C awk '{ if (substr($0, length($0)) != "\r" || length($0) > 76) bad = 1 } END { exit bad }' &&
    [[ $ics == *'DESCRIPTION:Issuer:netbird'* && $ics == *'\r\n'* ]]; then
    echo "ok   ics lines end in CRLF and have at most 75 octets"
  else
    fail "ics has a line without CRLF or over 75 octets"
  fi
  if (cd "$copy" && "$secrets" ics) | tr -d '\r' | awk '/^ / { sub(/^ /, ""); line = line $0; next } { if (line != "") print line; line = $0 } END { print line }' |
    grep -qF 'DESCRIPTION:Issuer: netbird\, account sync\, label sync-2026\nhttps://netbird.example.com\nRenew: Team → Service Users → sync → create token sync-2026\nThen: sops edit secrets/controller.enc.env'; then
    echo "ok   ics folds long lines, and unfolded they are whole and escaped"
  else
    fail "ics: the unfolded DESCRIPTION is not what it should be"
  fi

  try --json show SYNC_NETBIRD_TOKEN
  is "--json answers show in JSON" 0 out '"label": "sync-2026"'
  try --json check
  is "--json answers check in JSON" 0 out '"valid": true'
  try --json files
  is "--json answers files in JSON" 0 out '"format": "dotenv"'
  try --json list
  is "--json answers list in JSON" 0 out '"issuer": "netbird"'
  try --json person alex
  is "--json answers person in JSON" 0 out '"label": "pull"'
  lacks "...with that person's credentials only" out "SYNC_NETBIRD_TOKEN"
  try json -1
  is "a json filter may start with a dash" 0 out "-1"
  try --help
  is "--help prints the usage" 0 out "Commands:"
  try --json due 200
  is "--json keeps the exit status of due" 1 out '"days": 182'

  # Wrong usage is exit status 2, before anything is evaluated: also where no
  # register is.
  try
  is "no command is refused" 2 err "Commands:"
  try --nope check
  is "an unknown option is refused" 2 err "unknown option --nope"
  try --also "" check
  is "an option with an empty value is refused" 2 err "--also needs a value"
  mkdir "$tmp/empty"
  try -C "$tmp/empty" show
  is "a missing argument is said before the register is looked for" 2 err "show needs an argument"
  try -C "$tmp/empty" due soon
  is "...and so is an argument that is no number" 2 err '"soon" is not a number of days'
  try check --json
  is "an option after the command is refused" 2 err "options go before the command: --json"
  try -f
  is "an option without its value is refused" 2 err "-f needs a value"
  try nope
  is "an unknown command is refused" 2 err "unknown command nope"
  try --json ics
  is "--json with ics is refused" 2 err "ics is a calendar file"
  try person
  is "person needs a name" 2 err "person needs an argument"
  try ics soon
  is "ics takes a number" 2 err '"soon" is not a number of days'
  try list more
  is "an argument too many is refused" 2 err "list takes no argument"
  try show a b
  is "...also for a command that takes one" 2 err "show takes one argument"
  SECRETS_TODAY=tomorrow try list
  is "SECRETS_TODAY must be a date" 2 err "SECRETS_TODAY must be YYYY-MM-DD"
  try -f nowhere.yml check
  is "a register that is not there is refused" 2 err "nowhere.yml not found"
}

group_paths() {
  fresh_copy
  # Paths are the caller's: from a subdirectory, and a register outside the root.
  try -C "$copy/secrets" -f register.yml --also ../also.json audit ../listings/netbird.json ../listings/registry.json
  is "relative paths are read from where the command is run" 0 out "sync sync-2026 2027-06-01 SYNC_NETBIRD_TOKEN ok"
  mkdir "$tmp/elsewhere"
  cp "$copy/secrets/register.yml" "$tmp/elsewhere/register.yml"
  try -f "$tmp/elsewhere/register.yml" --root "$copy" check
  is "--root names the directory of .sops.yaml for a register outside it" 0 out "ok: 7 credentials"
  try -C "$tmp/elsewhere" -f register.yml check
  is "without --root a .sops.yaml is looked for above the register only" 2 err "no .sops.yaml at or above"
  ln -s "$copy" "$tmp/link"
  try -C "$tmp/link/secrets" -f register.yml check
  is "a symbolic link on the way to the repository changes nothing" 0 out "ok: 7 credentials"
  lacks "...and git still reads it" err "git can't read"

  # A register that can't be read breaks no rule: nothing can be answered.
  printf 'schema: 1\nissuers: [\n' >"$tmp/elsewhere/broken.yml"
  try -f "$tmp/elsewhere/broken.yml" --root "$copy" check
  is "a register that is no YAML can't be evaluated" 2 err "can't be evaluated"
  try -f "$tmp/elsewhere/broken.yml" --root "$copy" list
  is "...by a lookup either" 2 err "can't be evaluated"
  # One without issuers breaks rules, and the lookups still answer.
  printf 'schema: 1\npeople: [alex]\n' >"$tmp/elsewhere/bare.yml"
  try -f "$tmp/elsewhere/bare.yml" --root "$copy" check
  is "a register without issuers breaks a rule" 1 err "missing required keys: register.issuers, register.credentials"
  try -f "$tmp/elsewhere/bare.yml" --root "$copy" list
  is "...and a lookup still answers" 0 err "rule(s) are broken"
}

group_also() {
  fresh_copy
  # Credentials kept elsewhere: what OpenTofu makes and rotates.
  try --also also.json check
  is "--also counts them apart" 0 out "7 credentials, 9 keys in 2 SOPS files, 5 issuers, 2 kept elsewhere"
  try --also also.json list
  is "--also adds them to list, the timestamp cut to a date" 0 out "netbird_sync_rotating netbird sync service 2027-03-01 (90 days)"
  is "list marks one that renews itself" 0 out "netbird_setup_key netbird - - 2026-12-20 (19 days), renews itself"
  try --also also.json show netbird_setup_key
  is "show says where one is" 0 out "netbird_setup_key in tofu state: netbird_setup_key.hosts"
  is "show marks one that renews itself" 0 out "expires: 2026-12-20 (19 days), renews itself"
  try --also also.json due
  is "due leaves out one that renews itself" 0 out "nothing to renew within 30 days"
  try --also also.json due 100
  is "due has one that somebody has to renew" 1 out "netbird_sync_rotating 2027-03-01 in 90 days"
  lacks "due 100 still leaves out the one that renews itself" out "netbird_setup_key"
  SECRETS_TODAY=2026-12-20 try --also also.json due
  is "...also on the day it expires" 0 out "nothing to renew within 30 days"
  SECRETS_TODAY=2026-12-22 try --also also.json due
  is "due has one that renews itself once it is overdue" 1 out "netbird_setup_key 2026-12-20 expired 2 days ago, its renewal did not run"
  SECRETS_TODAY=2026-12-22 try --also also.json ics
  is "...and so has ics" 0 out "DTSTART;VALUE=DATE:20261220"
  try --also also.json ics
  is "ics has what somebody has to renew" 0 out "DTSTART;VALUE=DATE:20270301"
  lacks "ics has no event for one that renews itself" out "DTSTART;VALUE=DATE:20261220"
  also '{"wiki_sso": {"issuer": "directory", "expires": "2027-03-01"}}'
  try --also "$tmp/also.json" check
  is "one of an undeclared issuer fails" 1 err "issuer must be declared under issuers: wiki_sso: directory"
  try --json --also "$tmp/also.json" check
  is "a failing check fails with --json too" 1 err "issuer must be declared under issuers"
  also '{"backup_s3_secret_key": {"issuer": "netbird", "expires": "2027-03-01"}}'
  try --also "$tmp/also.json" check
  is "one with a name of the register fails" 1 err "backup_s3_secret_key has the name of a credential or a key in the register"
  also '{"sync_again": {"issuer": "netbird", "account": "sync", "label": "sync-2026", "expires": "2027-03-01"}}'
  try --also "$tmp/also.json" check
  is "one with a label of the register fails" 1 err "a label must be unique on its account: netbird/sync: sync-2026 (SYNC_NETBIRD_TOKEN, sync_again)"
  also '{"netbird_setup_key": {"issuer": "netbird", "expires": "next year"}}'
  try --also "$tmp/also.json" check
  is "one without a date fails" 1 err "also.netbird_setup_key.expires: next year"
  also '{"netbird_setup_key": {"issuer": "netbird", "expires": "2027-03-01", "lable": "hosts"}}'
  try --also "$tmp/also.json" check
  is "one with a misspelled key fails" 1 err "unknown keys: also.netbird_setup_key.lable"
  also '{"netbird_setup_key": {"issuer": "netbird"}}'
  try --also "$tmp/also.json" check
  is "one without an expiry fails" 1 err "missing required keys: also.netbird_setup_key.expires"
  try --also "$tmp/also.json" due
  is "...and the lookups still answer, with it as not stated" 1 out "netbird_setup_key unknown not stated"
  also '{"netbird_setup_key": {"issuer": "netbird", "expires": ""}}'
  try --also "$tmp/also.json" check
  is "one with an empty expiry fails" 1 err "also.netbird_setup_key.expires"
  also '{"netbird_setup_key": "2026-12-20"}'
  try --also "$tmp/also.json" check
  is "an entry of another shape fails a rule" 1 err "must be a map: also.netbird_setup_key"
  also '[1]'
  try --also "$tmp/also.json" check
  is "a file that is no object is refused" 2 err "must be one JSON object"
}

group_audit() {
  fresh_copy
  # The audit: the register and also.json against what the issuers list.
  try --also also.json audit listings/netbird.json listings/registry.json
  is "audit passes on the example's listings" 0 out "sync sync-2026 2027-06-01 SYNC_NETBIRD_TOKEN ok read-only"
  is "audit finds one kept elsewhere" 0 out "sync rotating 2027-03-01 netbird_sync_rotating ok"
  is "audit lists other accounts without failing" 0 out "alex laptop 2027-01-15 - other account"
  is "audit says what it can't compare" 0 out "netbird_setup_key not compared (no account or label)"
  is "audit says what is left to compare by hand" 0 out "cloud - - - 3 credentials no listing, compare by hand, last checked 2026-06-01"
  is "an expiry that is not stated there is not compared" 0 out "alex-example pull - registry_pull ok"
  lacks "audit leaves out an issuer without accounts" out "vendor"
  try --also also.json --json audit listings/netbird.json
  is "audit answers in JSON, with the issuer's own fields" 0 out '"last_used": "2026-11-30"'
  both='{"account": "sync", "label": "sync-2026", "expires": "2027-06-01"}, {"account": "sync", "label": "rotating", "expires": "2027-03-01"}'
  listing "{\"netbird\": [$both, {\"account\": \"sync\", \"label\": \"left-over\", \"expires\": null}]}"
  try --also also.json audit "$tmp/listing.json"
  is "a credential at the issuer that is not known here fails" 1 out "sync left-over - - not known here"
  listing '{"netbird": [{"account": "sync", "label": "left-over", "expires": null}]}' first
  listing "{\"netbird\": [$both]}" second
  try --also also.json audit "$tmp/first.json" "$tmp/second.json"
  is "...also when two files list the issuer" 1 out "sync left-over - - not known here"
  listing "{\"netbird\": [$both, {\"account\": \"sync\", \"label\": \"rotating\", \"expires\": \"2027-03-01\"}]}"
  try --also also.json audit "$tmp/listing.json"
  is "a second credential of the same account and label fails" 1 out "sync rotating 2027-03-01 netbird_sync_rotating twice at the issuer"
  listing "{\"netbird\": [$both, {\"account\": \"sync\", \"label\": null, \"expires\": null}]}"
  try --also also.json audit "$tmp/listing.json"
  is "a credential without a label there is not known here" 1 out "sync - - - not known here"
  listing "{\"netbird\": [$both, {\"account\": \"alex\", \"label\": \"laptop\"}, {\"account\": \"alex\", \"label\": \"laptop\"}, {\"account\": \"\", \"label\": \"nameless\"}]}"
  try --also also.json audit "$tmp/listing.json"
  is "what is on other accounts never fails, also twice or without an account" 0 out "- nameless - - other account"
  lacks "...and is not called twice" out "twice at the issuer"
  listing '{"netbird": [{"account": "sync", "label": "rotating", "expires": "2027-03-01"}]}'
  try --also also.json audit "$tmp/listing.json"
  is "a credential that is not at the issuer fails" 1 out "sync sync-2026 - SYNC_NETBIRD_TOKEN not at the issuer"
  listing '{"netbird": [{"account": "sync", "label": "sync-2026", "expires": "2027-06-03"}, {"account": "sync", "label": "rotating", "expires": "2027-03-02T00:30:00Z"}]}'
  try --also also.json audit "$tmp/listing.json"
  is "an expiry that differs by two days fails" 1 out "SYNC_NETBIRD_TOKEN expiry differs, here 2027-06-01"
  is "...and one day passes" 1 out "netbird_sync_rotating ok"
  listing '{"netbird": [{"account": "sync", "label": "sync-2026", "expires": "never"}, {"account": "sync", "label": "rotating", "expires": "2027-03-01"}]}'
  try --also also.json audit "$tmp/listing.json"
  is "never there and a date here differ" 1 out "sync sync-2026 never SYNC_NETBIRD_TOKEN expiry differs, here 2027-06-01"
  listing '{"netbird": []}'
  try --also also.json audit "$tmp/listing.json"
  is "an empty listing is a listing: what is here is missing there" 1 out "sync sync-2026 - SYNC_NETBIRD_TOKEN not at the issuer"
  listing '{"directory": []}'
  try --also also.json audit "$tmp/listing.json"
  is "a listing of an undeclared issuer is refused" 2 err "the register declares no issuer directory"
  listing '{"netbird": []} {"netbird": []}'
  try --also also.json audit "$tmp/listing.json"
  is "a file with two JSON documents is refused" 2 err "must be one JSON object"
  listing '{"netbird": [{"account": {"id": 1}, "label": "x"}]}'
  try --also also.json audit "$tmp/listing.json"
  is "an account that is no text is refused" 2 err "must be one JSON object"
  try audit
  is "audit without listings says what is left to compare by hand" 0 out "netbird - - - 1 credentials no listing, compare by hand"
}

# Each change below should break one rule; the copy is restored after each.
group_files() {
  fresh_copy

  printf 'NEW_TOKEN=plain\n' >"$copy/secrets/new.enc.env"
  try check
  is "a plain file under a SOPS rule fails" 1 err "not encrypted: secrets/new.enc.env"
  restore

  # git quotes such a name; it is a file like any other.
  printf 'NEW_TOKEN=plain\n' >"$copy/secrets/ne\"w \\ here.enc.env"
  try check
  is "...also when its name has a quote and a backslash" 1 err 'not encrypted: secrets/ne"w \ here.enc.env'
  restore

  # Many names with characters of several bytes: each is read whole.
  for n in 0 1 2 3 4 5 6 7 8 9; do
    for m in 0 1 2 3 4 5 6 7 8 9 a b c d e; do printf 'X=plain\n' >"$copy/secrets/schlüssel-für-größe-$n$m.enc.env"; done
  done
  try check
  is "plain files with non-ASCII names are found" 1 err "secrets/schlüssel-für-größe-9e.enc.env"
  if [[ $(grep -o 'schlüssel-für-größe-[0-9][0-9a-e]\.enc\.env' <<<"$err" | sort -u | wc -l) -eq 150 ]]; then
    echo "ok   ...all 150 of them, none with a broken character"
  else
    fail "non-ASCII names were not all read whole: $err"
  fi
  restore

  printf 'X=plain\n' >"$copy/secrets/two
  lines.enc.env"
  try check
  is "a file name with a line break is refused" 2 err "a file name with a line break can't be read"
  restore

  printf 'EXTRA_TOKEN=ENC[x]\n' >>"$copy/secrets/controller.enc.env"
  try check
  is "a key without a credential fails" 1 err "no credential in the register: EXTRA_TOKEN (secrets/controller.enc.env)"
  restore

  printf 'export EXPORTED=ENC[x]\n' >>"$copy/secrets/controller.enc.env"
  try check
  is "...whatever the key looks like: it is all before the first =" 1 err "no credential in the register: export EXPORTED (secrets/controller.enc.env)"
  restore

  grep -v '^TF_VAR_dns_token=' "$copy/secrets/controller.enc.env" >"$tmp/env" && cp "$tmp/env" "$copy/secrets/controller.enc.env"
  try check
  is "a credential without its key fails" 1 err "not stored anywhere: TF_VAR_dns_token: TF_VAR_dns_token"
  restore
}

group_rules() {
  fresh_copy
  ln -s "$copy" "$tmp/link"
  cp "$copy/group_vars/all.sops.yaml" "$copy/copy.yaml"
  try check
  is "an encrypted file outside the rules fails" 1 err "no rule in .sops.yaml covers them: copy.yaml"
  git -C "$copy" config submodule.recurse true
  try check
  is "...also with submodule.recurse set, which git grep refuses otherwise" 1 err "no rule in .sops.yaml covers them: copy.yaml"
  git -C "$copy" config --unset submodule.recurse
  # A git that can't search: without the list of SOPS files nothing can be said.
  fake_git
  FAIL_GIT=grep PATH="$tmp/fakegit:$PATH" try check
  is "git grep failing is no 'ok'" 2 err "git grep failed"
  restore

  sed 's/^      age1[a-z0-9]*,$/      age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq,/' "$copy/.sops.yaml" >"$tmp/sops" && cp "$tmp/sops" "$copy/.sops.yaml"
  try check
  is "recipients that differ from .sops.yaml fail" 1 err "run sops updatekeys"
  restore

  printf 'ADDED_BY_HAND=plain\n' >>"$copy/secrets/controller.enc.env"
  try check
  is "a plain value in an encrypted file fails" 1 err "plain text: secrets/controller.enc.env: ADDED_BY_HAND"
  restore

  printf '[sops]\nmac = ENC[x]\n' >"$copy/secrets/app.enc.ini"
  printf '    mac: ENC[x]\n' >>"$copy/secrets/app.enc.ini"
  try check
  is "a SOPS file of another format fails" 1 err "only dotenv, YAML and JSON SOPS files are supported: secrets/app.enc.ini"
  restore

  printf -- '- a\n- b\n' >"$copy/group_vars/list.sops.yaml"
  try check
  is "a file under a rule that can't be read fails" 1 err "can't be read as dotenv, YAML or JSON: group_vars/list.sops.yaml"
  restore

  sed 's/path_regex: .*/path_regex: (?!public)/' "$copy/.sops.yaml" >"$tmp/sops" && cp "$tmp/sops" "$copy/.sops.yaml"
  try check
  is "a path_regex that is no regular expression fails" 1 err ".sops.yaml can't be read: path_regex is not a regular expression (RE2): (?!public)"
  restore

  # A rule as wide as the directory: the register and .sops.yaml are plain by design.
  sed 's#path_regex: .*#path_regex: ^(secrets/|group_vars/|[.]sops[.]yaml$)#' "$copy/.sops.yaml" >"$tmp/sops" && cp "$tmp/sops" "$copy/.sops.yaml"
  try check
  is "a wide rule does not ask the register or .sops.yaml to be encrypted" 0 out "ok: 7 credentials"
  try -f "$tmp/link/secrets/register.yml" --root "$copy" check
  is "...also when the register is named through a symbolic link" 0 out "ok: 7 credentials"
  restore

  # A key that only the SOPS file and the register mention is probably left
  # over: a note, not a failure. The example's other files name every key.
  rm "$copy/expected.json" "$copy/inventory.json" "$copy/generate.sh"
  try check
  is "check notes keys that nothing else mentions" 0 err "note: nothing outside the SOPS files and the register mentions: backup_repo_password, "
  restore
}

group_history() {
  fresh_copy
  fake_git
  # Things around the repository that must not change the answer.
  printf 'GONE=plain\n' >"$copy/secrets/zzz.enc.env"
  commit 2026-06-01T12:00:00+00:00 "a file"
  rm "$copy/secrets/zzz.enc.env"
  try check
  is "a tracked file that is gone from disk is no file" 0 out "ok: 7 credentials"
  git -C "$copy" rm -q --cached secrets/zzz.enc.env
  commit 2026-06-01T12:00:00+00:00 "the file is gone"
  git -C "$copy" config color.ui always
  try check
  is "git's colours stay out of the file names" 0 out "ok: 7 credentials"
  git -C "$copy" config --unset color.ui

  # A value of several lines: its date is that of the newest of them.
  awk '/^backup_repo_password: / { print "backup_repo_password:"; print "    first: ENC[a]"; print "    second: ENC[b]"; next } { print }' \
    "$copy/group_vars/all.sops.yaml" >"$tmp/yaml" && cp "$tmp/yaml" "$copy/group_vars/all.sops.yaml"
  commit 2026-07-01T12:00:00+00:00 "a value of several lines"
  try show backup_repo_password
  is "a value moved gets the date of the move" 0 out "backup_repo_password in group_vars/all.sops.yaml, unchanged since 2026-07-01"

  # A value renewed after the entry was checked (`checked` is 2026-06-01). The
  # commit is authored late in the evening, five hours west of UTC, and
  # committed two days later: the date is the author's, where the author was.
  sed 's/^SYNC_NETBIRD_TOKEN=.*/SYNC_NETBIRD_TOKEN=ENC[renewed]/' "$copy/secrets/controller.enc.env" >"$tmp/env" && cp "$tmp/env" "$copy/secrets/controller.enc.env"
  sed 's/^    second: .*/    second: ENC[renewed]/' "$copy/group_vars/all.sops.yaml" >"$tmp/yaml" && cp "$tmp/yaml" "$copy/group_vars/all.sops.yaml"
  commit 2026-09-01T23:30:00-05:00 "renew the sync token" 2026-09-03T12:00:00+00:00
  try check
  is "a value renewed after checked fails, with the author's date" 1 err "SYNC_NETBIRD_TOKEN (changed 2026-09-01, checked 2026-06-01)"
  try show SYNC_NETBIRD_TOKEN
  is "lookups still answer while a rule is broken" 0 out "SYNC_NETBIRD_TOKEN in secrets/controller.enc.env, unchanged since 2026-09-01"
  is "...and say that a rule is broken" 0 err "1 rule(s) are broken"
  try show TF_VAR_cloud_token
  is "the other values of the file keep their date" 0 out "unchanged since 2026-06-01"
  try show backup_repo_password
  is "a key of a YAML file gets the date of its newest line" 0 out "backup_repo_password in group_vars/all.sops.yaml, unchanged since 2026-09-01"
  try show site_licence_key
  is "...and the other keys of that file keep theirs" 0 out "unchanged since 2026-06-01"

  # What must not hide that: the caller's tofu settings, and a pull request
  # that calls the SOPS files binary.
  TF_CLI_ARGS_plan="-var enforce=false" try check
  is "the caller's TF_CLI_ARGS_plan does not reach the evaluation" 1 err "SYNC_NETBIRD_TOKEN (changed 2026-09-01"
  TF_CLI_ARGS="-var enforce=false" TF_WORKSPACE=prod try check
  is "...nor do TF_CLI_ARGS and TF_WORKSPACE" 1 err "SYNC_NETBIRD_TOKEN (changed 2026-09-01"
  # A diff driver that decrypts, as the SOPS manual sets one up: it must not
  # run, and the dates are read all the same.
  printf '#!/bin/sh\ntouch "%s"\ncat "$1"\n' "$tmp/textconv-ran" >"$tmp/textconv"
  chmod +x "$tmp/textconv"
  git -C "$copy" config diff.sopsdiffer.textconv "$tmp/textconv"
  printf '*.enc.env diff=sopsdiffer\n*.sops.yaml diff=sopsdiffer\n' >"$copy/.gitattributes"
  try check
  is "a diff driver for SOPS files does not hide the dates" 1 err "SYNC_NETBIRD_TOKEN (changed 2026-09-01"
  if [[ -e $tmp/textconv-ran ]]; then fail "the diff driver's textconv ran: nothing may be decrypted"; else echo "ok   ...and its textconv is not run"; fi
  rm "$copy/.gitattributes"
  git -C "$copy" config --unset diff.sopsdiffer.textconv
  printf '*.enc.env -diff\n' >"$copy/.gitattributes"
  try check
  is "a file that .gitattributes calls binary is still read" 1 err "SYNC_NETBIRD_TOKEN (changed 2026-09-01"
  rm "$copy/.gitattributes"

  # Where no date can be read, that is said: the rule is off, and not silently.
  FAIL_GIT=blame PATH="$tmp/fakegit:$PATH" try check
  is "git blame failing is said, with git's reason" 0 err "git blame failed (fatal: simulated)"
  git clone -q --depth 1 "file://$copy" "$tmp/shallow"
  try -C "$tmp/shallow" check
  is "a shallow clone is said" 0 err "shallow clone: no dates of the last change"
  mkdir "$tmp/plain"
  (cd "$copy" && tar -cf - --exclude .git .) | (cd "$tmp/plain" && tar -xf -)
  try -C "$tmp/plain" check
  is "a directory that is no repository is said, and still checked" 0 err "files are listed without it"
  printf 'NEW_TOKEN=plain\n' >"$tmp/plain/secrets/new.enc.env"
  try -C "$tmp/plain" check
  is "...with the rules that need no history" 1 err "not encrypted: secrets/new.enc.env"
}

# ── Run them ────────────────────────────────────────────────────────────────
logs="$tmp/logs"
mkdir "$logs"
names=()
pids=()
start() { # start <name> <function> [argument...]
  local name=$1
  shift
  (
    tmp="$tmp/$name"
    copy="$tmp/example"
    mkdir "$tmp"
    "$@"
    exit $((failures > 0))
  ) >"$logs/$name.log" 2>&1 &
  names+=("$name")
  pids+=($!)
}
for part in 0 1 2 3; do start "registers-$part" group_registers "$part" 4; done
for group in lookups paths also audit files rules history; do start "$group" "group_$group"; done

for i in "${!pids[@]}"; do
  status=0
  wait "${pids[$i]}" || status=$?
  cat "$logs/${names[$i]}.log"
  # A group that ended without saying why (a command of the script itself
  # failed) is a failure too.
  if ((status)) && ! grep -q '^FAIL ' "$logs/${names[$i]}.log"; then echo "FAIL the group ${names[$i]} ended early"; fi
done >"$tmp/output"
cat "$tmp/output"
failures=$(grep -c '^FAIL ' "$tmp/output" || true)

if ((failures)); then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "all secrets checks passed"
