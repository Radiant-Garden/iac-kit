#!/usr/bin/env bash
# Checks the DNS example and bin/dns:
#   - examples/dns/records.yml passes the JSON Schema;
#   - every examples/dns/invalid/*.yml
#       fails `tofu plan` and `bin/dns check` with the message in its
#       "# expect-error:" header,
#       passes or fails the JSON Schema as its "# schema:" header says
#         (valid = only the module catches it: a cross-field rule),
#       and has a run in the module's tofu test file
#     ("# catalog:" names the catalog to read it with, when not the example's);
#   - `bin/dns json` equals expected.json, and lookups give the answers a
#     reader of the two files would expect;
#   - `audit` finds no difference in the example listing and every kind of
#     difference in a changed one;
#   - bin/dns-listing-hetzner turns the API's answer into a listing.
#
# Needs tofu, jq, column and check-jsonschema (CHECK_JSONSCHEMA overrides the
# command, e.g. "pipx run check-jsonschema==0.33.0").
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
examples="$repo/examples/dns"
catalog="$repo/examples/catalog/catalog.yml"
schema="$repo/schema/dns.v1.schema.json"
tests="$repo/tofu/modules/dns/tests/dns.tftest.hcl"
dns="$repo/bin/dns"
read -r -a check_jsonschema <<<"${CHECK_JSONSCHEMA:-check-jsonschema}"

failures=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL $*" >&2; failures=$((failures + 1)); }
header() { sed -n "s/^# $1: //p" "$2" | head -n 1; }
schema_ok() { "${check_jsonschema[@]}" --schemafile "$schema" "$1" >/dev/null 2>&1; }
run() { "$dns" -c "$catalog" -f "$examples/records.yml" "$@"; }

# ── The example and the invalid files ───────────────────────────────────────
tofu -chdir="$examples" init -input=false -backend=false >/dev/null

if schema_ok "$examples/records.yml"; then
  echo "ok   records.yml passes the schema"
else
  fail "records.yml does not pass the schema"
  "${check_jsonschema[@]}" --schemafile "$schema" "$examples/records.yml" || true
fi

for f in "$examples"/invalid/*.yml; do
  name=$(basename "$f")
  want_error=$(header expect-error "$f")
  want_output=$(header expect-output "$f")
  want_schema=$(header schema "$f")
  other_catalog=$(header catalog "$f")
  if [[ -z $want_error || -z $want_output || -z $want_schema ]]; then
    fail "$name: needs expect-error, expect-output and schema headers"
    continue
  fi
  catalog_var="../catalog/catalog.yml"
  catalog_file=$catalog
  if [[ -n $other_catalog ]]; then
    catalog_var=$other_catalog
    catalog_file="$examples/$other_catalog"
  fi

  if out=$(tofu -chdir="$examples" plan -input=false -lock=false -json -var "records_file=invalid/$name" -var "catalog_file=$catalog_var" 2>"$tmp/stderr"); then
    fail "$name: plan succeeded"
    continue
  fi
  details=$(jq -Rr 'fromjson? | select(.type == "diagnostic" and .diagnostic.severity == "error") | .diagnostic.detail' <<<"$out")
  [[ -s $tmp/stderr ]] && details+=$'\n'"$(cat "$tmp/stderr")"
  if [[ $(grep -c '^DNS: ' <<<"$details") -eq 1 ]] && grep -qF -- "$want_error" <<<"$details"; then
    echo "ok   $name fails the plan with one rule: $want_error"
  else
    fail "$name: expected only \"$want_error\", got: $details"
  fi

  if out=$("$dns" -c "$catalog_file" -f "$f" check 2>&1); then
    fail "$name: bin/dns check succeeded"
  elif ! grep -qF -- "$want_error" <<<"$out"; then
    fail "$name: bin/dns check does not show \"$want_error\": $out"
  fi

  if schema_ok "$f"; then got_schema=valid; else got_schema=invalid; fi
  [[ $got_schema == "$want_schema" ]] || fail "$name: schema says $got_schema, header says $want_schema"

  run_name="invalid_$(basename "$name" .yml | tr - _)"
  if ! awk -v run="run \"$run_name\"" -v want="expect_failures = [output.$want_output]" \
    'index($0, run) { inside = 1 } inside && index($0, want) { found = 1 } inside && /^}/ { inside = 0 } END { exit !found }' "$tests"; then
    fail "$name: no run \"$run_name\" expecting output.$want_output in $(basename "$tests")"
  fi
done
echo "ok   bin/dns check shows the same message for every invalid file"

# ── Lookups ─────────────────────────────────────────────────────────────────
if diff <(run json | jq -S .) <(jq -S . "$examples/expected.json") >/dev/null; then
  echo "ok   json equals expected.json"
else
  fail "json differs from expected.json"
  diff <(run json | jq -S .) <(jq -S . "$examples/expected.json") | head -20 >&2 || true
fi

expect() { # expect <description> <needle> <command...>
  local what=$1 needle=$2; shift 2
  if out=$(run "$@" 2>&1) && grep -qF -- "$needle" <<<"$out"; then
    echo "ok   $what"
  else
    fail "$what: \"$needle\" not in output of '$*': $out"
  fi
}

expect "check summarises" "ok: 4 zones, 45 records (25 from the catalog, 17 from the file, 3 from mail: none)" check
expect "zones tells public from internal for one domain" "written by netbird-zone" zones
expect "list shows a derived challenge name" "wiki-svc-example-org.acme.example.com" list svc.example.org
expect "list says what an address from Tofu points to" "→ address web (from Tofu)" list example.org
expect "list says an instance name points at its peer" "→ peer wiki-01-prod" list
expect "show finds a routed device by its short name" "192.0.2.50  [catalog: routed device]" show printer
expect "show finds a name by its full name" "v=DMARC1; p=quarantine" show _dmarc.example.org
expect "show gives the TTL where one is stated" "(ttl 3600)" show example.org
expect "mail: none gives the three records" "v=DMARC1; p=reject;" list acme.example.com
expect "a CNAME without a dot is a name of the zone" "nas.svc.example.org" show files
expect "--json answers in JSON" '"fqdn": "scanner.svc.example.org"' --json show scanner
expect "--addresses fills in what Tofu supplies" "203.0.113.5" --addresses "$examples/addresses.json" show www.example.org

if out=$(run show nope 2>&1); then fail "show nope: succeeded"; else echo "ok   an unknown name fails: $out"; fi
if out=$(run list nope.example.org 2>&1); then fail "list of an unknown zone: succeeded"; else echo "ok   an unknown zone fails"; fi
if out=$(TF_CLI_ARGS="-no-such-flag" run check 2>&1) && grep -qF "ok: 4 zones" <<<"$out"; then
  echo "ok   the caller's TF_CLI_ARGS do not reach the evaluation"
else
  fail "TF_CLI_ARGS reached the evaluation: $out"
fi
out=$("$dns" -c "$catalog" -f "$examples/nope.yml" check 2>&1) && status=0 || status=$?
[[ $status -eq 2 ]] && echo "ok   a missing file is wrong use (status 2)" || fail "a missing file gave status $status: $out"

# ── Audit ───────────────────────────────────────────────────────────────────
listing="$examples/listings/public.json"
audit() { # audit <description> <status> <needle> <arguments...>
  local what=$1 want=$2 needle=$3 out status; shift 3
  out=$(run "$@" 2>&1) && status=0 || status=$?
  if [[ $status -eq $want ]] && grep -qF -- "$needle" <<<"$out"; then
    echo "ok   $what"
  else
    fail "$what: status $status (want $want), \"$needle\" not in: $out"
  fi
}

audit "audit: the listing matches; NS, SOA and a token of an ACME client are left out" 0 "audit: 27 records match (4 by name and type only), 0 differences, 1 zones without a listing, 1 ACME tokens left alone" audit "$listing"
audit "audit: with the root's addresses every value is compared" 0 "audit: 27 records match, 0 differences" --addresses "$examples/addresses.json" audit "$listing"
audit "audit: a zone without a listing is named, and is no difference" 0 "internal/svc.example.org" audit "$listing"

change() { jq "$1" "$listing" >"$tmp/listing.json"; }
change '.public["example.org"] += [{name: "old", type: "A", ttl: null, values: ["203.0.113.77"]}]'
audit "audit: a record made by hand is not in code" 1 "not in code" audit "$tmp/listing.json"
change '.public["example.org"] |= map(select(.name != "vpn"))'
audit "audit: a record missing in the zone" 1 "not in the zone" audit "$tmp/listing.json"
change '.public["example.org"] |= map(if .name == "vpn" then .values = ["203.0.113.99"] else . end)'
audit "audit: a changed value" 1 "code: 203.0.113.10  zone: 203.0.113.99" audit "$tmp/listing.json"
change '.public["example.org"] |= map(if .name == "_dmarc" then .ttl = 300 else . end)'
audit "audit: a TTL the code does not state" 1 "ttl in code: none  in the zone: 300" audit "$tmp/listing.json"
change '.public["example.org"] |= map(if .name == "www" and .type == "A" then .values = ["203.0.113.99"] else . end)'
audit "audit: an address from Tofu is compared by name only without the root" 0 "0 differences" audit "$tmp/listing.json"
audit "audit: and by value with it" 1 "code: 203.0.113.5  zone: 203.0.113.99" --addresses "$examples/addresses.json" audit "$tmp/listing.json"
change '.public["example.net"] = []'
audit "audit: a listed zone the code does not know" 1 "zone not in code" audit "$tmp/listing.json"
change '.public["example.org"] |= map(if .type == "MX" then .values = ["0 EXAMPLE-org.mail.example.net"] else . end)'
audit "audit: names in values are compared without case and final dot" 0 "0 differences" audit "$tmp/listing.json"
change '.public["example.org"] |= map(if .type == "SRV" then .values = ["10 5 5060 sip.example.net"] else . end)'
audit "audit: under other, a name without its final dot is another name" 1 "code: 10 5 5060 sip.example.net.  zone: 10 5 5060 sip.example.net" audit "$tmp/listing.json"
change '.public["example.org"] += [{name: "_acme-challenge.www", type: "TXT", ttl: null, values: ["Zm9v"]}]'
audit "audit: a token at an _acme-challenge name is left alone" 0 "2 ACME tokens left alone" audit "$tmp/listing.json"
change '.public["acme.example.com"] += [{name: "gone-svc-example-org", type: "TXT", ttl: null, values: ["Zm9v"]}]'
audit "audit: a token for a name the catalog no longer has is reported" 1 "not in code" audit "$tmp/listing.json"
echo '["not a listing"]' >"$tmp/listing.json"
audit "audit: a file that is no listing is wrong use" 2 "is not a listing" audit "$tmp/listing.json"
audit "audit: --json lists every record with its state" 0 '"state": "ok"' --json audit "$listing"

# ── The listing from Hetzner ────────────────────────────────────────────────
# A stand-in for curl: page 1 and page 2 of a zone, and the config it is given
# on standard input, where the token must be.
mkdir "$tmp/bin"
cat >"$tmp/p1.json" <<'JSON'
{"rrsets":[{"name":"@","type":"TXT","ttl":3600,"records":[{"value":"\"v=spf1 include:spf.example.net -all\""},{"value":"\"site-\" \"verification=\\\"4f1c2a\\\"\""}]},
           {"name":"@","type":"NS","ttl":null,"records":[{"value":"ns1.example.net."}]}],
 "meta":{"pagination":{"page":1,"next_page":2}}}
JSON
cat >"$tmp/p2.json" <<'JSON'
{"rrsets":[{"name":"www","type":"A","ttl":null,"records":[{"value":"203.0.113.5"}]}],"meta":{"pagination":{"page":2,"next_page":null}}}
JSON
cat >"$tmp/bin/curl" <<CURL
#!/usr/bin/env bash
cat >"$tmp/config"
printf '%s\n' "\$@" >"$tmp/args"
for a in "\$@"; do case \$a in *zones/gone.example.org/*) echo '{"error":{"code":"not_found","message":"zone not found"}}'; exit 22 ;; *page=1) cat "$tmp/p1.json" ;; *page=2) cat "$tmp/p2.json" ;; esac; done
CURL
chmod +x "$tmp/bin/curl"
fetch() { PATH="$tmp/bin:$PATH" HCLOUD_TOKEN=token-for-the-test "$repo/bin/dns-listing-hetzner" "$@"; }

if out=$(fetch example.org) &&
  [[ $(jq -c '.public["example.org"] | map("\(.name)/\(.type)")' <<<"$out") == '["@/TXT","@/NS","www/A"]' ]]; then
  echo "ok   the listing follows the pages of the API"
else
  fail "the listing from two pages: $out"
fi
if [[ $(jq -c '.public["example.org"][0] | [.ttl, .values]' <<<"$out") == '[3600,["v=spf1 include:spf.example.net -all","site-verification=\"4f1c2a\""]]' ]]; then
  echo "ok   TXT values come out as plain text, pieces joined"
else
  fail "TXT values: $(jq -c '.public["example.org"][0]' <<<"$out")"
fi
if grep -qF "token-for-the-test" "$tmp/config" && ! grep -qF "token-for-the-test" "$tmp/args"; then
  echo "ok   the token is given on standard input, not as an argument"
else
  fail "the token reached curl's arguments, or not its config"
fi
out=$(fetch gone.example.org 2>&1) && status=0 || status=$?
if [[ $status -eq 2 ]] && grep -qF "zone not found" <<<"$out" && grep -qF "is the zone in another one?" <<<"$out"; then
  echo "ok   a zone the API does not have is named, with the API's message and the usual cause"
else
  fail "an unknown zone gave status $status: $out"
fi
out=$(PATH="$tmp/bin:$PATH" env -u HCLOUD_TOKEN "$repo/bin/dns-listing-hetzner" example.org 2>&1) && status=0 || status=$?
[[ $status -eq 2 ]] && grep -qF "HCLOUD_TOKEN is not set" <<<"$out" && echo "ok   a missing token is named" || fail "no token gave status $status: $out"

if ((failures)); then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "all dns checks passed"
