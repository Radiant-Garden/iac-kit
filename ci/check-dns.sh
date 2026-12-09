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
#   - `lint` warns about what the rules allow and is likely a mistake, `probe`
#     asks the network (a stand-in here) about what the file points at, and
#     `takeover` writes the moved blocks and the import list;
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

expect "check summarises" "ok: 4 zones, 46 records (25 from the catalog, 17 from the file, 4 from mail: none)" check
expect "zones tells public from internal for one domain" "written by netbird-zone" zones
expect "list shows a derived challenge name" "wiki-svc-example-org.acme.example.com" list svc.example.org
expect "list says what an address from Tofu points to" "→ address web (from Tofu)" list example.org
expect "list says an instance name points at its peer" "→ peer wiki-01-prod" list
expect "show finds a routed device by its short name" "192.0.2.50  [catalog: routed device]" show printer
expect "list shows the note of a record" "VPN gateway in the office, asked for by the network team" list example.org
expect "show says which records are protected, and the note" "note: Scanner on the second floor" show scanner
expect "show marks a protected record" "[records]  protected" show example.org
expect "show finds a name by its full name" "v=DMARC1; p=quarantine" show _dmarc.example.org
expect "show gives the TTL where one is stated" "(ttl 3600)" show example.org
expect "mail: none gives the four records" "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s" list acme.example.com
expect "mail: none revokes DKIM under every selector" "v=DKIM1; p=" show '*._domainkey.acme.example.com'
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

audit "audit: the listing matches; NS and SOA are left out, a token of an ACME client is shown and left alone" 0 "audit: 28 records match (4 by name and type only), 0 differences, 1 zones without a listing, 1 ACME tokens left alone" audit "$listing"
audit "audit: a token at a challenge target is named as such" 0 "at a challenge target of the catalog" audit "$listing"
audit "audit: with the root's addresses every value is compared" 0 "audit: 28 records match, 0 differences" --addresses "$examples/addresses.json" audit "$listing"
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
audit "audit: a token no challenge name points at is left alone, and said to be that" 0 "2 ACME tokens left alone (1 not at a challenge target)" audit "$tmp/listing.json"
audit "audit: and the table says where it is" 0 "no challenge name of the catalog points here" audit "$tmp/listing.json"
change '.public["acme.example.com"] += [{name: "gone-svc-example-org", type: "TXT", ttl: null, values: ["Zm9v"]}]'
audit "audit: a token for a name the catalog no longer has is reported" 1 "not in code" audit "$tmp/listing.json"
echo '["not a listing"]' >"$tmp/listing.json"
audit "audit: a file that is no listing is wrong use" 2 "is not a listing" audit "$tmp/listing.json"
audit "audit: --json lists every record with its state" 0 '"state": "ok"' --json audit "$listing"

# ── Init ────────────────────────────────────────────────────────────────────
# A first records file from the listing: it has to pass the rules and the
# schema, and audit must find no difference against the listing it came from.
if "$dns" -c "$catalog" init "$listing" >"$tmp/init.yml" 2>"$tmp/stderr"; then
  if out=$("$dns" -c "$catalog" -f "$tmp/init.yml" check 2>&1); then echo "ok   init: the file it writes passes every rule"; else fail "init: its file breaks a rule: $out"; fi
  schema_ok "$tmp/init.yml" && echo "ok   init: and the schema" || fail "init: its file does not pass the schema"
  out=$("$dns" -c "$catalog" -f "$tmp/init.yml" audit "$listing" 2>&1) && status=0 || status=$?
  if [[ $status -eq 0 ]] && grep -qF "audit: 28 records match, 0 differences" <<<"$out"; then
    echo "ok   init: audit finds no difference against the listing it came from"
  else
    fail "init: audit after init: status $status: $out"
  fi
  for want in 'mail: none' 'svc.example.org: {}' '"@":' 'ttl: { txt: 3600 }' 'other: { SRV: ["10 5 5060 sip.example.net."] }' '  - "0 example-org.mail.example.net"' 'cname: autodiscover.example.net' 'a: 203.0.113.10   # address' '#     203.0.113.5 and 2001:db8::5 on:' '#       example.org, www.example.org'; do
    grep -qF -- "$want" "$tmp/init.yml" && echo "ok   init: $want" || fail "init does not write $want: $(cat "$tmp/init.yml")"
  done
  for not in '_acme-challenge' 'wiki-svc-example-org' 'ns1.example.net' 'hostmaster'; do
    grep -qF -- "$not" "$tmp/init.yml" && fail "init writes $not, which is not the file's to state" || echo "ok   init: leaves out $not"
  done
else
  fail "init: $(cat "$tmp/stderr")"
fi
# Many names on one address: the header stays readable.
jq '.public["example.org"] += [range(12) | {name: "site-number-\(.)", type: "A", ttl: null, values: ["203.0.113.5"]}]' "$listing" >"$tmp/many.json"
if "$dns" -c "$catalog" init "$tmp/many.json" >"$tmp/many.yml" 2>"$tmp/stderr" && [[ $(grep -c "site-number-" <(grep '^#' "$tmp/many.yml")) -ge 4 ]] && ! grep '^#' "$tmp/many.yml" | grep -qE '.{81}'; then
  echo "ok   init: names that share an address are listed in lines of at most 80 characters"
else
  fail "init: the header with many names: $(grep '^#' "$tmp/many.yml") $(cat "$tmp/stderr")"
fi
grep -qF "#     203.0.113.5 on:" "$tmp/many.yml" && grep -qF "#     2001:db8::5 on:" "$tmp/many.yml" && echo "ok   init: two addresses on different sets of names stay two entries" || fail "init: addresses on different names were joined: $(grep '^#' "$tmp/many.yml")"
out=$("$dns" -c "$catalog" init 2>&1) && status=0 || status=$?
[[ $status -eq 2 ]] && echo "ok   init: no listing is wrong use" || fail "init without a listing: status $status: $out"
out=$("$dns" -c "$catalog" -f "$examples/nope.yml" init "$listing" 2>&1 >/dev/null) && status=0 || status=$?
[[ $status -eq 0 ]] && echo "ok   init: needs no records file" || fail "init with no records file: status $status: $out"

# ── Lint ────────────────────────────────────────────────────────────────────
weak() { "$dns" -c "$catalog" -f "$examples/lint/records.yml" "$@"; }
if out=$(run lint 2>&1) && grep -qF "lint: 0 warnings" <<<"$out"; then
  echo "ok   lint: nothing to say about the example, its challenge names included"
else
  fail "lint on the example: $out"
fi
out=$(weak lint 2>&1) && status=0 || status=$?
[[ $status -eq 0 ]] && echo "ok   lint: warnings are no failure" || fail "lint gave status $status"
for want in \
  "the SPF record ends in ?all: anyone may send as this domain" \
  "the SPF record ends in ~all: mail from others is marked, not refused" \
  "the zone takes mail but has no DMARC record" \
  "DMARC reports go to example.net, which is no zone of this file" \
  "points at mail.example.org, which has no record in this file" \
  "points at store.example.org, which has no record in this file" \
  "points at mail.example.com, which has no address of its own" \
  "a private address in a public zone: 100.64.0.5" \
  "a TTL of 60 seconds on a mail record" \
  "the zone has web names and no CAA record: any certificate authority may issue for it" \
  "lint: 9 warnings, 1 hints"; do
  grep -qF -- "$want" <<<"$out" && echo "ok   lint: $want" || fail "lint does not say \"$want\": $out"
done
[[ $(weak --json lint | jq -c '[length, ([.[] | select(.level == "hint")] | length)]') == "[10,1]" ]] && echo "ok   lint: --json lists warnings and hints with their level" || fail "lint --json"
grep -qE "example.com +@ +CAA" <<<"$out" && fail "lint asks for CAA in a zone without web names: $out" || echo "ok   lint: no CAA hint for a zone without web names"
grep -qE "old +A " <<<"$out" && fail "lint warns about a short TTL that is no mail record: $out" || echo "ok   lint: a short TTL elsewhere is left to whoever chose it"

# ── Probe ───────────────────────────────────────────────────────────────────
# Stand-ins for dig and curl. One target is gone, one host exists without an
# address, the target of a DKIM CNAME exists and has no address either (it
# holds a TXT record); one name answers on 443 with a certificate that is not
# its own, one answers nothing at all.
mkdir "$tmp/net"
cat >"$tmp/net/dig" <<'DIG'
#!/usr/bin/env bash
name=${*: -2:1}; type=${*: -1}
case $name in
  gone.example.net) echo ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 1" ;;
  autodiscover.example.net | selector1-example-org._domainkey.example.net) echo ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1" ;;
  *) echo ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1"; printf '%s.\t300\tIN\t%s\tvalue\n' "$name" "$type" ;;
esac
DIG
cat >"$tmp/net/curl" <<CURL
#!/usr/bin/env bash
echo "\$*" >>"$tmp/curl-args"
case "\$*" in
  *old.example.org:443:*) exit 60 ;;
  *//host.example.com/*) exit 7 ;;
  *erp.example.org*) exit 6 ;;
esac
exit 0
CURL
chmod +x "$tmp/net/dig" "$tmp/net/curl"
probe() { # probe <description> <status> <needle> <file> [option]
  local what=$1 want=$2 needle=$3 file=$4 out status; shift 4
  out=$(PATH="$tmp/net:$PATH" "$dns" -c "$catalog" -f "$file" probe "$@" 2>&1) && status=0 || status=$?
  if [[ $status -eq $want ]] && grep -qF -- "$needle" <<<"$out"; then echo "ok   $what"; else fail "$what: status $status (want $want), \"$needle\" not in: $out"; fi
}
probe "probe: a name that is gone is found" 1 "gone.example.net does not exist" "$examples/lint/records.yml"
probe "probe: a host that exists without an address is found" 1 "autodiscover.example.net exists but has no address" "$examples/records.yml"
probe "probe: names inside the file's own zones are not asked" 1 "probe: 2 asked, 1 findings" "$examples/lint/records.yml"
out=$(PATH="$tmp/net:$PATH" run probe 2>&1) || true
grep -qF "selector1" <<<"$out" && fail "probe expects an address behind a DKIM CNAME: $out" || echo "ok   probe: the target of a CNAME at an _underscore name needs no address"
probe "probe: --connect finds a certificate that is not the name's" 1 "203.0.113.9 answers https://old.example.org with a certificate that is not for this name" "$examples/lint/records.yml" --connect
probe "probe: no answer on 443 and 80 is a hint, not a finding" 1 "probe: 5 asked, 2 findings, 1 hints" "$examples/lint/records.yml" --connect
probe "probe: the hint says what it cannot know" 1 "a service on another port looks the same" "$examples/lint/records.yml" --connect
grep -qF "100.64.0.5" "$tmp/curl-args" && fail "probe connects to a private address: $(cat "$tmp/curl-args")" || echo "ok   probe: a private address is not connected to"
grep -qF -- "--connect-to old.example.org:443:203.0.113.9:443 https://old.example.org/" "$tmp/curl-args" && echo "ok   probe: what is asked is the address the file states, under the name" || fail "probe does not ask the address the file states: $(cat "$tmp/curl-args")"
out=$(PATH="$tmp/net:$PATH" "$dns" -c "$catalog" -f "$examples/dns-off.yml" probe 2>&1) && status=0 || status=$?
[[ $status -eq 0 ]] && grep -qF "probe: 0 asked, 0 findings" <<<"$out" && echo "ok   probe: nothing to ask is fine" || fail "probe with nothing to ask: status $status: $out"

# ── Takeover ────────────────────────────────────────────────────────────────
state="$examples/takeover/state.json"
if out=$(run takeover --state "$state" --call example.org=dns_public "$listing" 2>&1); then
  for want in \
    'from = hcloud_zone_rrset.www_a' \
    'to   = module.dns_public.hcloud_zone_rrset.this["www/A"]' \
    'from = hcloud_zone_rrset.challenge["wiki"]' \
    'to   = module.dns_svc_example_org.hcloud_zone_rrset.this["_acme-challenge.wiki/CNAME"]' \
    'for_each = toset(["@/A","@/AAAA","@/CAA","@/MX","_dmarc/TXT","_sip._tcp/SRV","autodiscover/CNAME","selector1._domainkey/CNAME"])' \
    'id       = module.dns_public.import_ids[each.key]' \
    '# already in the call: 1 record set(s)' \
    'OpenTofu destroys these unless the file states them: hcloud_zone_rrset.legacy' \
    'given by id, not by name): hcloud_zone_rrset.by_id'; do
    grep -qF -- "$want" <<<"$out" && echo "ok   takeover: $want" || fail "takeover does not print \"$want\": $out"
  done
  grep -qF "hcloud_server" <<<"$out" && fail "takeover names a resource that is no record set" || echo "ok   takeover: only record sets are read from the state"
  grep -qF 'from = module.dns_public.hcloud_zone_rrset.this' <<<"$out" && fail "takeover moves a record set that is in the call already" || echo "ok   takeover: what is in the call already is not moved again"
else
  fail "takeover: $out"
fi
if out=$(run takeover --state "$state" "$listing" 2>&1) && grep -qF "# example.org: module.dns_public" <<<"$out" && ! grep -qF 'from = module.' <<<"$out"; then
  echo "ok   takeover: without --call, the call that writes a zone already is kept"
else
  fail "takeover without --call renames a call: $out"
fi
grep -qF "# acme.example.com: module.dns_acme_example_com" <<<"$out" && echo "ok   takeover: a name is made up only for a zone no call writes yet" || fail "takeover: no made-up name for a zone without a call: $out"
if out=$(run takeover --state - --call example.org=dns_public <"$state" 2>&1) && grep -qF "no listing given" <<<"$out" && ! grep -qF "import {" <<<"$out"; then
  echo "ok   takeover: the state can come on standard input; without a listing nothing is imported"
else
  fail "takeover from standard input without a listing: $out"
fi
out=$(run takeover "$listing" 2>&1) && status=0 || status=$?
[[ $status -eq 2 ]] && grep -qF "needs --state" <<<"$out" && echo "ok   takeover: no state is wrong use" || fail "takeover without --state: status $status: $out"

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
# Two projects in one call: each zone is asked with the token of its variable.
cat >"$tmp/bin/curl" <<CURL
#!/usr/bin/env bash
config=\$(cat)
for a in "\$@"; do case \$a in */zones/*) zone=\${a#*/zones/}; zone=\${zone%%/*}; echo "\$zone \$config" >>"$tmp/asked" ;; esac; done
cat "$tmp/p2.json"
CURL
if out=$(PATH="$tmp/bin:$PATH" env -u HCLOUD_TOKEN MAIN=token-main ACME=token-acme "$repo/bin/dns-listing-hetzner" --token-env MAIN example.org --token-env ACME acme.example.com) &&
  [[ $(jq -c '.public | keys' <<<"$out") == '["acme.example.com","example.org"]' ]] &&
  grep -q '^example.org .*token-main' "$tmp/asked" && grep -q '^acme.example.com .*token-acme' "$tmp/asked" && ! grep -q '^example.org .*token-acme' "$tmp/asked"; then
  echo "ok   zones of two projects are listed in one call, each with its own token"
else
  fail "--token-env: $out $(cat "$tmp/asked" 2>/dev/null)"
fi
out=$(PATH="$tmp/bin:$PATH" env -u NOPE "$repo/bin/dns-listing-hetzner" --token-env NOPE example.org 2>&1) && status=0 || status=$?
[[ $status -eq 2 ]] && grep -qF "NOPE is not set" <<<"$out" && echo "ok   the variable a missing token should be in is named" || fail "--token-env with an unset variable: status $status: $out"

if ((failures)); then
  echo "$failures check(s) failed" >&2
  exit 1
fi
echo "all dns checks passed"
