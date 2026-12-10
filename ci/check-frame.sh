#!/usr/bin/env bash
# What OpenTofu shows for a broken file: "Invalid value for variable" with
# the kit's message, and nothing else. A run of `tofu test` cannot expect a
# failure of a module, so this plans the example root examples/dns with a
# broken catalog and with a broken records file and reads the error.
# Needs tofu and Go (bin/kit builds the program).
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
root=$repo/examples/dns
tofu -chdir="$root" init -input=false -backend=false >/dev/null
status=0

expect() { # what, the plan's -var arguments, then the texts the error must hold
  local what=$1 vars=$2
  shift 2
  local out
  if out=$(tofu -chdir="$root" plan -input=false -no-color -lock=false $vars 2>&1); then
    echo "FAIL $what: the plan succeeded" >&2
    status=1
    return
  fi
  for text in "Error: Invalid value for variable" "$@"; do
    if [[ $out != *"$text"* ]]; then
      echo "FAIL $what: the error lacks: $text" >&2
      echo "$out" >&2
      status=1
      return
    fi
  done
  local n
  n=$(grep -c '^Error: ' <<<"$out")
  if [[ $n -ne 1 ]]; then
    echo "FAIL $what: $n errors, one expected" >&2
    echo "$out" >&2
    status=1
    return
  fi
  echo "ok   $what"
}

expect "a broken catalog" "-var=catalog_file=../catalog/invalid/app-name.yml" \
  "Catalog: app names must be DNS labels" "app-name.yml:"
expect "a missing catalog" "-var=catalog_file=../catalog/nope.yml" \
  "Catalog:" "nope.yml"
expect "a broken records file" "-var=records_file=invalid/cname-and-other.yml" \
  "DNS: a name with a CNAME has no other record" "cname-and-other.yml:"
# A Go too old to build the program: the same frame, with what to do.
fake=$(mktemp -d)
trap 'rm -rf "$fake"; rm -f "$repo"/.build/kit-*.stamp' EXIT
real=$(command -v go)
cat >"$fake/go" <<SH
#!/usr/bin/env bash
if [[ "\$*" == "env GOVERSION" ]]; then echo go1.26.3; exit 0; fi
exec "$real" "\$@"
SH
chmod +x "$fake/go"
rm -f "$repo"/.build/kit-*.stamp
PATH=$fake:$PATH expect "a Go too old" "" "kit: needs Go 1.27 or later" "go1.26.3"
exit $status
