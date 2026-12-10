#!/usr/bin/env bash
# bin/kit: builds once, without network, rebuilds when a source's content
# changes (not its date), builds where a read-only checkout can't, reads
# every form of a Go version, and answers the kit's modules with a verdict
# when it can't build. Works on a copy of the checkout; needs Go on PATH.
set -euo pipefail

src=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d)
trap 'chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

copy() {
  mkdir -p "$1"
  (cd "$src" && tar cf - bin cmd internal schema vendor go.mod go.sum) | (cd "$1" && tar xf -)
}
kit=$tmp/kit
copy "$kit"
build=$kit/.build/kit-$(uname -s)-$(uname -m)
id() { ls -i "$build" | awk '{print $1}'; }

# The first build needs no network: an empty module cache and no proxy.
GOMODCACHE=$tmp/modcache GOPROXY=off GOFLAGS= "$kit/bin/kit" --help >/dev/null || fail "the build needs the network"
[[ -x $build && -f $build.stamp ]] || fail "the first run builds $build"
first=$(id)

"$kit/bin/kit" --help >/dev/null
[[ $(id) == "$first" ]] || fail "a second run builds again"

touch "$kit/internal/rule/rule.go"
"$kit/bin/kit" --help >/dev/null
[[ $(id) == "$first" ]] || fail "a newer date alone builds again"

echo "// changed" >>"$kit/internal/rule/rule.go"
"$kit/bin/kit" --help >/dev/null
[[ $(id) != "$first" ]] || fail "a changed source does not build again"

# A build another system made under the same name would not run; the name
# carries system and processor, so it is never taken for this one's.
[[ $(basename "$build") == kit-$(uname -s)-$(uname -m) ]] || fail "the build is not named by platform"

# Read-only: the build goes to the user's cache.
ro=$tmp/ro
copy "$ro"
chmod -R a-w "$ro"
XDG_CACHE_HOME=$tmp/cache "$ro/bin/kit" --help >/dev/null || fail "a read-only checkout can't build"
ls "$tmp"/cache/iac-kit/*/kit-* >/dev/null 2>&1 || fail "a read-only checkout builds into the cache"

# Versions: a fake go names its version and hands everything else on.
real=$(command -v go)
fake=$tmp/fake
mkdir -p "$fake"
cat >"$fake/go" <<EOF
#!/usr/bin/env bash
if [[ "\$*" == "env GOVERSION" ]]; then echo "\$FAKE_GO_VERSION"; exit 0; fi
exec "$real" "\$@"
EOF
chmod +x "$fake/go"
for v in go1.27.0 go1.28rc1 "devel go1.28-abcdef Tue Jan 1 2027" go2.0; do
  rm -f "$build.stamp"
  FAKE_GO_VERSION=$v PATH=$fake:$PATH "$kit/bin/kit" --help >/dev/null 2>&1 || fail "Go version $v is refused"
done
for v in go1.26.9 go1.9 ""; do
  rm -f "$build.stamp"
  out=$(FAKE_GO_VERSION=$v PATH=$fake:$PATH "$kit/bin/kit" --help 2>&1) && fail "Go version '$v' is taken"
  [[ $out == *"needs Go 1.27 or later"* ]] || fail "Go version '$v': $out"
done

# Called by a module, a Go too old is a verdict OpenTofu shows like a broken
# file (exit 0, ok false, the message), not a failed program; also with the
# bash of macOS (3.2).
for sh in bash /bin/bash; do
  for what in catalog dns; do
    rm -f "$build.stamp"
    out=$(echo '{}' | FAKE_GO_VERSION=go1.26.3 PATH=$fake:$PATH "$sh" "$kit/bin/kit" tofu $what) ||
      fail "tofu $what with an old Go fails instead of answering ($sh)"
    python3 -c 'import json,sys; v=json.loads(sys.argv[1]); assert v["ok"]=="false" and "needs Go 1.27" in v["errors"] and v["model"]=="null", v' "$out" ||
      fail "tofu $what with an old Go: $out"
  done
  rm -f "$build.stamp"
  FAKE_GO_VERSION=go1.26.3 PATH=$fake:$PATH "$sh" "$kit/bin/kit" >/dev/null 2>&1 && fail "no arguments and an old Go is taken ($sh)"
done

echo "bin/kit: ok"
