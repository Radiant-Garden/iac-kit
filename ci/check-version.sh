#!/usr/bin/env bash
# One version for the whole kit: the newest release in docs/CHANGELOG.md is
# the collection's version in ansible/galaxy.yml, every tag the docs pin
# (?ref=, version:, KIT_VERSION) is that release, and a tag being built is
# that release too.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

release=$(sed -n 's/^## \[\([0-9][0-9.]*\)\] - .*/\1/p' docs/CHANGELOG.md | head -n1)
[[ -n $release ]] || { echo "no release heading in docs/CHANGELOG.md" >&2; exit 1; }
galaxy=$(sed -n 's/^version: *//p' ansible/galaxy.yml)
status=0
if [[ $galaxy != "$release" ]]; then
  echo "ansible/galaxy.yml says version $galaxy, the newest release in docs/CHANGELOG.md is $release" >&2
  status=1
fi

# Pins in the docs and examples that a reader copies.
while IFS=: read -r file line text; do
  echo "$file:$line pins another version than v$release: $text" >&2
  status=1
done < <(git grep -nE '(\?ref=|version: |KIT_VERSION: )v[0-9]+\.[0-9]+\.[0-9]+' -- '*.md' '*.yml' ':!docs/CHANGELOG.md' |
  grep -vE "(\?ref=|version: |KIT_VERSION: )v${release//./\\.}([^0-9.]|$)" || true)

if [[ ${GITHUB_REF_TYPE:-} == tag && ${GITHUB_REF_NAME:-} != "v$release" ]]; then
  echo "the tag ${GITHUB_REF_NAME} is not the newest release v$release" >&2
  status=1
fi
[[ $status -eq 0 ]] && echo "version: v$release everywhere"
exit $status
