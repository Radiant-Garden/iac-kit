#!/usr/bin/env bash
# dns-powerdns against a real PowerDNS: a server in a container on two
# networks, one inside the NetBird range and one not. The root in
# ci/powerdns/ is applied; every name is asked from both networks; a second
# plan must be empty. Needs Docker, OpenTofu and Go. Everything it starts is
# removed at the end; the state is thrown away (the zone is guarded by
# prevent_destroy, so OpenTofu cannot destroy it).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

image=powerdns/pdns-auth-50:5.0.10
run=kit-pdns-$$
key=ci-key-$$
nb=${run}-netbird
lan=${run}-lan
root=ci/powerdns

cleanup() {
  docker rm -f "$run" "$run-netbird" "$run-lan" >/dev/null 2>&1 || true
  docker network rm "$nb" "$lan" >/dev/null 2>&1 || true
  rm -rf "$root/.terraform" "$root/.terraform.lock.hcl" "$root"/terraform.tfstate*
}
trap cleanup EXIT

docker network create --subnet 100.64.10.0/24 "$nb" >/dev/null
docker network create --subnet 198.51.100.0/24 "$lan" >/dev/null
docker create --name "$run" --network "$nb" --ip 100.64.10.2 -p 127.0.0.1::8081 \
  -e PDNS_AUTH_API_KEY="$key" "$image" \
  --enable-lua-records=yes --edns-subnet-processing=yes >/dev/null
docker network connect --ip 198.51.100.2 "$lan" "$run"
docker start "$run" >/dev/null
# A client on each network, asking with sdig from the same image.
docker run -d --name "$run-netbird" --network "$nb" --ip 100.64.10.50 --entrypoint sleep "$image" infinity >/dev/null
docker run -d --name "$run-lan" --network "$lan" --ip 198.51.100.50 --entrypoint sleep "$image" infinity >/dev/null
port=$(docker port "$run" 8081/tcp | head -n1 | sed 's/.*://')
url=http://127.0.0.1:$port
for _ in $(seq 30); do
  curl -fsS -H "X-API-Key: $key" "$url/api/v1/servers/localhost" >/dev/null 2>&1 && break
  sleep 1
done

export TF_VAR_server_url=$url TF_VAR_api_key=$key
tofu -chdir="$root" init -input=false -backend=false >/dev/null
tofu -chdir="$root" apply -input=false -auto-approve -no-color >/dev/null

status=0
# ask <from> <name> <type> <expected answer, sorted, one line>
ask() {
  local from=$1 name=$2 typ=$3 want=$4 server got
  if [[ $from == netbird ]]; then server=100.64.10.2; else server=198.51.100.2; fi
  got=$(docker exec "$run-$from" sdig "$server" 53 "$name" "$typ" hidettl 2>&1 |
    awk '$1 == 0 && $4 == "IN" {print $NF}' | sort | paste -sd' ' -)
  if [[ $got == "$want" ]]; then
    echo "ok   $from  $name $typ  $got"
  else
    echo "FAIL $from  $name $typ  got '$got', want '$want'" >&2
    status=1
  fi
}

z=svc.example.org
for from in netbird lan netbird; do   # both orders: an answer must not stick to the first sender
  nbip=192.0.2.11
  [[ $from == netbird ]] && nbip=100.64.0.21
  ask "$from" "resolver-01-prod.$z" A "$nbip"
  ask "$from" "resolver.$z" A "$nbip resolver-01-prod.$z."
done
for from in netbird lan; do
  ask "$from" "resolver-02-prod.$z" A "192.0.2.12"
  ask "$from" "wiki-01-prod.$z" A "100.64.0.11"
  ask "$from" "wiki.$z" A "100.64.0.11 wiki-01-prod.$z."
  ask "$from" "docs.$z" A "100.64.0.11 wiki-01-prod.$z. wiki.$z."
  ask "$from" "nas.$z" A "192.0.2.60"
  ask "$from" "nas.$z" AAAA "2001:db8::60"
  ask "$from" "files.$z" A "192.0.2.60 nas.$z."
  ask "$from" "scanner.$z" A "192.0.2.61"
  ask "$from" "printer.$z" A "192.0.2.50"
  ask "$from" "metrics-01-prod.$z" A ""
  ask "$from" "wiki-next.$z" A ""
done

incomplete=$(tofu -chdir="$root" output -json incomplete)
pending=$(tofu -chdir="$root" output -json pending)
[[ $incomplete == '["resolver-02-prod.svc.example.org"]' ]] || { echo "FAIL incomplete: $incomplete" >&2; status=1; }
echo "incomplete: $incomplete"
echo "pending:    $pending"

empty_plan() {
  if tofu -chdir="$root" plan -input=false -detailed-exitcode -no-color "$@" >/dev/null; then
    echo "ok   a second plan is empty"
  else
    echo "FAIL a second plan wants changes:" >&2
    tofu -chdir="$root" plan -input=false -no-color "$@" >&2 || true
    status=1
  fi
}
empty_plan

# Every peer enrols: resolver-02-prod's A record becomes a Lua record, and
# the names that waited are written.
enrolled='peers={"wiki-01-prod"={ip="100.64.0.11"},"resolver-01-prod"={ip="100.64.0.21"},"resolver-02-prod"={ip="100.64.0.22"},"wiki-01-dev"={ip="100.64.0.12"},"wiki-02-prod"={ip="100.64.0.13"},"tracker-01-staging"={ip="100.64.0.14"},"metrics-01-prod"={ip="100.64.0.15"}}'
tofu -chdir="$root" apply -input=false -auto-approve -no-color -var "$enrolled" >/dev/null
ask netbird "resolver-02-prod.$z" A "100.64.0.22"
ask lan "resolver-02-prod.$z" A "192.0.2.12"
ask lan "wiki-next.$z" A "100.64.0.13 wiki-02-prod.$z."
waiting=$(tofu -chdir="$root" output -json incomplete)$(tofu -chdir="$root" output -json pending)
[[ $waiting == '[][]' ]] || { echo "FAIL names still wait after every peer enrolled: $waiting" >&2; status=1; }
empty_plan -var "$enrolled"

# What the server holds, fetched through the API, against the list: the same.
listing=$(mktemp)
PDNS_API_KEY=$key bin/kit dns listing powerdns --url "$url" "$z" >"$listing"
if bin/kit dns -c examples/catalog/catalog.yml -f examples/dns/records.yml audit "$listing" >"$listing.audit"; then
  echo "ok   audit: $(tail -n1 "$listing.audit")"
else
  echo "FAIL audit found differences:" >&2
  cat "$listing.audit" >&2
  status=1
fi
rm -f "$listing" "$listing.audit"
exit $status
