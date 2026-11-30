#!/usr/bin/env bash
# Writes the example's SOPS files anew: .sops.yaml, secrets/controller.enc.env
# and group_vars/all.sops.yaml.
#
# The values are invented and nobody needs to read them again, so the two age
# keys are made here and thrown away: the repository holds no private key.
# bin/secrets and the tests read key names and recipients only, which SOPS
# leaves in plain text. To change the example's keys, change them below and
# run this again (needs sops and age-keygen); then update inventory.json and
# expected.json.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
keys=$(mktemp -d)
trap 'rm -rf "$keys"' EXIT

age-keygen -o "$keys/person.txt" 2>/dev/null
age-keygen -o "$keys/break-glass.txt" 2>/dev/null
person=$(age-keygen -y "$keys/person.txt")
break_glass=$(age-keygen -y "$keys/break-glass.txt")

cat >.sops.yaml <<EOF
# Example rules. Both recipients are throwaway keys, see generate.sh.
creation_rules:
  - path_regex: (secrets/.*\.enc\.env|group_vars/.*\.sops\.yaml)\$
    age: >-
      $person,
      $break_glass
EOF

mkdir -p secrets group_vars
cat >secrets/controller.enc.env <<'EOF'
TF_VAR_cloud_token=invented-value-1
TF_VAR_dns_token=invented-value-2
SYNC_NETBIRD_TOKEN=invented-value-3
EOF
cat >group_vars/all.sops.yaml <<'EOF'
backup_s3_access_key: invented-value-4
backup_s3_secret_key: invented-value-5
backup_repo_password: invented-value-6
registry_user: invented-value-7
registry_pull_token: invented-value-8
site_licence_key: invented-value-9
EOF

sops encrypt -i secrets/controller.enc.env
sops encrypt -i group_vars/all.sops.yaml
echo "wrote .sops.yaml, secrets/controller.enc.env, group_vars/all.sops.yaml"
