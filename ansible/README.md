# radiantgarden.iac_kit

The Ansible half of the kit: roles for the hosts that the OpenTofu modules
describe. Installed from git, at the same tag as the modules:

```yaml
# requirements.yml
collections:
  - name: https://github.com/Radiant-Garden/iac-kit.git#/ansible
    type: git
    version: v0.6.0
```

```sh
ansible-galaxy collection install -r requirements.yml
```

| Role | |
|---|---|
| [`netbird`](roles/netbird/README.md) | the NetBird client on a host or guest: installed from the signed package repository (apt or dnf) and enrolled under the host's name |

Needs ansible-core 2.16 or later. Each role says which systems it is written
for.
