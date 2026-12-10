# radiantgarden.iac_kit

The Ansible half of the kit: roles for the hosts that the OpenTofu modules
describe. Installed from git, at the same tag as the modules:

```yaml
# requirements.yml
collections:
  - name: https://github.com/Radiant-Garden/iac-kit.git#/ansible
    type: git
    version: v0.8.2
```

```sh
ansible-galaxy collection install -r requirements.yml -p collections
```

Two things to know about a collection that comes from git:

- **Install it into the repository**, as above, with `collections_path =
  collections` first in `ansible.cfg` and the directory ignored by git. The
  default place is shared by every repository of a user; two that pin
  different versions of the kit would overwrite each other there.
- **Pin the tag the OpenTofu modules are pinned to**, so that one name
  stands for one version of the kit everywhere. What is installed says only
  the version of the collection (`0.6.0`), not the commit it came from. A
  check "is what the file pins installed" has to keep a record of its own,
  for example a copy of `requirements.yml` next to what was installed.

| Role | |
|---|---|
| [`netbird`](roles/netbird/README.md) | the NetBird client on a host or guest: installed from the signed package repository (apt or dnf) and enrolled under the host's name |
| [`powerdns`](roles/powerdns/README.md) | PowerDNS for internal names, with a recursor in front: a name answers by the network a query comes from; the records are OpenTofu's, through the API |

Needs ansible-core 2.16 or later. Each role says which systems it is written
for.
