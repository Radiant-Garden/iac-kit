# netbird

The NetBird client on a host or guest: installed from NetBird's signed
package repository, running as a service, and enrolled once under the host's
name.

```yaml
- hosts: guests
  become: true
  roles:
    - role: radiantgarden.iac_kit.netbird
      vars:
        netbird_setup_key: "{{ lookup('ansible.builtin.pipe', 'tofu output -raw setup_key') }}"
```

## What it does

1. Checks that `/dev/net/tun` is there. In a container the host has to pass
   it in; without it the client installs and then cannot connect.
2. Adds NetBird's package repository and installs the package: with apt on
   Debian and Ubuntu, with dnf on the Red Hat family. Both check every
   package against NetBird's signing key.
3. Makes sure the service is installed, enabled and running.
4. Enrols the peer, if it has no identity yet, under `netbird_hostname`. If
   that fails, the play says what the client answered, without the key.
5. Connects a peer that is enrolled and not connected, and changes nothing
   else about it.

**A peer that is enrolled is left alone.** No second enrolment, no change of
its name or its switches: its id and its address in NetBird stay as they are.
So a host that was set up another way can be put under this role without
losing its identity.

**A host NetBird's own install script set up is taken over.** On apt systems
the script leaves a repository entry with a key of its own; this role removes
both before it adds its entry, because apt reads no source at all when one
repository is named twice with two keys. On dnf systems the script's
repository is the same as this role's and stays as it is.

**The package is installed, not upgraded.** A client that is there keeps its
version; upgrading it is a decision of its own.

**A dry run** (`--check`) goes through everything on a host that has NetBird.
On one that has none it stops after the first checks and says so, since what
follows depends on a package it did not install.

## Variables

| Variable | Default | |
|---|---|---|
| `netbird_setup_key` | empty | The key for the first enrolment. Needed only while the peer is not enrolled. Hand it in from where it is kept; never write it into a file. It goes to the client through the environment and is not logged |
| `netbird_hostname` | the inventory name | The peer's name in NetBird. The kit's OpenTofu modules look a peer up by the name of its instance, so this has to be that name |
| `netbird_disable_dns` | `false` | The host keeps its own resolver |
| `netbird_disable_client_routes` | `false` | The host takes no routes from other peers |
| `netbird_management_url` | empty | The management server of a NetBird you run yourself |
| `netbird_apt_key_checksum` | empty | apt systems: `sha256:<hex>` of the repository's signing key, to accept only that key. Without it the key is fetched once and then kept |

A guest that runs one service and only takes connections in sets both
switches to `true`. They are given at the enrolment; changing them later for
an enrolled peer is done with the client on the host, not by this role.

## Groups come from OpenTofu

The setup key gives a peer no groups. Which group a peer is in is decided by
the [`netbird`](../../../tofu/modules/netbird/README.md) module from the
catalog, with the first apply after the peer has enrolled.

## What has been tried

In containers with systemd, client 0.85.0, on Ubuntu 24.04, Debian 12 and
Rocky Linux 9, each fresh and after NetBird's own install script:

- repository, package and service are set up, and a second run changes
  nothing;
- after the install script: on Ubuntu its entry and key are replaced and
  apt reads its sources again; on Rocky nothing changes;
- a dry run on both kinds of host;
- an enrolment with a key that is none is refused by NetBird, and the play
  shows its message without the key.

And on two hosts in use, each enrolled, connected and set up by the install
script, with client 0.76.3: an Ubuntu 24.04 host (the script's entry and key
replaced, apt reading its sources cleanly afterwards) and an AlmaLinux 10
host (no change at all). On both the peer's id, its address and the client's
version were the same afterwards, the service was not restarted, the tunnel
stayed up, and a second run changed nothing. A repository that had a role
of its own for this now uses this one in its place.

Not tried: an enrolment that succeeds, and a host that is enrolled and
disconnected (step 5).

## Limits

- Debian, Ubuntu and the Red Hat family, with systemd.
- On apt systems the signing key is taken as the repository serves it unless
  `netbird_apt_key_checksum` pins it.
- CI checks the role by lint and a syntax check only; the containers above
  were run by hand.
