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
2. Adds NetBird's package repository with its signing key and installs the
   package. apt checks every package against that key.
3. Installs and starts the service.
4. Enrols the peer, if it has no identity yet, under `netbird_hostname`. If
   that fails, the play says what the client answered, without the key.
5. Connects a peer that is enrolled and not connected, and changes nothing
   else about it.

**A peer that is enrolled is left alone.** No second enrolment, no change of
its name or its switches: its id and its address in NetBird stay as they are.
So a host that was set up another way can be put under this role without
losing its identity.

## Variables

| Variable | Default | |
|---|---|---|
| `netbird_setup_key` | empty | The key for the first enrolment. Needed only while the peer is not enrolled. Hand it in from where it is kept; never write it into a file. It goes to the client through the environment and is not logged |
| `netbird_hostname` | the inventory name | The peer's name in NetBird. The kit's OpenTofu modules look a peer up by the name of its instance, so this has to be that name |
| `netbird_disable_dns` | `false` | The host keeps its own resolver |
| `netbird_disable_client_routes` | `false` | The host takes no routes from other peers |
| `netbird_management_url` | empty | The management server of a NetBird you run yourself |
| `netbird_apt_key_checksum` | empty | `sha256:<hex>` of the repository's signing key, to accept only that key |

A guest that runs one service and only takes connections in sets both
switches to `true`. They are given at the enrolment; changing them later for
an enrolled peer is done with the client on the host, not by this role.

## Groups come from OpenTofu

The setup key gives a peer no groups. Which group a peer is in is decided by
the [`netbird`](../../../tofu/modules/netbird/README.md) module from the
catalog, with the first apply after the peer has enrolled.

## Limits

- Debian and Ubuntu, with systemd.
- The signing key is taken as the repository serves it unless
  `netbird_apt_key_checksum` pins it.
- CI checks it by lint and a syntax check only.
- Tried in a Debian 12 container with systemd, client 0.85.0: the repository,
  the package and the service are set up, a second run changes nothing, and
  an enrolment with a key that is none is refused by NetBird with its own
  message. Not tried: an enrolment that succeeds, and a host that is enrolled
  and disconnected (step 5).
