# powerdns

PowerDNS for internal names: the authoritative server that holds the internal
zones, and a recursor in front of it that clients ask. A name can answer by
the network a query comes from: the NetBird address to a device in NetBird,
the LAN address to everyone else. The records are written by OpenTofu through
the API; this role makes the server and nothing in its zones.

```yaml
- name: PowerDNS on both resolvers
  hosts: resolvers
  become: true
  roles:
    - role: radiantgarden.iac_kit.netbird      # first: the API listens on the NetBird address
    - role: radiantgarden.iac_kit.powerdns
      vars:
        powerdns_zones: [svc.example.org]
        powerdns_api_key: "{{ lookup('ansible.builtin.env', 'POWERDNS_API_KEY') }}"
```

An example play: [`examples/ansible/powerdns.yml`](../../../examples/ansible/powerdns.yml).

## What it sets up

| Part | How |
|---|---|
| packages | from PowerDNS's own repository, signed, its key pinned by checksum: Authoritative 5.0, Recursor 5.3 (`powerdns_auth_series`, `powerdns_recursor_series`) |
| the authoritative server | a local SQLite database; listens on `127.0.0.1:5300` only; Lua records on; reads the client's network (EDNS Client Subnet); a zone the API creates gets an SOA with the server's own name and a negative TTL of 60 seconds |
| the API | on the host's NetBird address (interface `wt0`), port 8081, answering the NetBird range only; the key from `powerdns_api_key` |
| the recursor | on port 53 (`powerdns_listen`), for the networks in `powerdns_allow_from`; each zone of `powerdns_zones` to the authoritative server, with the client's network passed on; `powerdns_forward_zones` to the servers named there; everything else resolved from the root, or by `powerdns_upstream` |

The settings file of each holds what it needs and nothing else; the role
writes both whole. `/etc/powerdns/pdns.conf` holds the API key and is readable
by root and PowerDNS only.

## Answers by network, through the recursor

The authoritative server sees the recursor as the sender of every query, not
the client. Four settings make the answer by network survive that, and the
role makes all four:

- the recursor adds the client's network to the query (`ecs.add_for`). By
  default it does not for private ranges and the NetBird range, and then
  every client looks like a LAN client;
- it does so for the internal zones (`outgoing.edns_subnet_allow_list`); by
  default for none;
- the authoritative server reads it (`edns-subnet-processing`);
- Lua records are on (`enable-lua-records`).

If one of them is lost, nothing fails: every client silently gets the LAN
address. The test below asks from both networks for that reason.

The internal zones and the forwarded ones carry a negative trust anchor in the
recursor. They are not signed, and a zone under a signed public domain would
otherwise fail validation for every client that asks for it (as `dig` does by
default).

## The phases of a directory's DNS

The layout stays the same when clients move from the directory's DNS to this
server:

| Phase | Clients ask | Set |
|---|---|---|
| start | the domain controller, which forwards the internal zone here | `powerdns_zones` |
| later | this server, which forwards the directory's zones to the domain controllers | also `powerdns_forward_zones`, and `powerdns_upstream` if the rest goes through a resolver |
| end | this server; the directory's DNS is off | `powerdns_forward_zones` empty again |

## Port 53 and systemd-resolved

On Ubuntu, systemd-resolved listens on `127.0.0.53:53` and `127.0.0.54:53`.
Then nothing else can listen on port 53 of every address (tried: binding
`0.0.0.0:53` fails for UDP and TCP, also with `SO_REUSEPORT`). The role looks
before it installs anything, and when something else holds port 53 and
`powerdns_listen` names every address, it stops and says what holds it. Then
either:

- turn the stub off (`DNSStubListener=no` in `/etc/systemd/resolved.conf`,
  restart systemd-resolved), or
- set `powerdns_listen` to the host's own addresses, e.g.
  `[127.0.0.1, 192.0.2.10, 100.64.0.10]`.

The role changes nothing about the host's own resolver. Debian has no stub.

## After a reboot

PowerDNS starts before NetBird has its address. On its own, the server would
run on without the API, which listens on that address only, until someone
restarted it. So the unit sets `ip_nonlocal_bind` before each start (in a
drop-in, `/etc/systemd/system/pdns.service.d/iac-kit.conf`): the API binds to
the address before the address exists, and answers as soon as NetBird is up.
It is set for the host's network namespace only; in an unprivileged container
`/etc/sysctl.d` is skipped at boot, the unit's way is not. The recursor does
the same for its own addresses (`non_local_bind`).

## Why PowerDNS's repository, not the distribution's

The distributions differ by system: Authoritative 4.9, 4.7 and 4.8 and
Recursor 5.4, 4.8 and 4.9 on Debian 13, Debian 12 and Ubuntu 24.04. The
recursor's settings are written differently before 5.0, and 4.7 is no longer
maintained. PowerDNS's repository has the same versions for all three, the
ones that were tried, and one form of settings. Its packages are preferred over
the distribution's of the same name (`/etc/apt/preferences.d/powerdns`).

## Variables

| Variable | Default | |
|---|---|---|
| `powerdns_zones` | – | the internal zones, at least one |
| `powerdns_api_key` | – | the API key; never in a file of the repository |
| `powerdns_api_address` | the address of `wt0` | where the API listens |
| `powerdns_api_port` | `8081` | |
| `powerdns_api_allow_from` | `[100.64.0.0/10]` | who the API answers. Who in NetBird may reach it is the catalog's: the port belongs to a role of the app |
| `powerdns_listen` | `["0.0.0.0", "::"]` | where the recursor listens |
| `powerdns_allow_from` | `[]`: the recursor's own default, the private ranges, link-local, loopback and the NetBird range | who may ask the recursor |
| `powerdns_forward_zones` | `[]` | `{ zone, servers }`: zones other servers answer |
| `powerdns_upstream` | `[]` | resolvers for everything else; empty: from the root |
| `powerdns_soa_name` | `<inventory name>.<first zone>` | the name in a new zone's SOA |
| `powerdns_soa_negative_ttl` | `60` | seconds |
| `powerdns_auth_port` | `5300` | the authoritative server's port on loopback |
| `powerdns_auth_series`, `powerdns_recursor_series` | `"50"`, `"53"` | release series in PowerDNS's repository |
| `powerdns_apt_key_checksum` | the key's SHA-256 | empty: whatever the repository serves over TLS |

A dry run on a host without PowerDNS stops early and says what a real run
would do; on a host with it, it goes through everything.

## What has been tried

In containers with systemd, Authoritative 5.0.10 and Recursor 5.3.15 from
PowerDNS's repository, ansible-core 2.20.4, on Debian 13, Debian 12 and
Ubuntu 24.04 (with systemd-resolved running), each on two networks, one in
the NetBird range and one standing for the LAN:

- each fresh, then a second run and a dry run without a change;
- on Ubuntu, the role stops with the stub's addresses named while
  `powerdns_listen` is the default, and runs with the host's own addresses;
- through the API (from the NetBird side): a zone, a Lua record that returns
  the NetBird address to `100.64.0.0/10` and the LAN address to everyone else,
  an alias to it and a plain A record. Asked through the recursor from a
  client on each network, in both orders: each side got its own address,
  through the alias too, the cached answers as well; the plain record the
  same for both. The new zone's SOA had the server's name and 60;
- without `100.64.0.0/10` in `ecs.add_for`, the NetBird client got the LAN
  address; the next run of the role put it back;
- without the negative trust anchor, a query for a name in the internal zone
  (under a signed public domain) failed with SERVFAIL, and passed with it;
- a forwarded zone and an upstream resolver for the rest, next to the
  internal zone;
- the API listens on the NetBird address only, and the role checks it
  answers;
- with no `wt0` and no address given, the role stops and says to run the role
  `netbird` first; with a `wt0` the API took its address;
- a restart without `wt0`: the API listened on the address all the same, and
  answered once `wt0` came up, without a restart of PowerDNS (before the
  drop-in: no API until a restart).

Not tried: a Proxmox container, real NetBird, a query that comes through
NetBird's nameserver group.

## Limits

- Debian 12 and 13 and Ubuntu 24.04, with systemd.
- One server by itself. Two servers are two runs of the role and two calls of
  the OpenTofu module; neither knows the other.
- Nothing about zones or records, DNSSEC, zone transfers.
- CI checks the role by lint and a syntax check only; the containers above
  were run by hand.
