# dns-powerdns

Writes one internal zone to one PowerDNS server from the list of the
[`dns`](../dns/README.md) module. An instance name answers by who asks: a
device inside the NetBird range gets the peer's NetBird address, a device on
the LAN the guest's LAN address. One call per zone and server.

```hcl
module "dns_internal_01" {
  source    = "git::https://github.com/Radiant-Garden/iac-kit.git//tofu/modules/dns-powerdns?ref=v0.8.2"
  providers = { powerdns = powerdns.resolver_01 }

  zone        = module.catalog.site.domains.services
  dns         = module.dns
  guests      = module.catalog.guests      # the LAN address of every guest
  peers       = module.peers.peers         # netbird-peers: the NetBird address of every instance
  nameservers = ["resolver-01-prod.svc.example.org.", "resolver-02-prod.svc.example.org."]
}
```

A full root, with two servers: [`examples/dns-powerdns/main.tf`](../../../examples/dns-powerdns/main.tf).

## What it writes

| Entry of the list | Written as |
|---|---|
| an instance name, a guest whose peer has enrolled | a Lua record: the NetBird address to a sender inside `netbird_range`, the LAN address to everyone else |
| an instance name, a guest whose peer has not enrolled yet | an A record with the LAN address; the name is listed under `incomplete` |
| an instance name on a shared host (no LAN address), peer enrolled | an A record with the NetBird address |
| an instance name with neither | nothing; listed under `pending` |
| a name that ends at an instance (an alias, a CNAME at it) | as stated, once that instance is written; until then listed under `pending` |
| every other record of the zone | as stated: the same answer for everyone |

Values are written as PowerDNS holds them: a CNAME or MX host with the final
dot, TXT in quoted strings of at most 255 characters. Every address that goes
into Lua text is checked to be an IPv4 address, and `netbird_range` to be a
network in CIDR form: a record of type LUA is code the server runs.

When a peer enrols, the next apply replaces the guest's A record with a Lua
record. The provider replaces a record set whose value changes (delete, then
create), so for a moment the name does not exist; a short negative TTL in the
zone's SOA (the role `powerdns` sets it) keeps a resolver from remembering
that.

## The server has to read who asks

A Lua record answers by the address PowerDNS sees as the sender. With a
recursor in front, that is the recursor, and every device gets the LAN
address, without an error anywhere. So the recursor passes the client's
network on (EDNS Client Subnet) for the zone, and the authoritative server
reads it (`edns-subnet-processing`), with Lua records switched on
(`enable-lua-records`). The role [`powerdns`](../../../ansible/roles/powerdns/README.md)
sets all of this up.

## Guards

- The zone has `prevent_destroy`: replacing it would take every record along.
- Its nameservers are set when it is created and then left alone: the provider
  replaces the zone when they change.
- The module expects to be the only thing that writes to the zone. A record
  that already exists, made by hand, is written over without a word; for a
  server that holds records already, compare first with
  `kit dns listing powerdns` and `kit dns audit`.

## Two servers

Two servers that stand alone are two calls, each with its own provider; nothing
replicates between them. With one server down a plain plan fails, since the
provider cannot reach it. Plan and apply the other one alone with
`tofu plan -exclude=module.<that call>`; the next plain plan after the server
is back shows exactly what it missed.

The API is reached at the server's NetBird address (from `netbird-peers`),
never by a name the server answers itself: otherwise a broken zone would lock
OpenTofu out of repairing it.

## NetBird clients

A NetBird client asks the servers through a nameserver group for the zone. It
needs the NetBird provider, so it belongs in the root that holds NetBird:

```hcl
resource "netbird_nameserver_group" "services" {
  name                   = "services"
  description            = "Internal names, answered by PowerDNS"
  domains                = [module.catalog.site.domains.services]
  search_domains_enabled = false
  primary                = false
  enabled                = true
  groups                 = [for g in module.catalog.site.dns.distribution_groups : module.netbird.groups[g]]
  nameservers = [
    for i in ["resolver-01-prod", "resolver-02-prod"] : { ip = module.peers.peers[i].ip, ns_type = "udp", port = 53 }
  ]
}
```

Devices on the LAN ask the LAN's DNS server, which forwards the zone to the
servers' LAN addresses.

## Inputs and outputs

| Input | |
|---|---|
| `zone` | the internal zone, by name |
| `dns` | `module.dns` |
| `guests` | `module.catalog.guests`: a guest's LAN address. Default none: every instance name is its peer's NetBird address |
| `peers` | the `peers` output of `netbird-peers` |
| `nameservers` | the zone's NS records, full names with the final dot; at creation only |
| `netbird_range` | default `100.64.0.0/10` |
| `ttl` | for records the list states none for; default 300 |

| Output | |
|---|---|
| `records` | the record sets written, by `<name>/<TYPE>`: their id |
| `incomplete` | instance names written with the LAN address only, because the peer has not enrolled yet |
| `pending` | names not written yet, and why: no address of the instance they end at |
| `zone_id` | the zone's id in PowerDNS |

The plan fails, with a message, for a zone the list does not have, a record
whose value the root has not given the dns module, and an address that is not
one.

## Tests

`tofu test` here plans with a mocked provider. `ci/check-powerdns.sh` applies
the examples against a real PowerDNS in a container on two networks, one
inside the NetBird range and one not; asks every name and alias from both, in
both orders; plans again (no change); enrols a guest's peer and asks again.
Tried with PowerDNS Authoritative 5.0.10 and provider `pan-net/powerdns`
1.5.0.
