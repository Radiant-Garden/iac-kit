# dns-netbird-zone

Writes one internal zone as a NetBird zone from the list of the
[`dns`](../dns/README.md) module: one record per name and type, and nothing
of its own.

```hcl
module "dns_internal" {
  source = "git::https://github.com/Radiant-Garden/iac-kit.git//tofu/modules/dns-netbird-zone?ref=v0.8.1"
  zone   = module.catalog.site.domains.services
  dns    = module.dns
  peers  = module.peers.peers          # from netbird-peers

  distribution_groups = [for g in module.catalog.site.dns.distribution_groups : module.netbird.groups[g]]
}
```

- **Only peers in the distribution groups resolve the zone.** Names the zone
  does not know go on to public DNS, so the same domain can have a public
  zone next to it.
- **An instance name points at its peer**, by the peer's name in NetBird's
  peer domain. It follows the peer's address, also after a re-enrolment.
- **An alias points at its instance, a routed device at its address**, and
  the internal records of the file are written as they stand.
- **Nothing is published before its peer is there.** An instance whose peer
  has not enrolled is left out, and so is every name that ends at it: its
  aliases, a CNAME of the file at one of them, at any depth and from any
  internal zone of the list. Which instance a name ends at is in the list
  (`ends_at`, followed by the kit's program); this module only asks whether
  that instance's peer has enrolled. `pending` lists them; they appear with
  the first apply after the peer enrols.

| Input | |
|---|---|
| `zone` | the internal zone: the services domain, or a further internal zone of the records file |
| `dns` | the dns module's outputs: `module.dns` |
| `peers` | the `peers` output of `netbird-peers` |
| `distribution_groups` | the ids of the groups whose peers resolve the zone |
| `ttl` | the TTL where the list states none; default 300 |

| Output | |
|---|---|
| `records` | by `<name>/<TYPE>`: the record's id |
| `pending` | the names not published yet, sorted |
| `zone_id` | the zone's id |

## Rules

| Output | Rule |
|---|---|
| `records` | the zone is an internal zone of the list; a record has one value (NetBird keeps one per record); every record has a value; no peer's name lies inside the zone, since a CNAME cannot sit next to the peer's own record: the peer domain, an account setting, has to be another domain |

## What has been tried against NetBird

With provider 0.0.11, against NetBird's cloud, in a zone made for it:

- A, AAAA and CNAME records are accepted under their full name, and the plan
  right after is empty.
- An instance name is kept as a CNAME to its peer's name in the peer domain,
  an alias as a CNAME to the instance, a routed device as an A record with
  its address.

And in use: a zone and its records were moved into this module without a
change, and the names resolve on a client in the distribution group as
before.

The record of a routed device was tried too: its A record resolves on a
client in the distribution group, and the device answers under that name
through the routing peer.

## Limits

- The zone has `prevent_destroy`: replacing it would take every record
  along. So `tofu destroy` stops before it destroys anything. To remove a
  zone on purpose: `tofu state rm` the zone, destroy the rest, then delete
  the zone in NetBird.
- `kit dns audit` does not compare internal zones; there is no listing of a
  NetBird zone yet.
