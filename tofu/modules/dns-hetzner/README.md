# dns-hetzner

Writes one public zone at Hetzner from the list of the [`dns`](../dns/README.md)
module: one record set per name and type, and nothing of its own.

```hcl
module "dns_public" {
  source = "git::https://github.com/Radiant-Garden/iac-kit.git//tofu/modules/dns-hetzner?ref=<tag>"
  zone   = "example.org"
  dns    = module.dns
}
```

A full root with three zones in two projects:
[`examples/dns-hetzner/main.tf`](../../../examples/dns-hetzner/main.tf).

- **One call per zone, and it is the only thing that writes to that zone.** At
  Hetzner a record set holds every value of its name and type, so two writers
  would overwrite each other unseen.
- **The zone has to exist.** A domain is registered and its zone made by
  hand, or by a resource of the root, as for a challenge zone.
- **The provider comes from the root.** A zone in another project is a call
  with that project's provider (`providers = { hcloud = hcloud.acme }`).
- **What stands in the list is written; what does not is removed** from what
  this call manages. A record somebody makes by hand in the zone is not
  touched and not seen: that is what `bin/dns audit` is for.

## What it writes

| In the list | In the zone |
|---|---|
| A, AAAA | the address |
| CNAME | the target, with the final dot the list leaves out |
| MX | `<priority> <host>.`; `0 .` stays as it is |
| TXT | quoted strings of at most 255 characters, a longer value in several pieces; `"` and `\` escaped |
| CAA and every type under `other` | as written |
| a TTL | the TTL; none where the zone's default applies |

NS and SOA of the zone itself are never in the list and never written.

## Inputs and outputs

| Input | |
|---|---|
| `zone` | the zone to write; a public zone of the records file |
| `dns` | the dns module's outputs: `module.dns` |

| Output | Key | Value |
|---|---|---|
| `records` | `<name>/<TYPE>` | the id of the record set at Hetzner |
| `import_ids` | `<name>/<TYPE>` | the id to import that record set with |
| `zone` | – | the zone |

## Rules

| Output | Rule |
|---|---|
| `records` | the zone is a public zone of the records file; every record of the zone has a value (a record that points at an address marked `tofu` has none unless the root gives the dns module that address) |

## Taking over a zone

A zone that already holds records is taken over without changing it: the
plan shows moves and imports, and nothing to add, change or destroy.

**Record sets OpenTofu already manages** move to the module. The key is
`<name>/<TYPE>`, with `@` for the zone itself:

```hcl
moved {
  from = hcloud_zone_rrset.www_a
  to   = module.dns_public.hcloud_zone_rrset.this["www/A"]
}
```

**Record sets made by hand** are stated in the records file and imported. One
block takes all of them; remove it once applied:

```hcl
import {
  for_each = toset(["@/MX", "_dmarc/TXT", "autodiscover/CNAME"])
  to       = module.dns_public.hcloud_zone_rrset.this[each.key]
  id       = module.dns_public.import_ids[each.key]
}
```

Check with `bin/dns audit` before and after: no difference before means the
file states the zone as it is, and then the plan has nothing to change.

## Limits

- Importing a record set with the id `<zone>/<name>/<type>` has been done
  against Hetzner, with resources of a root. The block above, which imports
  into this module, passes `tofu validate` but has not been applied yet, and
  it cannot be planned with a mocked provider (OpenTofu 1.11.5 stops with an
  internal error there). Whether an imported record set shows no change
  depends on the zone holding a value exactly as this module writes it: a TXT
  value split at other places than every 255 characters would show as a
  change.
- A record set this call wrote and that is then changed by hand shows up in
  the next plan. One made by hand shows up only in `bin/dns audit`.
- Public zones only. Internal names are written by the driver of
  `site.dns.provider`.
