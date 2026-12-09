# dns-hetzner

Writes one public zone at Hetzner from the list of the [`dns`](../dns/README.md)
module: one record set per name and type, and nothing of its own.

```hcl
module "dns_public" {
  source = "git::https://github.com/Radiant-Garden/iac-kit.git//tofu/modules/dns-hetzner?ref=v0.3.0"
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
| a `note` | the comment of each record of that name |
| `protect: true` | change protection on the record sets of that name |

NS and SOA of the zone itself are never in the list and never written.
Change protection is stated for every record set: on where the file says
`protect: true`, off everywhere else. One switched on by hand is switched off
again by the next apply, and the plan says so.

## Inputs and outputs

| Input | |
|---|---|
| `zone` | the zone to write; a public zone of the records file |
| `dns` | the dns module's outputs: `module.dns` |
| `labels` | labels for every record set of this call, e.g. `{ managed-by = "iac-kit" }`; default none. A person in the console then sees what is managed here |

| Output | Key | Value |
|---|---|---|
| `records` | `<name>/<TYPE>` | the id of the record set at Hetzner, as the provider reports it. Its form is not the same after an import as after a create; use `import_ids` for a stable one |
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

`bin/dns takeover` writes both for you, from what the state manages today
and what the zones hold:

```sh
tofu show -json | bin/dns takeover --state - --call example.org=dns_public listing.json
```

It prints one `moved` block per record set of the state that the file
states, the `import` block for what is in a zone and the file but not in the
state, and as comments what the apply would create and what it would destroy.
Only record sets are read from the state.

Check with `bin/dns audit` before and after: no difference before means the
file states the zone as it is, and then the plan has nothing to change. Leave
`labels` and notes for after the takeover, or expect them as changes in its
plan.

**Order.** When a zone is a resource of the same root (a challenge zone) and
another call writes names that point into it, give that call
`depends_on = [<the zone resource>]`, so that no name points at a zone that
is not there yet. The example root does.

A record set made by hand shows **a change next to its import** when the
zone holds a value in another form than this module writes it. The known
case is a TXT value of more than 255 characters split at other places than
every 255: Hetzner keeps the pieces as they were sent. The change is an
update in place to the same text in other pieces, and the name answers with
the same value before and after.

## What has been tried against Hetzner

With provider version 1.70.2, in a zone made for it:

- A TXT value of 400 characters written by this module is kept as written,
  and the next plan is empty.
- The `import` block above takes over a record set into this module: one to
  import, nothing to change, when the zone holds the value as this module
  writes it.
- A hand-made TXT value of 400 characters split as 200 and 200 is imported
  with one update in place, as described above.

And in use: the three public zones of a repository were taken over with this
module, 32 record sets moved and 6 imported, with nothing to add, change or
destroy, and `bin/dns audit` without a difference before and after.

Not tried there: a TXT value with `"` or `\` in it. The escaping is checked
against a mocked provider only.

## Limits

- A record set this call wrote and that is then changed by hand shows up in
  the next plan. One made by hand shows up only in `bin/dns audit`.
- Public zones only. Internal names are written by the driver of
  `site.dns.provider`.
