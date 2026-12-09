# dns

One list of every DNS record of a repository. Outputs only: no resources, no
providers. It merges two sources:

- the **catalog**: the names it derives (instance names, aliases, routed
  devices, challenge names);
- the **records file** (`dns/records.yml`): every other record, public and
  internal.

Drivers write from this list and `bin/dns` shows it, so nothing computes a
record a second time.

```hcl
module "dns" {
  source  = "git::https://github.com/Radiant-Garden/iac-kit.git//tofu/modules/dns?ref=v0.3.0"
  records = yamldecode(file("${path.module}/dns/records.yml"))
  catalog = module.catalog

  # The addresses the file marks `tofu`, from the resources that own them:
  # the address the server answers on.
  addresses = {
    web = { a = [hcloud_server.web.ipv4_address], aaaa = [hcloud_server.web.ipv6_address] }
  }
}
```

Give the address a server answers on, not the network it was assigned. What a
provider calls the IPv6 address of a primary IP can be the network itself
(`<prefix>::`); a name that points there answers nothing. The module refuses
an `aaaa` that ends in `::`.

A full input and its output: [`examples/dns/records.yml`](../../../examples/dns/records.yml)
(next to [`examples/catalog/catalog.yml`](../../../examples/catalog/catalog.yml))
and [`expected.json`](../../../examples/dns/expected.json).

DNS is a job a repository hands to the kit or not. One that manages its DNS
elsewhere has no records file and does not call this module.

## The records file

```yaml
schema: 1

addresses:
  web:    { a: tofu, aaaa: tofu }      # the root supplies the values
  office: { a: 203.0.113.10 }          # a fixed address, stated here

public:                                # zones everyone can resolve
  example.org:
    records:
      "@":          { to: web, txt: ["v=spf1 include:spf.example.net -all"], ttl: { txt: 3600 } }
      www:          { to: web }
      vpn:          { to: office }
      autodiscover: { cname: autodiscover.example.net }
  svc.example.org: {}                  # the services domain: holds the challenge names
  acme.example.com:
    mail: none

internal:                              # zones only clients inside can resolve
  svc.example.org:
    records:
      scanner: { a: 192.0.2.61 }
      files:   { cname: scanner }
```

- **Addresses have names.** A record says which address it points to (`to`),
  and gets the A and AAAA records that address has. A value is stated in the
  file, or marked `tofu`: then the root supplies it through `addresses`, so an
  address that comes from a resource is not written down a second time. A
  record can also state an address directly (`a`, `aaaa`).
- **Public and internal are kept apart**, because one domain can exist on
  both sides with different content.
- **Public zones are declared**, also one without a record of its own: the
  list is then complete for every zone OpenTofu writes. The services domain
  and the challenge zone are among them when the catalog has challenge names.
- **Internal zones** are written by the catalog's `site.dns.provider`. The
  services domain is one without being listed; listing it adds records next
  to the names the catalog derives.
- **Record types:** `a`, `aaaa`, `cname`, `txt`, `mx`, `caa`, and under
  `other` any further type with its values as the zone would hold them
  (`other: { SRV: ["10 5 5060 sip.example.net."] }`). Internal records are
  `to`, `a`, `aaaa` and `cname`.
- **`cname`** without a dot is a name of the same zone; with dots it is a
  full name.
- **`mx`** is `<priority> <host>` with the host as a full name; `0 .` says
  the domain takes no mail.
- **Names inside values.** The host of a `cname` and of an `mx` is written
  as a full name; the list holds it without the final dot, and a driver adds
  the dot when it writes. Values under `other` are passed on as they are
  written, so write them as a zone file has them, names with the final dot
  (`SRV: ["10 5 5060 sip.example.net."]`). Without the dot a zone reads the
  name as relative to itself.
- **`txt`** is plain text. Quoting it and splitting a long value is a
  driver's job.
- **`ttl`** is stated per type (`ttl: { txt: 3600 }`); left out, the zone's
  default applies.
- **What an ACME client writes is not stated.** TXT records at
  `_acme-challenge` names, and at the catalog's challenge targets in the
  challenge zone, come and go while a client proves a name. In the file a
  driver would hold an old token in place and work against the client, so the
  module refuses them and `audit` leaves them alone.
- **`mail: none`** on a public zone gives the three records of a domain that
  sends and receives no mail: a null MX, SPF `-all` and DMARC `reject`. Any
  other mail setup is stated record by record.

## Outputs

| Output | Key | Value |
|---|---|---|
| `zones` | – | `public`: zone => `{ mail }`. `internal`: zone => `{ provider, catalog }`; the services domain where the catalog has `site.dns`, and every internal zone of the file |
| `addresses` | name | `{ a, aaaa, tofu }`: lists, `null` where the address has none of that family or its value is not known here; `tofu` lists the families the root supplies |
| `records` | `<public\|internal>/<zone>/<name>/<TYPE>` | `{ horizon, zone, name, fqdn, type, values, to, ttl, source, detail }`. `name` is relative to the zone, `@` for the zone itself. `values` is `null` where the value is not known here: an instance name (`detail` names the peer it points at) or an address the root supplies (`to` names it). `source` is `catalog`, `records`, `mail` or `mail+records` |

What comes from the catalog:

| In | Records |
|---|---|
| the services domain, internal (only with `site.dns`) | a CNAME per instance name (to its peer) and per alias (to its instance); an A record per routed device |
| the services domain, public | `_acme-challenge.<name>` as a CNAME to the catalog's challenge target, for every challenge name |

## Rules

Each rule is a precondition on the output named, with its own message.

| Output | Rule |
|---|---|
| `zones` | `schema` is 1; no unknown keys; `addresses`, `public`, `internal`, zones and records are maps; a zone is a domain name and a record name is relative, in lowercase; `mail` is `none`; internal zones need `site.dns` in the catalog; with challenge names in the catalog, the services domain and the challenge zone are declared public zones |
| `addresses` | an address has `a`, `aaaa` or both; `a` is IPv4 and `aaaa` IPv6; `to` names a declared address; a declared address is used; the root gives exactly the addresses marked `tofu` |
| `records` | a record has at least one value; `a` is IPv4 and `aaaa` IPv6; no `aaaa` ends in `::`; an `mx` is `<priority> <host>` with a full name; no TXT where an ACME client writes; a type under `other` is in capitals and none of the types with a field of their own; a `ttl` is stated for a type the record has, at least 60; no name and type twice; a name with a CNAME has no other record; a name the catalog derives gets no record from the file; a public record of the services domain does not have a name the catalog uses inside; `mail: none` and a stated MX, SPF or DMARC do not go together; a CNAME without a dot points at a name that exists in the zone; the address of a routed device is not stated a second time |

Every rule has a file in [`examples/dns/invalid/`](../../../examples/dns/invalid/)
that must fail the plan with that rule's message and no other. The one rule
that needs a root (`addresses` given by it) is tested in the module's tests.

The module is the authoritative validator; the JSON Schema
([`schema/dns.v1.schema.json`](../../../schema/dns.v1.schema.json)) covers
structure and types.

## Comparing with the real zones

A list in code is worth as much as its match with reality. `bin/dns audit`
compares the list with **listings** of what zones really hold:

```json
{ "public": { "example.org": [
    { "name": "www", "type": "A", "ttl": null, "values": ["203.0.113.5"] }
] } }
```

`name` is relative to the zone (`@` for the zone itself), `ttl` is `null`
where the zone's default applies, TXT values are plain text. For every listed
zone it reports what stands only in code, only in the zone, or differs in
value or TTL. NS and SOA of the zone itself are left out, and so are the
tokens of an ACME client (TXT at `_acme-challenge` names and at the catalog's
challenge targets); the summary counts them. A token at a challenge target
the catalog no longer has is reported, since nothing will remove it. The host
of a CNAME or MX is compared without case and final dot; every other value
has to match as it is written. A zone without a listing is named and not
compared.

A record whose value comes from OpenTofu is compared by name and type, and by
value too when `--addresses` gives the root's addresses.
[`bin/dns-listing-hetzner`](../../../bin/dns-listing-hetzner) makes a listing
of public zones at Hetzner.

## Limits

- IPv6 addresses are compared as written, apart from case: `2001:db8::5` and
  `2001:db8:0::5` count as different.
- Internal zones have no listing yet, so `audit` does not compare them.
- This module writes nothing. Drivers do: [`dns-hetzner`](../dns-hetzner/README.md)
  for public zones at Hetzner; internal zones have none yet.
