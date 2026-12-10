# dns

One list of every DNS record of a repository. Outputs only: no resources. The
kit's program (`bin/kit`, built from the same checkout as this module) checks
the records file and derives the list; the module starts it through the
`external` data source and binds the addresses only OpenTofu knows. It merges
two sources:

- the **catalog**: the names it derives (instance names, aliases, routed
  devices, challenge names);
- the **records file** (`dns/records.yml`): every other record, public and
  internal.

Drivers write from this list and `kit dns` shows it, so nothing computes a
record a second time.

```hcl
module "dns" {
  source  = "git::https://github.com/Radiant-Garden/iac-kit.git//tofu/modules/dns?ref=v0.8.2"
  file    = "${path.module}/dns/records.yml"
  catalog = module.catalog # the catalog is evaluated once: its model is handed on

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
elsewhere has no records file and does not call this module. For one whose
zones grew by hand, [Taking a repository's DNS into code](../../../docs/adopting-dns.md)
is the path, step by step; `kit dns init` writes the first records file from
what the zones hold.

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
- **`note`** says in one line why a record exists
  (`vpn: { to: office, note: "VPN gateway, asked for by the network team" }`).
  `kit dns list` and `show` print it, and a driver may write it where the
  record is kept. The question a note answers is the one that takes longest
  later: who made this, and what breaks when it goes.
- **`protect: true`** on a public record asks for the name's records to be
  guarded against change and removal where they are kept, as far as that
  place can. It is meant for the few records whose loss stops mail or a
  website. A guarded record is changed by dropping `protect` in the same
  edit, and removed in two steps: drop `protect`, apply, then remove it. What
  exactly happens otherwise is the driver's to say; see
  [`dns-hetzner`](../dns-hetzner/README.md#protected-records).
- **What an ACME client writes is not stated.** TXT records at
  `_acme-challenge` names, and at the catalog's challenge targets in the
  challenge zone, come and go while a client proves a name. In the file a
  driver would hold an old token in place and work against the client, so the
  module refuses them and `audit` leaves them alone.
- **`mail: none`** on a public zone gives the four records of a domain that
  sends and receives no mail: a null MX (mail to it is refused at once), SPF
  `-all` (no server sends as it), DMARC `reject` for the domain and its
  subdomains with strict alignment, and an empty DKIM key under every
  selector (a signature in its name fails). Any other mail setup is stated
  record by record. Before a zone is set to it, find out whether a mailbox
  or a forward still lives there.

## Outputs

| Output | Key | Value |
|---|---|---|
| `zones` | – | `public`: zone => `{ mail }`. `internal`: zone => `{ provider, catalog }`; the services domain where the catalog has `site.dns`, and every internal zone of the file |
| `addresses` | name | `{ a, aaaa, tofu }`: lists, `null` where the address has none of that family or its value is not known here; `tofu` lists the families the root supplies |
| `records` | `<public\|internal>/<zone>/<name>/<TYPE>`, for an instance name `<public\|internal>/<zone>/<name>/peer` | `{ horizon, zone, name, fqdn, type, values, kind, peer, to, ends_at, ttl, source, detail, note, protect }`. `name` is relative to the zone, `@` for the zone itself. `kind` says what the value is: `stated` (in `values`), `peer` (an instance name: it points at the peer of the instance `peer` names) or `address` (it points at the address `to` names). An instance name has `type = null`: the driver writes its own (`dns-netbird-zone` a CNAME to the peer, `dns-powerdns` an address record). `values` is `null` where the value is not known here: an instance name, or an address the root supplies. `ends_at` is the instance whose peer the name finally depends on, following CNAMEs through the list in the same horizon (an instance name ends at itself, an alias at its instance, a CNAME at where its target ends), `null` where it depends on none. `source` is `catalog`, `records`, `mail` or `mail+records` |

What comes from the catalog:

| In | Records |
|---|---|
| the services domain, internal (only with `site.dns`) | an instance name (kind `peer`, no type: the driver writes it) and a CNAME per alias (to its instance); an A record per routed device |
| the services domain, public | `_acme-challenge.<name>` as a CNAME to the catalog's challenge target, for every challenge name |

## Rules

Each rule has its own message, which names every place that breaks it with
file and line. All but two are in the program (`internal/records`): a broken
file fails the plan with "Invalid value for variable" (the program's verdict,
checked in `checked/`), and `kit dns check` says the same. The two on what a root gives are preconditions here,
since those values can be unknown until apply: `addresses` (the root gives
exactly the addresses marked `tofu`) and `records` (no `aaaa` from the root
ends in `::`; the program checks the ones written in the file).

| About | Rule |
|---|---|
| zones | `schema` is 1; no unknown keys; `addresses`, `public`, `internal`, zones and records are maps; a zone is a domain name and a record name is relative, in lowercase; `mail` is `none`; internal zones need `site.dns` in the catalog; with challenge names in the catalog, the services domain and the challenge zone are declared public zones |
| addresses | an address has `a`, `aaaa` or both; `a` is IPv4 and `aaaa` IPv6; `to` names a declared address; a declared address is used; the root gives exactly the addresses marked `tofu` |
| records | a record has at least one value; a `note` is one line of at most 255 characters; `a` is IPv4 and `aaaa` IPv6; no `aaaa` ends in `::`; an `mx` is `<priority> <host>` with a full name; no TXT where an ACME client writes; a TXT value is printable ASCII; a type under `other` is in capitals and none of the types with a field of their own; a `ttl` is stated for a type the record has, at least 60; no name and type twice; a name with a CNAME has no other record; a name the catalog derives gets no record from the file; a public record of the services domain does not have a name the catalog uses inside; `mail: none` and a stated MX, SPF or DMARC do not go together; a CNAME without a dot points at a name that exists in the zone; the address of a routed device is not stated a second time |

Every rule has a file in [`examples/dns/invalid/`](../../../examples/dns/invalid/)
that must give that rule's message and no other (`go test ./internal/records`);
the two rules on a root's addresses are tested in the module's tests.

The program is the gate. The JSON Schema
([`schema/dns.v1.schema.json`](../../../schema/dns.v1.schema.json)) runs as a
net behind the rules: it reports what no rule has a message of its own for
(an unknown key, a wrong type), and a mistake a rule reports is not reported
twice.

## Comparing with the real zones

A list in code is worth as much as its match with reality. `kit dns audit`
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
value too when `--addresses` gives the root's addresses. An instance name is
compared by name only: its value depends on who has enrolled, and its type on
the driver, so the first record the zone has at the name of type CNAME, LUA,
A or AAAA (in that order) stands for it.
`kit dns listing powerdns --url <api> <zone>` makes one of an internal zone
on a PowerDNS server (the key from `PDNS_API_KEY`; a server per listing).
An instance name whose peer has not enrolled yet is reported as not in the
zone: it is written once the peer is there.
`kit dns listing hetzner` makes a listing
of public zones at Hetzner; zones in several projects go into one call, each
project's zones after the variable that holds its token
(`--token-env MAIN example.org --token-env ACME acme.example.com`).

Tokens of an ACME client are listed, not only counted. One at a challenge
target of the catalog is where a client is at work. One at an
`_acme-challenge` name that no challenge name of the catalog points at was
left behind by an earlier setup, or belongs to a client the catalog does not
know; nothing removes it, so look at it once.

### Keeping watch

A plan cannot see a record somebody makes by hand, so `audit` is the guard,
and it only guards when it runs. [`examples/ci/dns-audit.yml`](../../../examples/ci/dns-audit.yml)
is a scheduled job to copy: it lists the zones with tokens that can only
read, fails on a difference, and prints what `lint` and `probe` say. Hetzner
gives out read-only tokens per project. Without `--addresses` the audit needs
no state: records whose value OpenTofu supplies are then compared by name and
type.

## What the rules do not catch

`kit dns lint` warns about what the rules allow and is still likely a
mistake. It never fails; a person decides.

- an SPF record that ends in `?all`, `~all` or `+all`, or has no `all`;
- a zone that takes mail and has no DMARC record;
- DMARC reports that go to a domain which is no zone of the file (a
  misspelled domain looks like this);
- a CNAME, MX or SRV that points at a name of the file's own zones which has
  no record, and an MX host without an address of its own;
- a private address in a public zone;
- a TTL under 300 seconds on a mail record (MX, SPF, DMARC). Elsewhere a
  short TTL is a choice somebody made, and `lint` leaves it alone.

And one hint, weaker than a warning because the file cannot show the right
answer: a zone with web names (the zone itself, `www`) and no CAA record.
Without one, any certificate authority may issue for the domain; with one,
it has to name every authority in use.

`kit dns probe` asks the network about what the file points at outside
itself: every CNAME target, MX host and DMARC report domain that lies in none
of the file's zones. A target that is gone is more than untidy: whoever
registers it next answers under your name.

- A host (a CNAME target, an MX host) has to exist and have an address.
- The target of a CNAME at an `_underscore` name (a DKIM selector) only has
  to exist: it holds a TXT record, never an address.

With `--connect` it also connects to what every public name points at when
that is outside the root: the target of a CNAME, or an address stated in the
file (not a private one; `lint` reports those). It asks the target as if it were the name, so what is tested is what
the file says, also when the public zone says something else or nothing yet.

- A certificate that is not for the name is a **finding**: something else
  answers there.
- No answer on 443 and on 80 is a **hint**, shown and not counted: what the
  name points at may be gone, or it speaks neither (a VPN gateway looks the
  same). It is the one sign of an address that went back to its provider.

`probe` needs `dig` (and `curl` for `--connect`), depends on where it is run
from, and is never part of a plan. Its exit status is 1 when there is a
finding.

## Limits

- IPv6 addresses are compared as written, apart from case: `2001:db8::5` and
  `2001:db8:0::5` count as different.
- Internal zones have no listing yet, so `audit` does not compare them.
- This module writes nothing. Drivers do: [`dns-hetzner`](../dns-hetzner/README.md)
  for public zones at Hetzner, [`dns-netbird-zone`](../dns-netbird-zone/README.md)
  for an internal zone in NetBird.
