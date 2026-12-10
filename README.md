# iac-kit

Reusable OpenTofu modules and a catalog schema for running internal services
behind NetBird: one catalog describes the apps, their instances and where they
run, and everything else (NetBird groups and policies, DNS names, ACME
delegation, sign-in registrations) is derived from it. The kit's program
(`kit`, in Go) checks the files and derives the model; the kit's modules start
it during a plan and OpenTofu builds from its result. Ansible reads the same
model with `tofu output -json catalog`, so there is no second implementation
that could drift.

Customer repositories **reference** the kit by a pinned tag; they never fork it.

## What is here

```
ansible/                        the Ansible collection radiantgarden.iac_kit: roles for the hosts
bin/kit                         the kit's program: builds it from this checkout on first use, then runs it
bin/catalog, bin/dns, bin/dns-listing-hetzner, bin/secrets   the old names, for one release
cmd/kit/, internal/             the program's source: rules, models, commands
schema/catalog.v1.schema.json   structure and types of catalog.yml
schema/dns.v1.schema.json       structure and types of dns/records.yml
schema/secrets.v1.schema.json   structure and types of secrets/register.yml
tofu/modules/catalog/           starts the program on the catalog and hands its model to OpenTofu
tofu/modules/dns/               the same for the records: one list of every DNS record
tofu/modules/dns-hetzner/       writes one public zone at Hetzner from that list
tofu/modules/dns-netbird-zone/  writes one internal zone as a NetBird zone from that list
tofu/modules/netbird/           groups, policies and routed networks in NetBird, from the catalog
tofu/modules/netbird-peers/     who is enrolled in NetBird (data sources only)
tofu/modules/platform-proxmox-lxc/   the catalog's guests as containers on a Proxmox VE cluster
examples/catalog/               an example catalog, its expected output, invalid catalogs
examples/dns/                   an example records file, its expected list, invalid files, a listing
examples/dns-hetzner/           an example root: three zones at Hetzner written from the list
examples/netbird/               an example root: the catalog turned into NetBird, with its internal zone
examples/proxmox-lxc/           an example root: the catalog's guests on a Proxmox VE cluster
examples/ci/                    a scheduled audit of the zones, to copy
examples/ansible/               an example play that uses the collection
examples/secrets/               an example register with SOPS files, invalid registers
ci/                             checks run by CI (and locally)
docs/design.md                  what the kit is for, how it works, the rules it is built by
docs/secrets.md                 the register of credentials: format, rules, the SOPS files
docs/CHANGELOG.md
```

More modules and an Ansible collection follow as they are needed. Nothing is
added before a second repository is about to use it.

## The catalog

An **app** says what is offered and to whom, as roles that open ports; an
**instance** says where it runs: on a shared `host` (the sidecar runs as containers in the app's Compose
project) or as its own `guest` (VM or container, sidecar native). Caddy runs
in front of an instance if and only if it has an `upstream`.

```yaml
schema: 1
site:
  domains: { services: svc.example.org }
  environments: [prod, dev]
  acme: { provider: hetzner, challenge_zone: acme.example.com }
groups:
  staff: directory
apps:
  wiki:
    description: Team wiki
    access:
      user:  { ports: [tcp/443], groups: [staff] }
      admin: { ports: [tcp/443, tcp/22] }
    instances:
      wiki-01-prod: { host: apps-01, upstream: wiki:8080 }
    aliases: { wiki: wiki-01-prod }
```

Every role has a user group of its own (`wiki-admin`), which a person joins by
asking for access. A general group named on a role (`staff`) holds it without
asking. Devices and networks that cannot run a client themselves are stated
under `routed:`, with roles of the same form.

A repository can add its own rules under `conventions:` (for example how
aliases are named), and they are checked like the kit's; see the module
README.

The full example is [`examples/catalog/catalog.yml`](examples/catalog/catalog.yml);
the outputs, their keys and the validation rules are described in
[`tofu/modules/catalog/README.md`](tofu/modules/catalog/README.md). Editors
pick up the schema from the first line of the example
(`# yaml-language-server: $schema=...`).

The schema is unstable until v1.0.

## Checking and looking things up

`kit catalog` checks a `catalog.yml` with the same program a plan starts: no
providers, no state, no secrets, nothing applied. It checks every rule and
answers questions about the infrastructure the catalog describes, as text for
people or with `--json` for scripts and AI agents:

```sh
kit catalog -f catalog.yml check                 # every broken rule, or a summary
kit catalog -f catalog.yml host apps-01          # what runs on a host
kit catalog -f catalog.yml name wiki             # what a name is and where it points
kit catalog -f catalog.yml instance wiki-01-prod # placement, upstream, names, ACME targets
kit catalog -f catalog.yml access staff          # what a group may reach
kit catalog -f catalog.yml groups                # every user group and what it is
kit catalog -f catalog.yml routed                # devices and networks behind routing peers
kit catalog -f catalog.yml --json app wiki       # the same as JSON
kit catalog -f catalog.yml json '.service_names | keys'   # a filter needs jq
```

`kit catalog --help` lists every command. It shows what the file says, which
is what Tofu will build after the next apply; a deployed state that differs
shows up as a pending `tofu plan`.

## DNS records

The catalog derives the names of what it describes: instance names, aliases,
routed devices and the challenge names for certificates. Every other record
is stated in a second file, `dns/records.yml`, public and internal:

```yaml
schema: 1
addresses:
  web: { a: tofu, aaaa: tofu }         # OpenTofu supplies the values
public:
  example.org:
    records:
      "@": { to: web, txt: ["v=spf1 include:spf.example.net -all"] }
      www: { to: web }
  svc.example.org: {}
  acme.example.com: { mail: none }
internal:
  svc.example.org:
    records:
      scanner: { a: 192.0.2.61 }
```

The program merges both into one list, for the `dns` module and for `kit dns`, which shows it and compares
it with what the zones really hold, so a record somebody made by hand does
not stay unseen:

```sh
kit dns init listing.json > dns/records.yml   # a first file, from what the zones hold
kit dns check                              # every broken rule, or a summary
kit dns list example.org                   # every record of a zone, and where it is stated
kit dns show wiki                          # everything about one name
kit dns listing hetzner example.org > listing.json   # needs HCLOUD_TOKEN, reads only
kit dns audit listing.json                 # only in code, only in the zone, or different
kit dns lint                               # allowed by the rules, and still likely a mistake
kit dns probe                              # is what the file points at outside itself still there?
```

The file format, the rules and the listing format are in
[`tofu/modules/dns/README.md`](tofu/modules/dns/README.md);
[`docs/adopting-dns.md`](docs/adopting-dns.md) is the path for a repository
whose zones grew by hand. A repository
that manages its DNS elsewhere has no records file and leaves this out.

Writing the records is a driver's job, one per place they are kept.
[`dns-hetzner`](tofu/modules/dns-hetzner/README.md) writes a public zone at
Hetzner, one call per zone, and describes how a zone that already holds
records is taken over without changing it.
[`dns-netbird-zone`](tofu/modules/dns-netbird-zone/README.md) writes an
internal zone as a NetBird zone.

## Access in NetBird

[`netbird`](tofu/modules/netbird/README.md) turns the catalog's access into
NetBird: a group per app with the peers of its instances, a group per role, a
policy per thing, role and protocol, and the networks that reach what cannot
run a client itself. OpenTofu owns the groups of machines and the rules
between groups, never who of the people is in a group.

## Guests on Proxmox VE

[`platform-proxmox-lxc`](tofu/modules/platform-proxmox-lxc/README.md) makes
an unprivileged container for each instance whose `guest.platform` is
`proxmox-lxc`, one call per cluster. The catalog says where a guest runs and
how big it is; the module's variables say how a container is made on that
cluster. No plan deletes or rebuilds a guest; the README says what each change
does to a running guest and how to take one away on purpose.

## On the hosts

The Ansible collection [`radiantgarden.iac_kit`](ansible/README.md) holds the
roles for the hosts the catalog describes. It is installed from git at the
same tag as the modules. Its first role,
[`netbird`](ansible/roles/netbird/README.md), installs the NetBird client
from the signed package repository and enrols the host once, under the name
OpenTofu looks its peer up by.

## Credentials

A repository's SOPS files hold the values; `secrets/register.yml` holds what
nobody can read off them: who issued each credential, on which account, what
it is called there, what it may do, when it expires and how to renew it.

```yaml
schema: 1
people: [alex]
issuers:
  netbird:
    renew: Team → Service Users → {account} → create token {label}
    accounts:
      sync: { kind: service }
credentials:
  SYNC_NETBIRD_TOKEN:
    issuer: netbird
    account: sync
    label: sync-2026
    scope: read-only
    expires: 2027-06-01
    checked: 2026-06-01
```

`kit secrets` checks the register against the SOPS files. SOPS leaves key
names and recipients in plain text, so nothing is decrypted and no key is
needed: it runs in CI.

```sh
kit secrets check                    # every rule, or a summary
kit secrets files                    # the SOPS files, their keys and recipients
kit secrets list                     # credentials by expiry
kit secrets show SYNC_NETBIRD_TOKEN  # where it is stored and how to renew it
kit secrets due 30                   # what somebody has to renew within 30 days; fails if anything
kit secrets person alex              # what hangs on a person's own accounts
kit secrets ics > expiries.ics       # a calendar event per expiry
kit secrets audit listings/*.json    # compare with what the issuers list
```

`check` fails when

- a key in a SOPS file has no credential in the register, or the other way
  round; a key belongs to two credentials or is stored in two files;
- a file that a rule in `.sops.yaml` covers is not encrypted, an encrypted
  file is covered by no rule, or its recipients differ from the rule's;
- a stored value changed after its credential was last `checked` (it was
  renewed, and the register still says the old expiry).

Which SOPS files exist and where a key is stored is never written down: it is
read from git and `.sops.yaml`. The register format, every rule and the
reading of SOPS files are in [`docs/secrets.md`](docs/secrets.md).
The full example is [`examples/secrets/`](examples/secrets/).

`due` is the command for a schedule: run weekly, it fails 30 days before an
expiry, and needs neither a key nor the state. The dates of the last change
(`check`, `list`, `show`) need the full git history (`fetch-depth: 0`); in a
shallow clone, or without git, `kit secrets` says that it has none and does
not compare `checked`.

Two things come from outside the register, each in a fixed JSON format:

- **Credentials OpenTofu makes and rotates** (a setup key, an application
  password) are in the state, not in a SOPS file, and everything about them is
  known to the root that makes them. That root writes them as an output, and
  `--also` adds them to every command:

  ```json
  { "netbird_setup_key": { "issuer": "netbird", "expires": "2026-12-20T09:30:00Z",
                           "scope": "enrols new hosts", "location": "tofu state",
                           "automatic": true } }
  ```

  `automatic` says it renews itself: `due` and `ics` are about what somebody
  has to do, so they leave it out until it is overdue.

- **What an issuer says exists** is a listing, and `audit` compares it with
  the register and `--also`:

  ```json
  { "netbird": [ { "account": "sync", "label": "sync-2026", "expires": "2027-06-01" } ] }
  ```

  A credential is found by its account and label. `audit` fails on one at the
  issuer that is not known here (on an account the register knows), on one
  here that the issuer does not have, on two of the same label on such an
  account, and on an expiry that differs by more than a day. Tokens on
  other accounts are listed without failing. An issuer without a listing is
  shown as one to compare by hand, with the oldest `checked` of its
  credentials.

  The kit sets the format and compares. Fetching a listing is the
  repository's: a small script per issuer that asks its API with a read-only
  credential, which is itself in the register.

Examples of both: [`examples/secrets/also.json`](examples/secrets/also.json)
and [`examples/secrets/listings/`](examples/secrets/listings/).

## Requirements

OpenTofu ≥ 1.11 and Go ≥ 1.27, with bash, on every machine that plans or
calls `kit`: the kit's modules start the program, and `bin/kit` builds it from
the kit's checkout on first use (the first time on a machine takes a while;
after that a check takes a fraction of a second). It builds again when a
source changes, keeps one build per system and processor in `.build/`, and
builds into `~/.cache/iac-kit/` where the checkout is read-only. The build
needs no network: the program's dependencies are in `vendor/`. The Go is the
first one on `PATH`; `GOTOOLCHAIN` is ignored, so no toolchain is ever
downloaded. Without a Go new enough, the plan fails with "Invalid value for
variable" and says which Go it found. The root's lock file gets
`hashicorp/external`. `kit secrets` also needs git (not sops); `json` with a
filter needs jq. The collection needs ansible-core ≥ 2.16.

Where there is no root (a scheduled audit in CI), the program runs straight
from the tag: `go install github.com/Radiant-Garden/iac-kit/cmd/kit@vX.Y.Z`, then
`kit dns audit …` ([`examples/ci/dns-audit.yml`](examples/ci/dns-audit.yml)).

## Development

```sh
gofmt -l . && go vet ./...
go mod vendor                                    # after changing a dependency; CI checks vendor/ is current
go test ./...                                    # every rule against its invalid examples, the models
                                                 # against expected.json, the commands against stored output
ci/check-bin-kit.sh                              # bin/kit builds once, again on changed content, read-only too
ci/check-version.sh                              # galaxy.yml, every pinned tag and the changelog name one version
ci/check-frame.sh                                # a broken file fails the plan as "Invalid value for variable"
tofu fmt -check -recursive
ci/validate.sh                                   # tofu validate, every module and example
tofu -chdir=tofu/modules/catalog init -backend=false
tofu -chdir=tofu/modules/catalog test            # the outputs equal expected.json, with the real program
tofu -chdir=tofu/modules/dns test                # the same for the DNS records, and the addresses a root gives
tofu -chdir=tofu/modules/dns-hetzner test        # what would be written, with a mocked provider
tofu -chdir=examples/dns-hetzner test            # the example root with three zones, mocked as well
tofu -chdir=tofu/modules/netbird test            # groups, policies and routed networks; also netbird-peers, dns-netbird-zone
tofu -chdir=examples/netbird test                # the three wired together
tofu -chdir=tofu/modules/platform-proxmox-lxc test   # the containers and what is refused, with a mocked provider
tofu -chdir=examples/proxmox-lxc test            # the example root, mocked as well
(cd ansible && pipx run ansible-lint --profile production)   # the collection
python3 ci/allowlist-check.py --self-test        # the checker still catches what it is for
python3 ci/allowlist-check.py                    # no names or addresses outside ci/allowlist.txt
python3 ci/allowlist-check.py --commits HEAD     # same for commit messages
```

Every file in `examples/*/invalid/` states in `# expect-error:` headers the
findings it must give, one header per finding; `go test` checks that it gives
exactly those, and that every rule has such a file. The commands' printed
answers on the examples are stored next to their tests and read by hand when
they change (`go test ./internal/cli/... -update` rewrites them). The
example's SOPS files are written by `examples/secrets/generate.sh` with keys
it throws away: no private key is in the repository, and none is needed to
check.

### No customer data

This repository is public. Examples use `example.org` / `example.com` and the
documentation address ranges (RFC 5737, RFC 6598) only. CI enforces an
allowlist (`ci/allowlist.txt`, `ci/allowlist-check.py`): every IP literal and
every name under a real TLD must be allowed, or the check fails. Add vendor
hosts to the allowlist; never add anything that names a customer. Bare host
names without a domain (`apps-01`) cannot be told apart from ordinary words,
so they are not checked: review for them.

Changes go through a pull request with green CI.

## License

Apache-2.0, see [LICENSE](LICENSE).
