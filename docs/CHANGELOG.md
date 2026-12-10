# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/). Until 1.0 the catalog schema and
module outputs may change in any minor release; such changes are listed under
**Breaking**. Raising the minimum Go version is such a change: it comes
only in a minor release, so a root learns before bumping its pin that its
machines need the newer Go.

## [Unreleased]

### Added

- `guest.storage` on an instance: the datastore its disk lies on, in
  Proxmox's form of a storage ID. Without it the platform module's default
  applies.
- `start_order` on an app (an integer ≥ 1): where its guests start after a
  node reboots, lower first. Rule `catalog.start-order`: only an app with
  at least one guest states it.
- `guests.<instance>` has `storage` (`null` for the default) and
  `start_order` (the app's, `null` when not stated). `start_order` is not
  under `apps`, so a catalog without guests gives the same model as before.
- `kit catalog instance` and `host` show a guest's storage and start order;
  `kit catalog --json host` has `guest_placement` on each instance, as
  `--json instance` has.
- Module `platform-proxmox-lxc`: one unprivileged Debian container per guest
  whose platform is `proxmox-lxc`, one call per cluster, with provider
  `bpg/proxmox` ≥ 0.121.0. No plan deletes or rebuilds a guest
  (`prevent_destroy`); resolvers, search domain, template and root's keys
  are set at creation only. It refuses a node or datastore the cluster
  lacks, an address outside the network, a VMID another container has, and
  a guest on another node than the catalog says. Its README says what each
  change does to a running guest, the rights its token needs, and how to
  take a guest away or over. Example root `examples/proxmox-lxc`.
- `docs/design.md`: the Proxmox module is an exception to the rule of two
  and to "our own repository first", with the reason.

### Breaking

- Rule `catalog.guest-size`: an app with guests states its `size`. Before,
  such a guest passed with `size = null`, and nothing could make it.

## [0.8.2] - 2026-12-10

### Changed

- `bin/kit` builds without network: the program's three dependencies are
  in `vendor/` (pinned by `go.sum`), and the build uses neither the module
  proxy nor the module cache. A first plan on a fresh machine needs no
  access beyond the providers.
- Without a Go new enough (or when the program can't be built), a plan
  fails with "Invalid value for variable" and the reason, as for a broken
  file, instead of "External Program Execution Failed".
- The README says that the Go is the first one on `PATH` and that
  `GOTOOLCHAIN` is ignored.

### Added

- CI checks that `vendor/` is what `go mod vendor` makes, and that a plan
  with a Go too old shows the reason.

## [0.8.1] - 2026-12-10

### Changed

- A failed plan names the file as the root wrote it (`catalog.yml:45`), not
  by its absolute path.
- A ttl in quotes (`ttl: { txt: "60" }`) says it is text and to write the
  number without quotes; a ttl for a type the record lacks says so. The
  rule's message stays.
- An app whose name breaks its rule gets that one finding, not a second
  one for each of its instance names, which can't match it.

## [0.8.0] - 2026-12-10

### Changed

- A broken catalog or records file fails the plan with "Invalid value for
  variable" and the kit's message, as the HCL modules did before 0.7.0,
  instead of "External Program Execution Failed": the program answers a
  verdict (`ok`, `errors`) and a small module inside `catalog` and `dns`
  (`checked/`) checks it with a variable validation. A broken file gives
  that one error and no follow-on errors. "External Program Execution
  Failed" is left for a fault of the program itself. A root's test that
  stands in for the program with a fixture of only `model` (and `form`)
  keeps working.
- `dns-netbird-zone` leaves out every name that ends at an instance whose
  peer has not enrolled, at any depth and from any internal zone of the
  list. It followed CNAMEs four steps within its own zone before; the kit's
  program now follows the chain and the module only asks whether the peer
  has enrolled. On a list without `ends_at` (a root's own test fixture of
  the dns module's outputs) it leaves out only the instance names, not what
  points at them.
- A schema finding names its places in the same order on every run.

### Added

- Every record in the dns module's `records` output has `kind` (`stated`,
  `peer` or `address`: what its value is), `peer` (for an instance name, the
  instance whose peer it points at) and `ends_at` (the instance whose peer
  the name finally depends on, following CNAMEs through the list in the same
  horizon; `null` where it depends on none). The fields are added: `values`
  and `to` keep their meaning, and a root needs no change.
- `ci/check-frame.sh`: plans the example root with a broken catalog and a
  broken records file and checks the error OpenTofu shows.

## [0.7.1] - 2026-12-10

### Fixed

- The Ansible collection said version 0.6.0 at the tag v0.7.0
  (`ansible/galaxy.yml`); it is 0.7.1 now. Its content is the same as in
  0.6.0 and 0.7.0. The module READMEs and the examples pin v0.7.1.

### Added

- `ci/check-version.sh`: the collection's version is the newest release in
  this changelog, every tag the docs pin is that release, and a tag is built
  only as that release.

## [0.7.0] - 2026-12-10

The kit's checks and derivations move out of HCL and bash into one program
in Go, `kit`. OpenTofu starts it from the kit's own modules during a plan;
the file formats (schema version 1) and the modules' outputs stay as they
are.

### Breaking

- **Go ≥ 1.27 and bash are needed on every machine that plans or checks.**
  `bin/kit` builds the program from the kit's checkout on first use (the
  first time on a machine takes a while; later a check takes a fraction of
  a second). The tag that pins the modules pins the program; there is no
  second pin and nothing to download in built form.
- `tofu/modules/catalog` takes the file's path instead of the decoded file:
  `catalog = yamldecode(file("${path.module}/catalog.yml"))` becomes
  `file = "${path.module}/catalog.yml"`. The same for `tofu/modules/dns`:
  `records = yamldecode(file(...))` becomes `file = "..."`; `catalog` and
  `addresses` stay. The root's lock file gets `hashicorp/external`.
- After switching, `tofu plan` shows "No changes" and `tofu output -json` is
  the same, but some values that were lists are tuples now, so
  `-detailed-exitcode` returns 2 until one `tofu apply` that changes no
  resource. A guard that refuses to run Ansible while a plan is pending
  refuses until then.
- `tofu/modules/secrets` and `tofu/modules/secrets-sops` are gone: nothing in
  a root read them, and `kit secrets` does their work. The register's format
  and rules are in `docs/secrets.md`.
- New rules for every file the kit reads: a key is stated once; a bare
  value that YAML readers disagree on (`yes`, `no`, `on`, `off`, `010`,
  `1_000`, `1e3`, `-.5` and the like) is written in quotes, so that Ansible
  and the kit read the file alike (unquoted dates stay allowed); a file holds
  one YAML document, and anything after a second `---` fails instead of
  being ignored; merge keys (`<<`), keys that are lists or maps, and tags
  other than `!!str`, `!!int`, `!!float`, `!!bool` and `!!null` are refused.
- A SOPS file with a key stated twice, a second document or a merge key is
  reported as unreadable (only one of the values would be checked for plain
  text), and so is a `.sops.yaml` with a key twice; an `--also` file with a
  key twice is refused.
- A TXT value in `dns/records.yml` is printable ASCII, so that the split
  into strings of 255 characters is also one of 255 bytes.
- The JSON Schema now runs as a net behind the rules: what no rule has a
  message for (a key too long for the schema, a value below its minimum, a
  quoted number where a number belongs, such as `ttl: "300"` or
  `protect: "true"`) fails the check, where OpenTofu converted it before. An
  IPv4 address with a leading zero (`01.2.3.4`) is rejected.

### Added

- `bin/kit` and `kit catalog`, `kit dns`, `kit secrets`: every command of
  `bin/catalog`, `bin/dns`, `bin/dns-listing-hetzner` (now `kit dns listing
  hetzner`) and `bin/secrets`, with the same answers. Every message names
  file and line. Where there is no root (a scheduled audit in CI), `go install
  github.com/Radiant-Garden/iac-kit/cmd/kit@<tag>` builds it from the tag;
  `examples/ci/dns-audit.yml` does that.
- `module.catalog.model`: the whole model as JSON with the number of its
  form, which the `dns` module hands on, so the catalog is evaluated once.
- `docs/secrets.md`: the register, its rules and how SOPS files are read.

### Changed

- A broken file fails the plan under "External Program Execution Failed",
  every broken rule on a line of its own with file and line.
- The commands need neither tofu nor jq, column, dig or curl; `kit secrets`
  needs git, and `json` with a filter needs jq. `--json` answers have their
  keys sorted.
- `bin/catalog`, `bin/dns`, `bin/dns-listing-hetzner` and `bin/secrets` call
  `bin/kit` and are kept for one release.

### What a repository has to do

1. Install Go ≥ 1.27 where it plans (and in CI that plans or checks).
2. Change `catalog = yamldecode(...)` and `records = yamldecode(...)` to
   `file = "..."`, then `tofu init` (not `-upgrade`: it would also move
   every other provider to its newest version).
3. Plan: "No changes". Apply once (0 resources change), so that
   `-detailed-exitcode` is 0 again.
4. Quote any bare value the new rule names, and fix what the other new
   rules name.
5. In a Taskfile, `bin/catalog` and the others keep working; move to
   `"{{.KIT}}/bin/kit" catalog …` in a commit of its own.

## [0.6.0] - 2026-12-09

### Added

- `ansible/`: the Ansible collection `radiantgarden.iac_kit`, installed from
  git at the kit's tag. Its first role, `netbird`, installs the NetBird
  client from the signed package repository (apt on Debian and Ubuntu, dnf
  on the Red Hat family), runs it as a service and enrols the host once under
  its name. A peer that is enrolled is left alone, and a host that NetBird's
  own install script set up is taken over.

### Changed

- `mail: none` is stricter, and four records instead of three. DMARC now
  reads `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s` (subdomains too,
  strict alignment), and there is an empty DKIM key under every selector
  (`*._domainkey`, `v=DKIM1; p=`), so that a signature in the domain's name
  fails. A zone that has `mail: none` gets one record changed and one added
  with the next apply.

- The READMEs of `netbird` and `dns-netbird-zone` say what has been proven
  since 0.5.0: a routed network with a routing peer that has enrolled and
  traffic through it; two routing peers on one network, with one taking over
  when the other stops; a routed device reached under its name in the
  internal zone. No code changed.

## [0.5.0] - 2026-12-09

### Added

- `tofu/modules/netbird-peers`: who is enrolled in NetBird, by name. Data
  sources only.
- `tofu/modules/netbird`: the catalog's access in NetBird. A group per app
  with the peers of its instances, a group per role (created empty, its
  members never touched), general groups looked up or created, a policy per
  thing, role and protocol, routed networks with routers and resources, and
  a setup key.
- `tofu/modules/dns-netbird-zone`: one internal zone as a NetBird zone, from
  the list of the `dns` module. An instance name points at its peer; what is
  not enrolled yet is left out with what points at it, and listed.
- `examples/netbird`: a root with the three wired together.

  The three were tried against NetBird with a catalog made for it: everything
  is created, the plan right after is empty, and a peer added by hand stays
  in a role's group and is removed from an app's. Not tried: a routing peer
  that has enrolled.

### Changed

- `bin/dns init`: in the header, the names that share an address are listed
  in short lines, and the IPv4 and the IPv6 address of one server stand
  together when they sit on the same names.

## [0.4.0] - 2026-12-09

### Added

- Records file: `note` (why a record exists, one line), shown by `bin/dns
  list` and `show`; `protect: true` on a public record.
- `bin/dns lint`: warnings about what the rules allow and is still likely a
  mistake (a weak SPF, mail without DMARC, DMARC reports to a domain outside
  the file, a name pointed at that has no record, a private address in a
  public zone, a short TTL on a mail record). Never a failure.
- `bin/dns probe`: asks the network whether what the file points at outside
  itself is still there. `--connect` also connects to what public names
  point at: a certificate that is not the name's is a finding, no answer on
  443 and 80 a hint.
- `bin/dns takeover`: the `moved` blocks and the `import` block for taking
  zones over with `dns-hetzner`, from the state and listings of the zones. A
  zone a call writes already stays with that call.
- `bin/dns-listing-hetzner --token-env`: zones of several projects in one
  call, each with its own token.
- `bin/dns init`: a first records file from listings of the zones, every
  record as its zone holds it, so that `audit` reports no difference.
- `docs/adopting-dns.md`: the path from zones that grew by hand to zones in
  code, step by step, with what each step trips over.
- `examples/ci/dns-audit.yml`: a scheduled audit to copy.
- `bin/dns lint` has hints next to warnings; the first: web names without a
  CAA record.
- Records file: `*` alone is a name (a wildcard for the whole zone).
- `dns-hetzner`: `labels` for every record set of a call; a record's `note`
  is written as its comment; `protect: true` switches change protection on.
  A protected record is changed by dropping `protect` in the same edit and
  removed in two applies; the README says why, and what a takeover does to
  labels, comments and protection that were set by hand.

### Changed

- `bin/dns audit` lists the tokens of an ACME client instead of only
  counting them, and says which are not at a challenge target of the catalog.

## [0.3.0] - 2026-12-09

### Added

- `tofu/modules/dns-hetzner`: writes one public zone at Hetzner from the list
  of the `dns` module, one record set per name and type. CNAME and MX hosts
  get their final dot, TXT values are quoted and split at 255 characters. A
  zone that already holds records is taken over with `moved` and `import`;
  the output `import_ids` gives the ids. Tried against Hetzner in a zone made
  for it: a long TXT value, the import into the module, and a hand-made value
  in another form (an update in place to the same text).
- `examples/dns-hetzner`: a root with three zones in two projects.

## [0.2.0] - 2026-12-09

### Breaking

- Catalog: access is stated as roles. `ports` and `access: [group]` on an app
  are replaced by `access: { <role>: { ports, groups } }`. Every role has a
  user group of its own, `<thing>-<role>`; `groups` names general groups that
  hold the role without asking.
- Catalog module: `apps[*].ports` is gone and `apps[*].access` is a map of
  roles. `policies` is keyed `<thing>/<role>/<protocol>` and has `kind`,
  `thing` and `role` instead of `app`; its sources are the role's user group
  and the general groups it names, and its name is
  `<thing>-<role> to <destination> (<protocol>)`. `service_names` entries
  have a `resource` key, and `type` is no longer always `CNAME`.

  Moving a catalog from 0.1.0: for every app, replace

  ```yaml
  ports: [tcp/443]
  access: [staff]
  ```

  by

  ```yaml
  access:
    user: { ports: [tcp/443], groups: [staff] }
  ```

  and declare every group named this way, or in
  `site.dns.distribution_groups`, once at the top level
  (`groups: { staff: directory }`, or `local`). `user` is a role name of your
  choice. The app then has a user group of its own, `<app>-user`, next to the
  groups it named before; a root that builds policies itself has to read
  `apps[*].access` or `policies` in their new form. A root that passes the
  module's outputs on (`output "catalog"`) sees those outputs change in its
  plan; its resources need not.

### Added

- Catalog: `groups` declares the general groups, each as `directory` or
  `local`. A role and `site.dns.distribution_groups` may name only declared
  groups, and a declared group has to be named somewhere.
- Catalog: `routed` states devices (`address`) and networks (`range`) that are
  reached through routing peers, with roles of the same form as an app's.
  `ports: [all]` opens every protocol on a routed resource. A routed device
  gets an A record in `service_names`.
- Catalog module: outputs `groups` and `routed`.
- `schema/dns.v1.schema.json` and `tofu/modules/dns`: one list of every DNS
  record. `dns/records.yml` states what the catalog does not derive: public
  and internal zones, named addresses (stated, or marked `tofu` and supplied
  by the root), `mail: none`. The module merges it with the catalog's names
  and checks the rules over both.
- `bin/dns`: `check`, `zones`, `list`, `show`, `json`, and `audit`, which
  compares the list with listings of the real zones and reports what stands
  only in code, only in a zone, or differs.
- `bin/dns-listing-hetzner`: a listing of public zones at Hetzner for
  `bin/dns audit`. Read-only; the token is never a process argument.
- From the first use against real zones: the host of an `mx` is a full name
  and is kept like a CNAME target, without the final dot; values under
  `other` are compared as written. TXT records an ACME client writes are
  refused in the file and left alone by `audit`. An `aaaa` that ends in `::`
  (a network, not a host) is refused. The listing script says what the usual
  cause of "zone not found" is.
- `bin/catalog`: `routed` and `groups`; `app`, `apps`, `name` and `access`
  show roles.

### Fixed

- `bin/catalog`: the caller's `TF_CLI_ARGS`, `TF_WORKSPACE` and `CDPATH` no
  longer reach the evaluation, and a missing tool (tofu, jq, column) is named
  instead of failing halfway.

### Changed

- `ci/check-secrets.sh` runs its groups of checks at once: about 15 seconds
  instead of 76.

## [0.1.0] - 2026-11-30

### Added

- `schema/catalog.v1.schema.json`: catalog schema version 1 (structure and
  types, strict).
- `tofu/modules/catalog`: validates and normalises a catalog; outputs `site`,
  `apps`, `instances`, `service_names`, `acme_names`, `policies`, `guests`,
  `sign_in`. Every validation rule is a precondition on an output.
- `examples/catalog`: example catalog with its expected output, one invalid
  catalog per rule.
- Catalog `conventions:`: a repository's own rules, checked by the module;
  first kind `alias_names` (alias name per environment, e.g. `{app}` in prod).
- `bin/catalog`: checks a catalog and answers lookups (apps, instances,
  hosts, names, access, sign-in) as text or JSON, without state or secrets.
- `schema/secrets.v1.schema.json`: register of credentials, schema version 1
  (issuers with accounts, credentials with label, scope, expiry).
- `tofu/modules/secrets`: validates a register and checks it against an
  inventory of the store: every stored key has exactly one credential and the
  other way round, and a value that changed after its credential was last
  checked fails.
- `tofu/modules/secrets-sops`: reads SOPS files without decrypting them (keys,
  recipients) and checks them against `.sops.yaml`.
- `bin/secrets`: checks a register against a repository's SOPS files and
  answers lookups (`files`, `list`, `show`, `due`, `person`, `ics`, `json`),
  without a key.
- `examples/secrets`: example register with SOPS files, its expected output,
  and invalid registers for the rules of the register.
- `tofu/modules/secrets` input `also` and `bin/secrets --also`: credentials
  that OpenTofu makes and rotates, described by the root that makes them
  (issuer, account, label, scope, expiry); they join every lookup. One
  marked `automatic` renews itself and is left out of `due` and `ics` until it
  is overdue.
- `bin/secrets audit`: compares the register with listings of what the issuers
  say exists: unknown here, not at the issuer, expiry differs; an issuer
  without a listing is shown as one to compare by hand.
- CI: `tofu fmt -check`, `tofu validate`, `tofu test`, schema and plan-message
  check of the example catalogs, allowlist check against customer data.
