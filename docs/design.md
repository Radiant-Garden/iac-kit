# Design

What the kit is for, how it works, and the rules it is built by. What has been
released is in the [changelog](CHANGELOG.md); how to use it is in the
[README](../README.md) and in each module's README.

## What

Reusable OpenTofu modules, a catalog schema and (later) an Ansible collection
for running internal services behind NetBird. The goal is to build the same
setup for every customer from one description, instead of copying a repository
and letting the copies drift apart.

The kit is extracted from two repositories that already run the pattern: our
own infrastructure (cloud servers and a libvirt host, apps as containers) and a
customer's (Proxmox VE, one LXC per app instance). Nothing in it is invented
ahead of use.

## How it works

- **Catalog** (`catalog.yml`, YAML with a JSON Schema): apps say what is
  offered and to whom (roles and their ports, aliases, sign-in); instances say
  where they run (`host` = a shared server, or `guest` = a VM or LXC of their
  own).
- **Access is stated on the thing.** An app, a device or a network has roles;
  a role opens ports and has a user group of its own, which a person joins by
  asking for access. A few general groups, declared once, are for what needs
  no request. Nobody reaches a thing because of where they sit in the
  organisation. What cannot run a client itself (a printer) is stated as a
  routed resource, with roles of the same form.
- **One derivation, evaluated in the plan.** The kit's program (`kit`, in Go,
  in this repository) checks the files and derives the model: everything that
  follows from the files alone. The kit's `catalog` and `dns` modules start it
  during a plan and hand its result to OpenTofu, which keeps what needs a
  provider or a state; other modules build NetBird groups and policies, DNS
  records and sign-in registrations from those outputs. Ansible reads the
  same result, with `tofu output -json catalog` or `kit catalog json`. There
  is no second implementation that could disagree with the first.
- **The kit decides what is valid.** Every rule is a function in the program
  with a message of its own, so a broken file fails the plan (and `kit …
  check`) and names what is wrong, with file and line. The JSON Schema states
  structure and types, for editors, and the program runs it as a net for what
  no rule has a message for.
- **What is decided stays in the program; a driver only fetches and
  formats.** Following a chain of names, grouping, splitting a set: never in
  HCL. A driver module looks up facts (which peers are enrolled), leaves out
  what is not ready, and writes a value the way its vendor's API wants it.
- **Every DNS record stands in code.** The catalog derives the names of what
  it describes; a second file (`dns/records.yml`) states every other record,
  public and internal. One module merges both into one list, the drivers write
  from it, and `kit dns audit` compares it with what the zones really hold, so
  a record made by hand does not stay unseen. A repository that manages its
  DNS elsewhere leaves all of this out.
- **A sidecar per instance**: its own NetBird peer (named like the instance)
  plus Caddy. On a shared host both run as containers in the app's Compose
  project; on a guest they run natively. Caddy runs if and only if the
  instance has an `upstream`.
- **One module per platform.** An instance says where it runs; a module per
  platform makes the guests whose `guest.platform` is its own. There is no
  layer over platforms: what a platform cannot do is not hidden behind one
  that can.
- **Customer repositories reference the kit** by a pinned tag (`?ref=vX.Y.Z`
  for OpenTofu, the same tag for the Ansible collection). No forks. One
  version for the whole kit, so a repository pins one thing.
- **Secrets**: SOPS with age, one secret in one file. Values OpenTofu creates
  (setup keys, application passwords) never go into SOPS; they are in the
  state.
- **A register of credentials** (`secrets/register.yml`) holds what no file
  can say about a secret: who issued it, on which account, what it is called
  there, what it may do, when it expires and how to renew it. Which keys exist
  and where they are stored is not written down but read from the SOPS files,
  without decrypting them, and compared: every stored key has exactly one
  entry and the other way round. A list that nothing can check against
  reality is not kept.
- **Commands for people and agents**: `kit catalog`, `kit dns` and
  `kit secrets` check and answer questions (what runs on this host, where
  does this name point, what expires next month) as text or JSON, without
  providers, state or keys. `bin/kit` builds the program from the kit's own
  checkout on first use, so the tag that pins the modules pins the program.
- **The command runner in a customer repository is Task**, not Make. The kit
  itself assumes no runner; each repository keeps its own short Taskfile.

## Rules

- **A neutral core, and modules that are switched on.** What is always there
  says what a thing is, where it runs, what it is called and which roles it
  has, in no vendor's words. A job the kit can take over (DNS records,
  certificates, sign-in) is switched on by its block under `site`, which names
  its vendor once. A field of a module that is off fails the check, and a
  vendor's own fields sit in a block named after the vendor. In the program
  each such job is a package of its own under `internal/feature/` (`dns`,
  `acme`, `identity`, `platform`), with its rules and its part of the model;
  the core (`internal/catalog`) reads the file and calls them.
- **Rule of two.** Something moves into the kit when a second repository is
  about to use it, not before. What only one customer needs stays in that
  customer's repository. One exception, taken on purpose: the Proxmox module
  (`platform-proxmox-lxc`) has one consumer, because Proxmox VE is what
  customers will most often run, and each would otherwise write it again.
- **Our own repository first.** Every piece runs in our own infrastructure on
  a released tag before a customer's repository adopts it. The Proxmox module
  is the exception here too: we run no Proxmox, so it is tried on the
  customer's cluster, by us, before it is released.
- **No customer data in the kit.** The repository is public. Examples use
  `example.org` and `example.com` and documentation address ranges only, and
  CI checks every file and every commit message against an allowlist.
- **Adopting a piece changes nothing in production.** The plan of the adopting
  repository shows only moves; any exception is stated before it is built.
- **Names that hold identity never change**: existing Compose project and
  volume names carry a peer's identity and its certificates.
- **OpenTofu never owns who is in a group of people.** It owns the groups of
  machines and the policies between groups.
- **Every fact is written once.** What can be derived is derived, in one
  place; what is shared sits on the thing it is true of.
- **Every rule has a test that only it fails**, and a check that the message
  a person sees is the one intended.
- **The schema is unstable until 1.0.** No migration tooling and no project
  template before a third customer.

## Scope

| First | Later, when a second repository needs it |
|---|---|
| catalog schema and the `catalog` module, with roles, general groups and routed resources | container sidecar and the Caddy image |
| register of credentials, `kit secrets` | native sidecar and the Caddy binary |
| `netbird` module (a group per app and per role, a policy per thing, role and protocol, routed networks, setup key) and the NetBird zone | a generic playbook for an app |
| Ansible roles `netbird` (from the signed apt repository) and `base` | sign-in registrations, a DNS zone for NetBird names, platform modules other than Proxmox |
| the Proxmox platform module (`platform-proxmox-lxc`, see the rule of two) | |
| the list of DNS records (`dns` module, `kit dns`), then the drivers that write it | a vault as a store for the register, next to SOPS |

Caddy needs a DNS plugin for DNS-01 challenges. It is to be built once in the
kit's CI and pinned by digest or checksum, so that hosts no longer build it.
