# catalog

Checks a catalog (schema version 1) and hands its model to OpenTofu. No
resources: one `external` data source starts the kit's program
(`bin/kit tofu catalog`, from this module's own checkout of the kit), which
checks every rule and derives the model. Every other module and the Ansible
side read its outputs, so names, keys and URLs are derived in exactly one
place.

```hcl
module "catalog" {
  source = "git::https://github.com/Radiant-Garden/iac-kit.git//tofu/modules/catalog?ref=vX.Y.Z"
  file   = "${path.module}/catalog.yml"
}

# Ansible reads this with `tofu output -json catalog`.
output "catalog" {
  value = {
    site          = module.catalog.site
    apps          = module.catalog.apps
    instances     = module.catalog.instances
    service_names = module.catalog.service_names
    acme_names    = module.catalog.acme_names
    policies      = module.catalog.policies
    groups        = module.catalog.groups
    routed        = module.catalog.routed
    guests        = module.catalog.guests
    sign_in       = module.catalog.sign_in
    conventions   = module.catalog.conventions
  }
}
```

A full input and its output: [`examples/catalog/catalog.yml`](../../../examples/catalog/catalog.yml)
and [`expected.json`](../../../examples/catalog/expected.json).

Every machine that plans needs bash and Go (see the README's requirements);
the first plan on a machine builds the program, later ones take a fraction of
a second. The root's lock file gets `hashicorp/external`. The program reads
the file and nothing else: no network, no environment variable. The model is
stored in the state, as every data source's result is; it holds no secret.

## Outputs

All maps are keyed by stable names, so `for_each` addresses never depend on
order.

| Output | Key | Value |
|---|---|---|
| `site` | – | `domains.services`, `environments`, `dns`, `acme`, `identity` (each `null` when absent), `allow_from` (default `["100.64.0.0/10"]`) |
| `apps` | app | `description` (default `""`), `access` (the app's roles: role => `{ ports, groups, group }`, see [Access](#access)), `role` (default: the app name; the Ansible role, neither a role under `access` nor a sign-in role), `group` (`app-<app>`, the group of the app's peers), `size`, `sign_in` (defaults: `roles = {}`, `local = null`, `refresh_tokens = false`, `id_token_claims = []`), `instances` (sorted names), `aliases` |
| `instances` | instance | `name`, `app`, `env`, `host` or `guest`, `upstream`, `networks`, `compose_project` (host instances only, default: the instance name), `fqdn`, `aliases` (sorted), `hostnames` (the instance's FQDN first, then its aliases' FQDNs, sorted by alias) |
| `service_names` | FQDN | `{ type, name, instance, resource, target }`. `name` is relative to `site.domains.services`. An instance name and an alias have `type = "CNAME"`: an alias's `target` is its instance's FQDN; an instance's `target` is `null`, since it points at the peer of the same name, whose DNS label only the DNS driver can look up. A routed device has `type = "A"`, `resource` set and its address as `target` |
| `acme_names` | FQDN | `{ name, label, target }`: `label = replace(fqdn, ".", "-")`, `target = "<label>.<site.acme.challenge_zone>"`. The only formula for challenge names: the `_acme-challenge` CNAME and Caddy's `dns_challenge_override_domain` both use `target`. Instance names and aliases only; empty without `site.acme` |
| `policies` | `<thing>/<role>/<proto>` | `{ name, kind, thing, role, sources, destination, protocol, ports }`, one per thing, role and protocol. `kind` is `app` or `resource`; `sources` is the role's own user group, then the general groups it names; `destination` is `app-<app>` or `res-<resource>`; `protocol` is `tcp`, `udp` or `all` (then `ports` is empty); `name = "<thing>-<role> to <destination> (<proto>)"` |
| `groups` | – | `general`: the declared general groups, name => `directory` or `local`. `roles`: the user group of every role, name => `{ kind, thing, role }` |
| `routed` | – | `networks`: name => `{ routers, resources }` (sorted resource names). `resources`: name => `{ name, network, description, address, range, group` (`res-<name>`)`, fqdn` (only with an `address`)`, access }` |
| `guests` | instance | `{ app, platform, node, vm_id, ip, storage, size, start_order }` for instances with `guest`. `storage` is the guest's (`null`: the platform module's default); `size` and `start_order` are its app's (`null` when not stated). `start_order` is here only, not under `apps` |
| `conventions` | – | the repository's own conventions (`null` when absent), see below |
| `model` | – | `{ json, form }`: the whole model as the program gave it, and the number of its form. The `dns` module hands it on (`catalog = module.catalog`), so the catalog is evaluated once |
| `sign_in` | `<app>-<env>`, `<app>-local` | `{ app, env, local, urls, redirect_uris, roles, refresh_tokens, id_token_claims }`. One registration per app with `sign_in` and environment it has instances in: `urls` are `https://<name>.<domain>` for that environment's instances, then the aliases pointing at them; `redirect_uris` = each URL × each redirect path. `<app>-local` (with `env = null`) when `sign_in.local` is set |

## Rules

Each rule is a function in the program
([`internal/catalog`](../../../internal/catalog/), and for site.dns, site.acme,
site.identity and guests the packages in
[`internal/feature`](../../../internal/feature/)) with its own message that
names what violates it. A broken catalog fails the plan with "Invalid value
for variable" (the program's verdict, checked in `checked/`), every broken
rule on a line of its own with file and line; `kit catalog check` prints the
same. The JSON Schema runs as a net
behind the rules: it reports what no rule has a message for (an unknown or a
missing key, a wrong type), and nothing where a rule already spoke. Rules of
reading hold for every file the kit reads: a key is stated once; a bare value
that YAML readers disagree on (`yes`, `no`, `on`, `off`, `010`, `1_000`, `1e3`
and the like) is written in quotes, so that Ansible reads the file as the kit
does; the file is one YAML document (nothing after a second `---`); no merge
keys (`<<`), no key that is a list or a map, no tags but the core ones.

| Topic | Rule |
|---|---|
| `site` | `schema` is 1; no unknown keys; no missing required keys; no null list entries; `site.environments` not empty, each lowercase letters and digits; supported `dns`, `acme` and `identity` providers; `role_namespace` an `https://` URL without a trailing slash |
| `apps` | app names are DNS labels |
| `policies` | `access` is a map of roles with at least one role; role names are lowercase letters and digits; `ports` not empty, without repeats, each `tcp/<n>` or `udp/<n>` with 1 ≤ n ≤ 65535; `all` stands alone and only on a routed resource; `groups` without repeats |
| `groups` | `groups` is a map; an origin is `directory` or `local`; a general group that a role or `site.dns.distribution_groups` names is declared; a declared group is named somewhere; no two groups (general, of a role, of an app, of a resource) get the same name |
| `routed` | `routed`, its networks and their resources are maps; networks, routers and resources have DNS labels as names; a network has at least one router and one resource; routers without repeats; a resource has exactly one of `address` (IPv4) and `range` (IPv4 CIDR, written as its network address); resource names are unique across networks and equal no app, instance or alias; no address or range twice |
| `instances` | `instances` and `aliases` are maps; names are `<app>-<nn>-<env>` with `<env>` from `site.environments`; unique across apps; exactly one of `host` (non-empty) and `guest`; `upstream` is `<name>:<port>`, `127.0.0.1:<port>` or `unix//<path>`; an upstream needs `site.acme`; `compose_project` and `networks` only on host instances; `compose_project` is lowercase letters, digits, `-`, `_` and unique per host |
| `service_names` | alias names are DNS labels; an alias points at an instance of its own app; an alias equals no instance name; aliases are unique across apps; every challenge label is at most 63 characters |
| `guests` | supported `platform`; `vm_id` an integer ≥ 100; `ip` is IPv4; `vm_id` and `ip` unique per platform; `storage` in Proxmox's form of a storage ID; an app with guests states its `size`; `start_order` (an integer ≥ 1) only on an app with guests |
| `sign_in` | `sign_in` needs `site.identity`; `redirect_paths` not empty, each starting with `/`; registration names are unique (an environment called `local` would collide with `<app>-local`) |

Because app, alias and environment names are DNS labels (no dots), distinct
names always give distinct challenge labels, so `acme_names` targets are
unique without a rule of their own.

| `conventions` | conventions name only environments from `site.environments` (or `default`); every alias follows `alias_names` |

Every rule has an invalid catalog in
[`examples/catalog/invalid/`](../../../examples/catalog/invalid/) that must
give exactly that rule's message (`go test ./internal/catalog`).

The module is the authoritative validator. The JSON Schema
([`schema/catalog.v1.schema.json`](../../../schema/catalog.v1.schema.json))
covers structure and types for editors and pre-commit, and is strict
(`additionalProperties: false`). It does not restate cross-field rules. The
module also rejects unknown keys, because its input is `any` (an object type
would silently drop a misspelled key). A value of the wrong type
(`refresh_tokens: maybe`, `networks: edge`) fails the plan with OpenTofu's own
type error rather than a catalog message. A null where a value is required
(`aliases: { wiki: }`) is shown as `<null>` in the message of the rule that
owns it.

Rules sit on the output they concern. In a normal plan every output is
evaluated, used or not; `tofu plan -target=...` evaluates only the outputs the
target depends on, and skips the rules on the others.

## Access

Who may reach what is stated on the thing itself. A thing is an app or a
routed resource, and it has **roles**. A role opens ports, and it has a user
group of its own whose name follows from thing and role:

```yaml
groups:
  staff: directory                 # a general group, declared once

apps:
  wiki:
    access:
      user:  { ports: [tcp/443], groups: [staff] }
      admin: { ports: [tcp/443, tcp/22] }
```

- `wiki-user` and `wiki-admin` are the roles' user groups. They are not
  written down. Who is in them is decided where people ask for access, not
  in the catalog and not by OpenTofu.
- `groups` on a role names **general groups** that hold the role without
  asking: everyone in `staff` may use the wiki. General groups are declared
  once under `groups`, as `directory` (the group comes from the customer's
  directory) or `local` (it is kept by hand where access is enforced).
- A role states every port it needs; roles do not build on each other.
- The module turns each role into one policy per protocol (`policies`): from
  the role's user group and its general groups, to the thing. Nothing in it
  is specific to one product that enforces access.

## Routed things

What cannot run a client itself (a printer, a machine network) is reached
through routing peers and stated under `routed`:

```yaml
routed:
  office:
    routers: [router-01, router-02]
    resources:
      printer:
        address: 192.0.2.50
        access:
          user:  { ports: [tcp/631, tcp/9100], groups: [staff] }
          admin: { ports: [tcp/80, tcp/443, tcp/631, tcp/9100] }
      machines:
        range: 192.0.2.128/25
        access:
          admin: { ports: [all] }
```

A resource with an `address` is one device and gets a name in
`service_names` (an A record). One with a `range` is a whole network and gets
none. `ports: [all]` opens every protocol; it has to be written out, since a
missing list never opens anything.

## Conventions

Rules a repository sets for itself, on top of the kit's, written in
`catalog.yml` and checked like every other rule (plan, `kit catalog
check`). They are plain YAML, so people and AI agents can read
and write them without knowing OpenTofu.

```yaml
conventions:
  alias_names:
    description: The prod alias is the app name, all others <app>-<env>
    prod: "{app}"
    default: "{app}-{env}"
```

`alias_names`: for each alias, the pattern of its instance's environment (or
`default`) gives the name it must have; `{app}` and `{env}` are replaced. An
environment with no pattern and no `default` is free. The message names every
alias that breaks the convention and what it should be called.

More kinds of conventions are added to the kit when a repository needs them.

## How it is built

The program reads the file with every value as written and the line it
stands on, checks every rule (one finding per rule, naming every place that
breaks it), and derives the model from lists: instances, aliases, roles,
resources, names, policies and registrations are collected as lists,
collisions are found on the lists, and a duplicate never lets one entry
silently win. The model is printed as JSON; this module decodes it. A rule
that needs a pattern or a list of allowed values reads it from the schema, so
each constant stands once.
