# secrets

Validates and normalises a register of credentials (schema version 1) and
checks it against an inventory of what the store holds. Outputs only: no
resources, no providers, nothing decrypted.

The register holds what can't be derived: who issued a credential, on which
account, what it is called there, what it may do and when it expires. Where a
key is stored and when its value last changed come from the inventory, which a
store module writes ([`secrets-sops`](../secrets-sops/README.md) for SOPS
files). This module knows no store, so another one (a vault) needs only a
module that writes the same inventory.

Most repositories don't call the module themselves: [`bin/secrets`](../../../bin/secrets)
wires both modules in a throwaway root and answers lookups.

```hcl
module "sops" {
  source   = "git::https://github.com/Radiant-Garden/iac-kit.git//tofu/modules/secrets-sops?ref=v0.3.0"
  config   = yamldecode(file("${path.module}/.sops.yaml"))
  paths    = var.paths # every file, e.g. from `git ls-files`
  contents = { for p in module.sops.candidates : p => try(file("${path.module}/${p}"), null) }
}

module "secrets" {
  source    = "git::https://github.com/Radiant-Garden/iac-kit.git//tofu/modules/secrets?ref=v0.3.0"
  register  = yamldecode(file("${path.module}/secrets/register.yml"))
  inventory = module.sops.inventory
}
```

A full register and its output: [`examples/secrets/secrets/register.yml`](../../../examples/secrets/secrets/register.yml)
and [`expected.json`](../../../examples/secrets/expected.json).

## The register

```yaml
schema: 1
people: [alex]

issuers:
  netbird:
    url: https://netbird.example.com
    renew: Team → Service Users → {account} → create token {label}
    accounts:
      sync: { kind: service }
  registry:
    renew: Sign in as {account} → token {label} → Regenerate
    accounts:
      alex-example: { kind: user, person: alex }
  self:
    renew: openssl rand -base64 32
    expires: never

credentials:
  SYNC_NETBIRD_TOKEN:
    issuer: netbird
    account: sync
    label: sync-2026
    scope: read-only
    expires: 2027-06-01
    checked: 2026-06-01
  backup_s3:
    keys: [backup_s3_access_key, backup_s3_secret_key]
    issuer: ...
  backup_repo_password:
    issuer: self
```

Every fact is written once. What holds for all credentials of an issuer is on
the issuer; a credential adds only what tells it apart.

- **`issuers`**: who hands out credentials. `renew` is a template: `{name}` is
  the credential's name and `{keys}` its keys; `{account}` and `{label}` are
  the credential's, for an issuer with accounts. A placeholder is a lower-case
  word in braces; any other brace is text (`awk '{print $1}'`). `expires:
  never` says none of its credentials expire.
- **`accounts`** of an issuer: `kind: user` is a person's own account (it
  names the `person`, from `people`), `kind: service` belongs to no person.
  This is what tells you which credentials go when somebody leaves.
- **`credentials`**: the name is the key in the store. A credential made of
  several keys (an access key and its secret, a user name and its password)
  lists them under `keys`; they may be in different files. `label` is what the
  credential is called at the issuer, `scope` what it may do. `renew` on a
  credential replaces the issuer's.
- **`checked`**: when the entry was last compared with the issuer. Renewing a
  credential changes its stored value; if `checked` is older than that change,
  the rule below fails until `expires`, `label` and `checked` are updated. This
  is what keeps the register from going stale unnoticed.

A credential has one of two forms, decided by its issuer:

| The issuer has | The credential |
|---|---|
| accounts | needs `account`, `label`, `scope` and `checked` |
| no accounts (a password made here, a licence key) | has no `account`, `label` or `checked`; `scope` is optional |

An issuer without accounts leaves `accounts` out; an empty `accounts: {}` is
an error, because it would switch off what an issuer with accounts asks of
its credentials.

Unquoted dates are fine: `yamldecode()` turns `2027-06-01` into a timestamp,
and the module cuts it back to the date, also in a `label` or a `scope`. A
number or a boolean where a text belongs is reported (`label: 007` would be
7): quote it. An account's name that looks like a date must be quoted.

## Inputs

| Input | |
|---|---|
| `register` | the decoded register |
| `inventory` | one entry per stored key: `{ key, location, changed, update }`. `changed` (the date the value last changed) and `update` (the command that edits it) may be null |
| `also` | credentials that are not in the register, by name (see below); default `{}`. Read like the register: unknown and missing keys are reported |
| `enforce` | `false` evaluates without the rules, for lookups in a register that is still incomplete (default `true`) |

## Outputs

| Output | Key | Value |
|---|---|---|
| `people` | – | the list |
| `issuers` | issuer | `url`, `renew` (the template), `expires` (`never` or null), `accounts` (name => `{ kind, person }`) |
| `credentials` | credential | `issuer`, `account`, `kind`, `person`, `label`, `scope`, `expires` (a date or `never`, its own or the issuer's), `checked`, `keys`, `url`, `renew` (the template filled in), `stored` (per key: `location`, `changed`, `update`), `changed` (the newest of them), `automatic` (true for one from `also` that renews itself). One from `also` has no `keys` and no `checked` |

## Rules

Each rule is a precondition on the output named, with its own message.

| Output | Rule |
|---|---|
| `people` | `schema` is 1; `issuers`, `credentials`, `accounts`, every issuer, every credential and every entry of `also` are maps; no unknown keys; no missing required keys; a name or a text is a string, not empty and on one line (only `renew` may have several); `people` is a list without repeats |
| `issuers` | `accounts` is not empty; an account's `kind` is `user` or `service`; a user account names a person from `people`, a service account names none; an issuer's `expires` is `never` only; `renew` uses known placeholders only; every issuer and every account is used by a credential |
| `credentials` | the issuer is declared; the account is declared under it; the two forms above; a label is unique on its account; `expires` is set exactly once, on the credential or on its issuer; `expires` is a date or `never`, `checked` a date; `keys` is not empty and has no repeats; a key belongs to exactly one credential; a key is stored in exactly one place; every key of the register is stored; every stored key has a credential; `checked` is not older than the last change of the stored value. For one from `also`: its issuer is declared; its name is not a credential or a key of the register; its label is unique on its account, across both; `expires` is a date, a timestamp or `never`; `automatic` is true or false |

Every rule about the register alone has an invalid register in
[`examples/secrets/invalid/`](../../../examples/secrets/invalid/) that must
fail the plan with that rule's message, against
[`invalid/inventory.json`](../../../examples/secrets/invalid/inventory.json).
The rules about the inventory and about `also` have runs in
[`tests/secrets.tftest.hcl`](tests/secrets.tftest.hcl), and
`ci/check-secrets.sh` checks their messages through `bin/secrets`.

The inventory is written by a module, so its shape is a variable validation:
every entry has a key and a location, and `changed` is a date or null.

Nothing here depends on today's date: whether a credential is about to expire
is answered by `bin/secrets due`, so a pull request never fails because time
has passed.

The JSON Schema ([`schema/secrets.v1.schema.json`](../../../schema/secrets.v1.schema.json))
covers structure and types for editors; the module is the authoritative
validator, as with the catalog.

## What is not in the register

Secrets that OpenTofu creates and rotates (setup keys, application passwords)
are not stored in a file, and everything the register would say about them
is known to the root that makes them. Writing them down again would be a
second copy, so that root describes them in an output, and they come in
through `also` (`bin/secrets --also file.json`):

```hcl
output "credentials" {
  value = {
    netbird_setup_key = {
      issuer   = "netbird"                                 # declared in the register
      expires  = time_rotating.setup_key.rotation_rfc3339  # a date, a timestamp or "never"
      scope    = "enrols new hosts"
      location  = "tofu state: netbird_setup_key.hosts"
      renew     = "rotates itself: tofu apply"
      automatic = true                                     # nobody has to renew it by hand
    }
  }
}
```

`issuer` and `expires` are required; `account`, `label`, `scope`, `location`,
`renew` and `automatic` are optional. `automatic: true` says it renews itself:
`bin/secrets due` and `ics` list what somebody has to do, so they leave it
out until it is overdue. An account need not be declared in the register; if
it is, its `kind` and `person` apply. With `account` and `label` the
credential can be found at the issuer by `bin/secrets audit`. They join the
`credentials` output in the same shape, so every lookup includes them.
Example: [`examples/secrets/also.json`](../../../examples/secrets/also.json).

## Comparing with the issuers

The register says what should exist; only the issuer knows what does.
`bin/secrets audit` takes listings (`{ "<issuer>": [ { "account", "label",
"expires" } ] }`) and compares them with the `credentials` output. The module
has no part in it beyond that output: a listing changes without a commit, so
it is not a rule of the plan.

## What the register does not cover

Keys that are in no store and that no root makes: an SSH key on a machine, a
password somebody keeps. Nothing could check such a list against reality, and
a list with gaps is worse than none, so the register does not try.
