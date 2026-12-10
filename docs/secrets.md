# The register of credentials

`secrets/register.yml` holds what no file can say about a secret: who issued
it, on which account, what it is called there, what it may do, when it
expires and how to renew it. Which keys exist and where they are stored is not
written down but read from the SOPS files and compared: every stored key has
exactly one entry and the other way round. `kit secrets` checks it and answers
questions; the commands are in the [README](../README.md#credentials).

A full register: [`examples/secrets/`](../examples/secrets/).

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

Unquoted dates are fine: the kit reads `2027-06-01` as written, also in a
`label` or a `scope`. A number or a boolean where a text belongs is reported
(`label: 7`): quote it. A bare value that YAML readers disagree on (`007`,
`yes`, `1_000`) must be quoted anyway, as in every file the kit reads.

## Rules

Each rule is a function in the program ([`internal/secrets`](../internal/secrets/))
with its own message; `kit secrets check` prints every broken one with file
and line.

- **The register alone:** `schema` is 1; `issuers`, `credentials`,
  `accounts`, every issuer, every credential and every entry of `also` are
  maps; a name or a text is a string, not empty and on one line (only
  `renew` may have several); `people` is a list without repeats; `accounts`
  is not empty; an account's `kind` is `user` or `service`; a user account
  names a person from `people`, a service account names none; an issuer's
  `expires` is `never` only; `renew` uses known placeholders only; every
  issuer and every account is used by a credential; the issuer is declared;
  the account is declared under it; the two forms above; a label is unique on
  its account; `expires` is set exactly once, on the credential or on its
  issuer; `expires` is a date or `never`, `checked` a date; `keys` is not
  empty and has no repeats; a key belongs to exactly one credential.
- **Against the store:** a key is stored in exactly one place; every key of
  the register is stored; every stored key has a credential; `checked` is not
  older than the last change of the stored value.
- **For one from `also`:** its issuer is declared; its name is not a
  credential or a key of the register; its label is unique on its account,
  across both; `expires` is a date, a timestamp or `never`; `automatic` is
  true or false.

The JSON Schema ([`schema/secrets.v1.schema.json`](../schema/secrets.v1.schema.json))
states structure and types for editors, and the program runs it as a net:
an unknown or a missing key, or a wrong type no rule has a message for, is
reported by it. Every rule has an invalid register in
[`examples/secrets/invalid/`](../examples/secrets/invalid/) that must give
exactly that rule's message (`go test ./internal/secrets`).

Nothing here depends on today's date: whether a credential is about to expire
is answered by `kit secrets due`, so a pull request never fails because time
has passed.

## The SOPS files

SOPS encrypts values only: key names and recipients are plain text, so the
kit reads which keys a file holds and who can decrypt it without a key, and
decrypts nothing; it runs in CI. Which files exist comes from `git ls-files`
and `.sops.yaml`; the date each value last changed from `git blame` (SOPS
leaves the other values as they are when one changes, so the newest commit on
a key's lines is the day its value changed).

A key holds a secret when SOPS is meant to encrypt it: every key, unless the
file says otherwise (`encrypted_regex`, `unencrypted_regex`,
`encrypted_suffix`, `unencrypted_suffix`, by default the suffix
`_unencrypted`), and any key with an encrypted value further down. The other
keys are plain on purpose and need no credential. In a dotenv file the key is
everything before the first `=`, as SOPS reads it.

The rules on the SOPS files:

- `.sops.yaml` can be read: `creation_rules` is a list of maps, and every
  `path_regex` is a text and a regular expression (RE2, as in SOPS);
- a file that a rule with `path_regex` covers is encrypted;
- an encrypted file is covered by a rule;
- its age recipients are those of its rule (the first rule that matches, as
  SOPS chooses; with key groups, those of the groups, and the rule's own
  `age` is ignored, as SOPS does);
- no value of a key that holds a secret is plain text, at any depth: a string
  that is not `ENC[...]`, a number or a boolean. An empty string is fine, SOPS
  leaves it as it is;
- the file is dotenv, YAML or JSON, and can be read as that.

A rule without `path_regex` (or with an empty one) matches every file. It
gives an encrypted file its recipients, but it does not make every file one
that must be encrypted.

## What is not in the register

Secrets that OpenTofu creates and rotates (setup keys, application passwords)
are not stored in a file, and everything the register would say about them
is known to the root that makes them. Writing them down again would be a
second copy, so that root describes them in an output, and they come in
through `also` (`kit secrets --also file.json`):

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
`kit secrets due` and `ics` list what somebody has to do, so they leave it
out until it is overdue. An account need not be declared in the register; if
it is, its `kind` and `person` apply. With `account` and `label` the
credential can be found at the issuer by `kit secrets audit`. They join the
register's credentials in the same shape, so every lookup includes them.
Example: [`examples/secrets/also.json`](../examples/secrets/also.json).

## Comparing with the issuers

The register says what should exist; only the issuer knows what does.
`kit secrets audit` takes listings (`{ "<issuer>": [ { "account", "label",
"expires" } ] }`) and compares them with the register and `also`. A
listing changes without a commit, so it is not a rule of `check`.

## What the register does not cover

Keys that are in no store and that no root makes: an SSH key on a machine, a
password somebody keeps. Nothing could check such a list against reality, and
a list with gaps is worse than none, so the register does not try.

## Limits

- Formats: dotenv (`*.env`), YAML and JSON (`*.yaml`, `*.yml`, `*.json`). INI
  and binary SOPS files are reported as unsupported.
- Keys are the top-level keys; a nested structure counts as one key.
- One YAML document per file, without merge keys (`<<`) and without a key
  stated twice: such a file is reported as unreadable, since some of its
  values would not be looked at. A `.sops.yaml` with a key twice breaks
  `sops.config`; an `--also` file with one is refused.
- Recipients are compared as one set: which key group one is in is not.
- A file encrypted by comment (`encrypted_comment_regex`,
  `unencrypted_comment_regex`): which values are meant can't be seen once
  the file is decoded, so every key counts as a secret and no value is
  called plain.
- A nested structure that holds a key exempt by suffix, and any nested
  structure in a file with `unencrypted_regex`, is not looked into for plain
  values.
- One `.sops.yaml`; a second one further down is not read, and its files are
  compared with the rules of the first.
- `kit secrets` does not read files inside a git submodule: a submodule is a
  repository of its own.
- Recipients are compared for age only; a rule without age recipients is not
  compared.
- The MAC is not verified (that needs the key): a value changed by hand is
  found by SOPS when the file is next decrypted, not here.
- `kit secrets` reads dates of the last change for dotenv and YAML files; a
  JSON file, an untracked file, a shallow clone or a directory without git
  has none, and `checked` is then not compared (`kit secrets` says so). The
  date is the author's date of the commit: a rebase keeps it, a squash on a
  later day gives the change that day's date, and `checked` must then be that
  day or later.
