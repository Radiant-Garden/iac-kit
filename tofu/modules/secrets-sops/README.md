# secrets-sops

Reads SOPS files without decrypting them and writes the inventory the
[`secrets`](../secrets/README.md) module checks a register against. SOPS
encrypts values only: key names and recipients are plain text, so this needs
no key and runs in CI. Outputs only: no resources, no providers.

The module reads no file itself. It names the files it needs in `candidates`
and takes their content in `contents`, so a root feeds one from the other:

```hcl
module "sops" {
  source   = "git::https://github.com/Radiant-Garden/iac-kit.git//tofu/modules/secrets-sops?ref=v0.2.0"
  config   = yamldecode(file("${path.module}/.sops.yaml"))
  paths    = var.paths   # every file, relative to .sops.yaml, e.g. from `git ls-files`
  marked   = var.marked  # files that contain a SOPS mac, whatever their name
  contents = { for p in module.sops.candidates : p => try(file("${path.module}/${p}"), null) }
  changed  = var.changed # path => key => date of the last change, e.g. from `git blame`
}
```

[`bin/secrets`](../../../bin/secrets) does exactly this: it lists the files
with git, finds the marked ones, and reads the date of each value's last
change from `git blame` (SOPS leaves the other values as they are when one
changes, so the newest commit on a key's lines is the day its value changed).

## Inputs

| Input | |
|---|---|
| `config` | the decoded `.sops.yaml` |
| `paths` | every file under the directory of `.sops.yaml`, relative to it; without files that are plain by design though a rule's `path_regex` covers them, such as the register (`.sops.yaml` itself is always left out) |
| `marked` | files among them that carry SOPS metadata; they are read too, so an encrypted file no rule covers is found |
| `contents` | content of each file in `candidates`, by path (null when unreadable) |
| `changed` | path => key => date (`YYYY-MM-DD`); missing entries give `changed = null` |
| `enforce` | `false` evaluates without the rules (default `true`) |

## Outputs

| Output | Value |
|---|---|
| `candidates` | the files whose content is needed: every file a rule with `path_regex` covers, and every file in `marked`. Depends on `config`, `paths` and `marked` only |
| `files` | the SOPS files by path: `format`, `keys` (the top-level keys that hold secrets, sorted), `plain` (those left unencrypted on purpose), `recipients` (age, sorted) |
| `inventory` | one entry per key that holds a secret: `{ key, location, changed, update }`; `location` is the file, `update` is `sops edit <file>` |

A key holds a secret when SOPS is meant to encrypt it: every key, unless the
file says otherwise (`encrypted_regex`, `unencrypted_regex`,
`encrypted_suffix`, `unencrypted_suffix`, by default the suffix
`_unencrypted`), and any key with an encrypted value further down. The other
keys are plain on purpose and need no credential. In a dotenv file the key is
everything before the first `=`, as SOPS reads it.

## Rules

Preconditions on `files`:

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

## Limits

- Formats: dotenv (`*.env`), YAML and JSON (`*.yaml`, `*.yml`, `*.json`). INI
  and binary SOPS files are reported as unsupported.
- Keys are the top-level keys; a nested structure counts as one key.
- One YAML document per file, without merge keys (`<<`): `yamldecode()`
  does not read them, and the file is reported as unreadable.
- OpenTofu refuses a regular expression that mixes named and unnamed groups,
  which SOPS accepts: such a `path_regex` is reported, and such an
  `encrypted_regex` counts every key as meant to be encrypted.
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
- `bin/secrets` does not read files inside a git submodule: a submodule is a
  repository of its own.
- Recipients are compared for age only; a rule without age recipients is not
  compared.
- The MAC is not verified (that needs the key): a value changed by hand is
  found by SOPS when the file is next decrypted, not here.
- `bin/secrets` reads dates of the last change for dotenv and YAML files; a
  JSON file, an untracked file, a shallow clone or a directory without git
  has none, and `checked` is then not compared (`bin/secrets` says so). The
  date is the author's date of the commit: a rebase keeps it, a squash on a
  later day gives the change that day's date, and `checked` must then be that
  day or later.
