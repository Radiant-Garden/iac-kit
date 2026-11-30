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
| `paths` | every file under the directory of `.sops.yaml`, relative to it |
| `marked` | files among them that carry SOPS metadata; they are read too, so an encrypted file no rule covers is found |
| `contents` | content of each file in `candidates`, by path (null when unreadable) |
| `changed` | path => key => date (`YYYY-MM-DD`); missing entries give `changed = null` |
| `enforce` | `false` evaluates without the rules (default `true`) |

## Outputs

| Output | Value |
|---|---|
| `candidates` | the files whose content is needed: every file a rule with `path_regex` covers, and every file in `marked`. Depends on `config`, `paths` and `marked` only |
| `files` | the SOPS files by path: `format`, `keys` (top level, sorted), `recipients` (age, sorted) |
| `inventory` | one entry per key: `{ key, location, changed, update }`; `location` is the file, `update` is `sops edit <file>` |

## Rules

Preconditions on `files`:

- a file that a rule with `path_regex` covers is encrypted;
- an encrypted file is covered by a rule;
- its age recipients are those of its rule (the first rule that matches, as
  SOPS chooses);
- no value in an encrypted file is plain text, unless the file is partly
  encrypted on purpose (`encrypted_regex`, `encrypted_suffix`,
  `unencrypted_regex`) or the key ends with the unencrypted suffix;
- the file is dotenv, YAML or JSON, and can be read as that.

A rule without `path_regex` matches every file. It gives an encrypted file its
recipients, but it does not make every file one that must be encrypted.

## Limits

- Formats: dotenv (`*.env`), YAML and JSON (`*.yaml`, `*.yml`, `*.json`). INI
  and binary SOPS files are reported as unsupported.
- Keys are the top-level keys; a nested structure counts as one key.
- Recipients are compared for age only; a rule without age recipients is not
  compared.
- The MAC is not verified (that needs the key): a value changed by hand is
  found by SOPS when the file is next decrypted, not here.
- `bin/secrets` reads dates of the last change for dotenv and YAML files; a
  JSON file, an untracked file or a shallow clone has none, and `checked` is
  then not compared.
