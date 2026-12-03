# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/). Until 1.0 the catalog schema and
module outputs may change in any minor release; such changes are listed under
**Breaking**.

## [Unreleased]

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
