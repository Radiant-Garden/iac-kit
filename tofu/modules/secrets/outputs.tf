# No resources, so the rules are preconditions on outputs (a `check` block
# would only warn). Each rule has its own message and names what violates it.
# `enforce = false` switches them all off.

output "people" {
  description = "The people that user accounts refer to."
  value       = local.people

  precondition {
    condition     = !var.enforce || local.rule_schema_version
    error_message = "Secrets: `schema` must be 1."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_not_maps) == 0
    error_message = "Secrets: must be a map: ${join(", ", local.rule_not_maps)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_unknown_keys) == 0
    error_message = "Secrets: unknown keys: ${join(", ", local.rule_unknown_keys)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_missing_keys) == 0
    error_message = "Secrets: missing required keys: ${join(", ", local.rule_missing_keys)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_bad_texts) == 0
    error_message = "Secrets: a name or a text must be a string, not empty, and on one line (quote a number; only renew may have several lines): ${join(", ", local.rule_bad_texts)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_repeated_people) == 0
    error_message = "Secrets: people must not repeat a name: ${join(", ", local.rule_repeated_people)}."
  }
}

output "issuers" {
  description = "Issuers by name: `url`, `renew` (the template), `expires` (`never` or null) and `accounts` (name => `{ kind, person }`)."
  value       = local.issuers

  precondition {
    condition     = !var.enforce || length(local.rule_bad_kinds) == 0
    error_message = "Secrets: an account's kind is user or service: ${join(", ", local.rule_bad_kinds)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_empty_accounts) == 0
    error_message = "Secrets: accounts must not be empty (leave it out for an issuer without accounts): ${join(", ", local.rule_empty_accounts)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_persons) == 0
    error_message = "Secrets: a user account names a person from people, a service account names none: ${join("; ", local.rule_persons)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_issuer_expires) == 0
    error_message = "Secrets: an issuer's expires can only be never (a date belongs on the credential): ${join(", ", local.rule_issuer_expires)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_placeholders) == 0
    error_message = "Secrets: renew knows {account}, {label}, {name} and {keys}, without {account} and {label} for an issuer without accounts: ${join(", ", local.rule_placeholders)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_unused) == 0
    error_message = "Secrets: no credential uses: ${join(", ", local.rule_unused)}."
  }
}

output "credentials" {
  description = "Credentials by name: `issuer`, `account`, `kind`, `person`, `label`, `scope`, `expires` (a date or `never`, its own or the issuer's), `checked`, `keys`, `url`, `renew` (the issuer's template filled in), `stored` (per key: `location`, `changed`, `update`) and `changed` (the newest of them). `automatic` is true for one from `also` that renews itself. A credential from `also` has no keys and no `checked`; `renew` is its own."
  value       = local.credentials

  precondition {
    condition     = !var.enforce || length(local.rule_unknown_issuers) == 0
    error_message = "Secrets: a credential's issuer must be declared under issuers: ${join(", ", local.rule_unknown_issuers)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_also) == 0
    error_message = "Secrets: credentials kept elsewhere (also): ${join("; ", local.rule_also)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_unknown_accounts) == 0
    error_message = "Secrets: a credential's account must be declared under its issuer: ${join(", ", local.rule_unknown_accounts)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_incomplete) == 0
    error_message = "Secrets: a credential of an issuer with accounts needs account, label, scope and checked: ${join(", ", local.rule_incomplete)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_no_accounts) == 0
    error_message = "Secrets: a credential of an issuer without accounts has no account, label or checked: ${join(", ", local.rule_no_accounts)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_duplicate_labels) == 0
    error_message = "Secrets: a label must be unique on its account: ${join(", ", local.rule_duplicate_labels)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_expires) == 0
    error_message = "Secrets: expires must be set exactly once, on the credential or on its issuer: ${join("; ", local.rule_expires)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_bad_dates) == 0
    error_message = "Secrets: expires is a date (YYYY-MM-DD) or never, checked is a date: ${join(", ", local.rule_bad_dates)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_bad_keys) == 0
    error_message = "Secrets: keys must list at least one key, without repeats: ${join(", ", local.rule_bad_keys)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_shared_keys) == 0
    error_message = "Secrets: a key belongs to exactly one credential: ${join(", ", local.rule_shared_keys)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_many_locations) == 0
    error_message = "Secrets: a key is stored in exactly one place: ${join(", ", local.rule_many_locations)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_not_stored) == 0
    error_message = "Secrets: the register names keys that are not stored anywhere: ${join(", ", local.rule_not_stored)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_not_registered) == 0
    error_message = "Secrets: these stored keys have no credential in the register: ${join(", ", local.rule_not_registered)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_stale) == 0
    error_message = "Secrets: the value changed after the credential was last checked; update expires and label, then checked: ${join(", ", local.rule_stale)}."
  }
}
