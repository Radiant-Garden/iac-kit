# No resources, so the rules are preconditions on an output (a `check` block
# would only warn). `candidates` has none: it is read before any content is
# known.

output "candidates" {
  description = "The files whose content the module needs in `contents`: every file a rule with path_regex covers, and every file in `marked`."
  value       = local.candidates
}

output "files" {
  description = "The SOPS files by path: `format`, `keys` (the top-level keys that hold secrets, sorted), `plain` (those left unencrypted on purpose) and age `recipients` (sorted)."
  value       = local.files

  precondition {
    condition     = !var.enforce || length(local.rule_config) == 0
    error_message = "Secrets: .sops.yaml can't be read: ${join("; ", local.rule_config)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_unsupported) == 0
    error_message = "Secrets: only dotenv, YAML and JSON SOPS files are supported: ${join(", ", local.rule_unsupported)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_unreadable) == 0
    error_message = "Secrets: these files can't be read as dotenv, YAML or JSON: ${join(", ", local.rule_unreadable)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_unencrypted) == 0
    error_message = "Secrets: a rule in .sops.yaml covers these files, but they are not encrypted: ${join(", ", local.rule_unencrypted)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_no_rule) == 0
    error_message = "Secrets: these files are encrypted, but no rule in .sops.yaml covers them: ${join(", ", local.rule_no_rule)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_recipients) == 0
    error_message = "Secrets: the age recipients of these files differ from their rule in .sops.yaml (run sops updatekeys): ${join(", ", local.rule_recipients)}."
  }
  precondition {
    condition     = !var.enforce || length(local.rule_plain) == 0
    error_message = "Secrets: these values in encrypted files are plain text: ${join(", ", local.rule_plain)}."
  }
}

output "inventory" {
  description = "One entry per key that holds a secret: `{ key, location, changed, update }`, the input of the secrets module. `location` is the file, `update` the command that edits it."
  value       = local.inventory
}
