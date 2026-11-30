# Reads SOPS files without decrypting them: SOPS encrypts values only, so key
# names and recipients are plain text. The result is an inventory (which key
# is stored where) for the `secrets` module, plus the rules that only make
# sense for SOPS (encrypted, covered by a rule, recipients).
#
# The module reads no file itself. It names the files it needs in the output
# `candidates`, which depends on `config`, `paths` and `marked` only, and
# takes their content in `contents`; so a root can feed one from the other,
# and tests can pass contents inline.
#
# Formats: dotenv (*.env) and YAML or JSON (*.yaml, *.yml, *.json). Keys are
# the top-level keys; a nested structure counts as one key. Recipients are
# compared for age only.

locals {
  # ── .sops.yaml ─────────────────────────────────────────────────────────────

  # `age` is a comma-separated string (or a list); key groups list theirs.
  rules = [
    for r in try(var.config.creation_rules, []) : {
      path_regex = tostring(try(r.path_regex, null))
      recipients = sort(distinct(compact(concat(
        [for s in split(",", try(join(",", r.age), tostring(r.age), "")) : trimspace(s)],
        flatten([for g in try(r.key_groups, []) : [for a in try(g.age, []) : tostring(a)]]),
      ))))
    }
  ]

  # A rule without path_regex matches every file. It still decides the
  # recipients of an encrypted file, but it does not say "this file must be
  # encrypted", or every file in the repository would have to be.
  must_encrypt = [
    for p in var.paths : p
    if anytrue([for r in local.rules : r.path_regex != null && length(regexall(r.path_regex == null ? "$^" : r.path_regex, p)) > 0])
  ]

  candidates = sort(distinct(concat(local.must_encrypt, var.marked)))

  format = {
    for p in local.candidates : p => (
      length(regexall("\\.env$", p)) > 0 ? "dotenv" :
      length(regexall("\\.(ya?ml|json)$", p)) > 0 ? "yaml" : "other"
    )
  }
  content = { for p in local.candidates : p => try(var.contents[p], null) }

  # ── dotenv ─────────────────────────────────────────────────────────────────

  dotenv_pairs = {
    for p in local.candidates : p => regexall("(?m)^([A-Za-z_][A-Za-z0-9_.-]*)=(.*)$", local.content[p])
    if local.format[p] == "dotenv" && local.content[p] != null
  }
  dotenv = {
    for p, pairs in local.dotenv_pairs : p => {
      meta   = { for kv in pairs : kv[0] => kv[1]... if startswith(kv[0], "sops_") }
      values = { for kv in pairs : kv[0] => kv[1]... if !startswith(kv[0], "sops_") }
    }
  }
  parsed_dotenv = {
    for p, d in local.dotenv : p => {
      encrypted  = contains(keys(d.meta), "sops_mac")
      keys       = sort(keys(d.values))
      recipients = sort([for k, v in d.meta : v[0] if length(regexall("^sops_age__list_[0-9]+__map_recipient$", k)) > 0])
      partial    = anytrue([for k in keys(d.meta) : contains(local.partial_keys, trimprefix(k, "sops_"))])
      plain = sort([
        for k, v in d.values : k
        if !startswith(v[0], "ENC[") && !endswith(k, try(d.meta["sops_unencrypted_suffix"][0], "_unencrypted"))
      ])
    }
  }

  # ── YAML and JSON ──────────────────────────────────────────────────────────

  yaml_docs = {
    for p in local.candidates : p => try(yamldecode(local.content[p]), null)
    if local.format[p] == "yaml" && local.content[p] != null
  }
  parsed_yaml = {
    for p, doc in local.yaml_docs : p => {
      encrypted  = try(doc.sops.mac, null) != null
      keys       = sort([for k in try(keys(doc), []) : k if k != "sops"])
      recipients = sort([for a in try(doc.sops.age, []) : tostring(a.recipient)])
      partial    = anytrue([for k in local.partial_keys : try(doc.sops[k], null) != null])
      plain = sort([
        for k in try(keys(doc), []) : k
        if k != "sops" && !endswith(k, try(tostring(doc.sops.unencrypted_suffix), "_unencrypted")) && !try(startswith(tostring(doc[k]), "ENC["), true)
      ])
    }
  }

  # With one of these SOPS encrypts only some values on purpose, so a plain
  # value is not a mistake.
  partial_keys = ["encrypted_regex", "encrypted_suffix", "unencrypted_regex"]

  parsed    = merge(local.parsed_dotenv, local.parsed_yaml)
  encrypted = [for p in local.candidates : p if try(local.parsed[p].encrypted, false)]

  # SOPS takes the first rule that matches.
  first_rule = {
    for p in local.encrypted : p => try([
      for r in local.rules : r
      if r.path_regex == null || length(regexall(r.path_regex == null ? "$^" : r.path_regex, p)) > 0
    ][0], null)
  }

  # ── Rules ──────────────────────────────────────────────────────────────────

  rule_unsupported = [for p in local.candidates : p if local.format[p] == "other"]
  rule_unreadable = [
    for p in local.candidates : p
    if local.format[p] != "other" && (local.content[p] == null || (local.format[p] == "yaml" && !can(keys(local.yaml_docs[p]))))
  ]
  rule_unencrypted = [
    for p in local.must_encrypt : p
    if local.format[p] != "other" && !contains(local.rule_unreadable, p) && !contains(local.encrypted, p)
  ]
  rule_no_rule = [for p in local.encrypted : p if local.first_rule[p] == null]
  rule_recipients = [
    for p in local.encrypted : p
    if length(try(local.first_rule[p].recipients, [])) > 0 && local.parsed[p].recipients != try(local.first_rule[p].recipients, [])
  ]
  rule_plain = flatten([
    for p in local.encrypted : [for k in local.parsed[p].plain : "${p}: ${k}"] if !local.parsed[p].partial
  ])

  # ── Outputs ────────────────────────────────────────────────────────────────

  files = {
    for p in local.encrypted : p => {
      format     = local.format[p]
      keys       = local.parsed[p].keys
      recipients = local.parsed[p].recipients
    }
  }
  inventory = flatten([
    for p in local.encrypted : [
      for k in local.parsed[p].keys : {
        key      = k
        location = p
        changed  = try(var.changed[p][k], null)
        update   = "sops edit ${p}"
      }
    ]
  ])
}
