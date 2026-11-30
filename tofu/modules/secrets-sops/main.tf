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
#
# .sops.yaml and the SOPS files are written by people and by SOPS versions
# this module has not seen, so every read sits in try(): a file of an
# unexpected shape fails a rule with its name, not the plan with a type error.

locals {
  # ── .sops.yaml ─────────────────────────────────────────────────────────────

  raw_rules     = try(var.config.creation_rules, null)
  rules_is_list = local.raw_rules != null && can(length(local.raw_rules)) && !can(keys(local.raw_rules)) && !can(tostring(local.raw_rules))

  # `age` is a comma-separated string (or a list). With key groups SOPS
  # ignores a rule's own `age`, so the groups' recipients are the rule's,
  # also when the groups hold no age recipient at all.
  # An empty path_regex is no path_regex, as in SOPS.
  rules_read = [
    for r in try([for r in local.raw_rules : r if local.rules_is_list], []) : {
      is_map     = can(keys(r))
      regex_text = try(r.path_regex, null) == null || can(tostring(r.path_regex))
      path_regex = try(tostring(r.path_regex), null) == "" ? null : try(tostring(r.path_regex), null)
      age        = try(join(",", r.age), tostring(r.age), null)
      has_groups = length(try(r.key_groups[*], [])) > 0
      groups     = flatten([for g in try(r.key_groups[*], []) : [for a in try(g.age[*], []) : try(tostring(a), "")]])
    }
  ]
  rules = [
    for r in local.rules_read : {
      shape_ok   = r.is_map && r.regex_text
      path_regex = r.path_regex
      # RE2, as in SOPS. An expression that is none matches nothing here and
      # is reported.
      regex_ok = r.path_regex == null || can(regexall(r.path_regex == null ? "" : r.path_regex, ""))
      recipients = sort(distinct(compact(
        r.has_groups ? r.groups : [for s in split(",", r.age == null ? "" : r.age) : trimspace(s)]
      )))
    }
  ]
  rule_config = concat(
    local.raw_rules != null && !local.rules_is_list ? ["creation_rules must be a list"] : [],
    [for i, r in local.rules : "creation_rules[${i}] must be a map, with a text as path_regex" if !r.shape_ok],
    [for r in local.rules : "path_regex is not a regular expression (RE2): ${r.path_regex}" if !r.regex_ok],
  )

  # A rule without path_regex matches every file. It still decides the
  # recipients of an encrypted file, but it does not say "this file must be
  # encrypted", or every file in the repository would have to be. .sops.yaml
  # itself is never one, whatever a rule says.
  matches = {
    for p in distinct(concat(var.paths, var.marked)) : p => [
      for r in local.rules :
      r.path_regex == null ? true : try(length(regexall(r.path_regex, p)) > 0, false)
    ]
  }
  must_encrypt = [
    for p in var.paths : p
    if p != ".sops.yaml" && anytrue([for i, r in local.rules : r.path_regex != null && local.matches[p][i]])
  ]

  candidates = sort(distinct(concat(local.must_encrypt, var.marked)))

  format = {
    for p in local.candidates : p => (
      length(regexall("\\.env$", p)) > 0 ? "dotenv" :
      length(regexall("\\.(ya?ml|json)$", p)) > 0 ? "yaml" : "other"
    )
  }
  content = { for p in local.candidates : p => try(var.contents[p], null) }

  # What SOPS writes into a file when it encrypts only some values on purpose.
  settings = [
    "encrypted_regex", "unencrypted_regex", "encrypted_suffix", "unencrypted_suffix",
    "encrypted_comment_regex", "unencrypted_comment_regex",
  ]

  # ── dotenv ─────────────────────────────────────────────────────────────────

  # As SOPS reads it: the key is everything before the first `=` of a line
  # that is no comment (so `export NAME` is a key). Windows line ends are cut.
  dotenv = {
    for p in local.candidates : p => {
      for kv in regexall("(?m)^([^#=\\r\\n][^=\\r\\n]*)=([^\\r\\n]*)\\r?$", local.content[p]) : kv[0] => kv[1]...
    }
    if local.format[p] == "dotenv" && local.content[p] != null
  }
  docs_dotenv = {
    for p, d in local.dotenv : p => {
      readable  = true
      encrypted = contains(keys(d), "sops_mac")
      settings  = { for s in local.settings : s => try(d["sops_${s}"][0], null) }
      recipients = sort(distinct([
        for k, v in d : v[0]
        if length(regexall("^sops_(key_groups__list_[0-9]+__map_)?age__list_[0-9]+__map_recipient$", k)) > 0
      ]))
      # A key twice is two values; each is checked.
      values = { for k, vs in d : k => [for v in vs : jsonencode(v)] if !startswith(k, "sops_") }
    }
  }

  # ── YAML and JSON ──────────────────────────────────────────────────────────

  yaml_docs = {
    for p in local.candidates : p => try(yamldecode(local.content[p]), null)
    if local.format[p] == "yaml" && local.content[p] != null
  }
  docs_yaml = {
    for p, doc in local.yaml_docs : p => {
      readable  = can(keys(doc))
      encrypted = try(doc.sops.mac, null) != null
      settings  = { for s in local.settings : s => try(tostring(doc.sops[s]), null) }
      # With key groups the recipients are in the groups, not under sops.age.
      recipients = sort(distinct(concat(
        [for a in try(doc.sops.age[*], []) : try(tostring(a.recipient), "?")],
        flatten([for g in try(doc.sops.key_groups[*], []) : [for a in try(g.age[*], []) : try(tostring(a.recipient), "?")]]),
      )))
      # A value JSON can't hold (.inf) is a number all the same.
      values = { for k in try(keys(doc), []) : k => [try(jsonencode(doc[k]), "0")] if k != "sops" }
    }
  }

  # ── Which keys hold secrets, and which values are plain ─────────────────────

  docs = merge(local.docs_dotenv, local.docs_yaml)

  # A value as JSON text: its strings, each with the colon that makes it a key.
  json_string = "\"((?:[^\"\\\\]|\\\\.)*)\"(:?)"

  parsed = {
    for p, d in local.docs : p => {
      encrypted  = d.encrypted
      recipients = d.recipients
      # Which values a comment marks can't be seen once the file is decoded,
      # so in such a file every key counts as a secret and no value as plain.
      by_comment = d.settings.encrypted_comment_regex != null || d.settings.unencrypted_comment_regex != null
      keys = {
        for k, texts in d.values : k => {
          # Is this key meant to be encrypted? SOPS takes the first of these
          # settings that the file has; without any, all keys but those with
          # the suffix _unencrypted.
          meant = (
            d.settings.encrypted_regex != null ? try(length(regexall(d.settings.encrypted_regex, k)) > 0, true) :
            d.settings.unencrypted_regex != null ? try(length(regexall(d.settings.unencrypted_regex, k)) == 0, true) :
            d.settings.encrypted_suffix != null ? try(endswith(k, d.settings.encrypted_suffix), true) :
            !endswith(k, d.settings.unencrypted_suffix == null ? "_unencrypted" : d.settings.unencrypted_suffix)
          )
          has_encrypted = anytrue(flatten([for t in texts : [for s in regexall(local.json_string, t) : s[1] == "" && startswith(s[0], "ENC[")]]))
          # A plain value: a string that is not ENC[...] (SOPS leaves an empty
          # one as it is), a number or a boolean, at any depth. Below a key
          # that is meant to be encrypted a nested key can still be exempt,
          # by unencrypted_regex or, where the suffix is what decides, by the
          # suffix; such a structure is not looked into. The suffix is
          # looked for as JSON writes it.
          plain = anytrue([
            for t in texts : (
              (startswith(t, "{") || startswith(t, "[")) && d.settings.encrypted_regex == null && (
                d.settings.unencrypted_regex != null || (
                  d.settings.encrypted_suffix == null &&
                  strcontains(t, "${trimsuffix(trimprefix(jsonencode(d.settings.unencrypted_suffix == null ? "_unencrypted" : d.settings.unencrypted_suffix), "\""), "\"")}\":")
                )
              ) ? false :
              anytrue([for s in regexall(local.json_string, t) : s[1] == "" && s[0] != "" && !startswith(s[0], "ENC[")]) ||
              length(regexall("[0-9]|true|false", replace(t, "/\"(?:[^\"\\\\]|\\\\.)*\"/", ""))) > 0
            )
          ])
        }
      }
    }
    if d.readable
  }
  encrypted = [for p in local.candidates : p if try(local.parsed[p].encrypted, false)]

  # The keys that hold secrets: those meant to be encrypted, and those with an
  # encrypted value further down. The others are plain on purpose and no
  # credential.
  secret_keys = {
    for p in local.encrypted : p => sort([
      for k, v in local.parsed[p].keys : k if local.parsed[p].by_comment || v.meant || v.has_encrypted
    ])
  }

  # SOPS takes the first rule that matches.
  first_rule = {
    for p in local.encrypted : p => try([for i, r in local.rules : r if local.matches[p][i]][0], null)
  }

  # ── Rules ──────────────────────────────────────────────────────────────────

  rule_unsupported = [for p in local.candidates : p if local.format[p] == "other"]
  rule_unreadable = [
    for p in local.candidates : p
    if local.format[p] != "other" && !contains(keys(local.parsed), p)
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
    for p in local.encrypted : [
      for k, v in local.parsed[p].keys : "${p}: ${k}" if v.meant && v.plain
    ] if !local.parsed[p].by_comment
  ])

  # ── Outputs ────────────────────────────────────────────────────────────────

  files = {
    for p in local.encrypted : p => {
      format     = local.format[p]
      keys       = local.secret_keys[p]
      plain      = sort(setsubtract(keys(local.parsed[p].keys), local.secret_keys[p]))
      recipients = local.parsed[p].recipients
    }
  }
  inventory = flatten([
    for p in local.encrypted : [
      for k in local.secret_keys[p] : {
        key      = k
        location = p
        changed  = try(var.changed[p][k], null)
        update   = "sops edit ${p}"
      }
    ]
  ])
}
