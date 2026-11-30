# Normalises a register of credentials (schema version 1) and checks it
# against an inventory of what the store holds.
#
# The register says what can't be derived: who issued a credential, on which
# account, what it is called there, what it may do and when it expires. Where
# a key is stored and when its value last changed come from the inventory, so
# the module knows nothing about SOPS or any other store. Credentials that
# OpenTofu makes itself are described by the root that makes them (var.also)
# and join the same output.
#
# Built like the catalog module: lists first, collisions found on the lists,
# rules reported by the preconditions in outputs.tf. Conversions sit outside
# try(), so a value of the wrong type fails loudly; a null where a value is
# required becomes "<null>" and the rule that owns it reports it.
#
# yamldecode() turns an unquoted date (2027-06-01) into a timestamp
# ("2027-06-01T00:00:00Z"); dates are cut back to YYYY-MM-DD, so quoted and
# unquoted dates both work, also where a label or a scope happens to be one.
# An unquoted number or boolean is not a string and is reported: 007 would
# silently become 7.

locals {
  raw             = var.register
  raw_issuers     = try(local.raw.issuers, null)
  raw_credentials = try(local.raw.credentials, null)
  null_s          = "<null>"

  # ── Structure ──────────────────────────────────────────────────────────────

  allowed_keys = {
    register   = ["schema", "people", "issuers", "credentials"]
    issuer     = ["url", "renew", "expires", "accounts"]
    account    = ["kind", "person"]
    credential = ["keys", "issuer", "account", "label", "scope", "expires", "checked", "renew"]
    also       = ["issuer", "expires", "account", "label", "scope", "location", "renew", "automatic"]
  }
  required_keys = {
    register   = ["schema", "issuers", "credentials"]
    account    = ["kind"]
    credential = ["issuer"]
    also       = ["issuer", "expires"]
  }

  issuer_names     = can(keys(local.raw_issuers)) ? sort(keys(local.raw_issuers)) : []
  credential_names = can(keys(local.raw_credentials)) ? sort(keys(local.raw_credentials)) : []
  also_names       = can(keys(var.also)) ? sort(keys(var.also)) : []
  account_names = {
    for i in local.issuer_names : i =>
    can(keys(local.raw_issuers[i].accounts)) ? sort(keys(local.raw_issuers[i].accounts)) : []
  }

  rule_schema_version = try(local.raw.schema, null) == 1
  rule_not_maps = concat(
    [for k in ["issuers", "credentials"] : k if try(local.raw[k], null) != null && !can(keys(local.raw[k]))],
    [for i in local.issuer_names : "issuers.${i}" if try(local.raw_issuers[i], null) != null && !can(keys(local.raw_issuers[i]))],
    [
      for i in local.issuer_names : "issuers.${i}.accounts"
      if try(local.raw_issuers[i].accounts, null) != null && !can(keys(local.raw_issuers[i].accounts))
    ],
    [for c in local.credential_names : "credentials.${c}" if !can(keys(local.raw_credentials[c]))],
    can(keys(var.also)) ? [] : ["also"],
    [for a in local.also_names : "also.${a}" if !can(keys(var.also[a]))],
  )
  # `accounts: {}` would read as "this issuer has no accounts" and switch off
  # what an issuer with accounts asks of its credentials.
  rule_empty_accounts = [
    for i in local.issuer_names : "issuers.${i}.accounts"
    if try(local.raw_issuers[i].accounts, null) != null && can(keys(local.raw_issuers[i].accounts)) && length(local.account_names[i]) == 0
  ]

  objects = concat(
    [{ path = "register", kind = "register", value = local.raw }],
    [for i in local.issuer_names : { path = "issuers.${i}", kind = "issuer", value = local.raw_issuers[i] }],
    flatten([
      for i in local.issuer_names : [
        for a in local.account_names[i] :
        { path = "issuers.${i}.accounts.${a}", kind = "account", value = local.raw_issuers[i].accounts[a] }
      ]
    ]),
    [for c in local.credential_names : { path = "credentials.${c}", kind = "credential", value = local.raw_credentials[c] }],
    [for a in local.also_names : { path = "also.${a}", kind = "also", value = var.also[a] }],
  )
  rule_unknown_keys = flatten([
    for o in local.objects : [
      for k in try(keys(o.value), []) : "${o.path}.${k}" if !contains(local.allowed_keys[o.kind], k)
    ]
  ])
  rule_missing_keys = flatten([
    for o in local.objects : [
      for k in lookup(local.required_keys, o.kind, []) : "${o.path}.${k}" if try(o.value[k], null) == null
    ]
  ])

  # ── People, issuers, accounts ──────────────────────────────────────────────

  people         = [for p in try(local.raw.people[*], []) : p == null ? local.null_s : try(tostring(p), local.null_s)]
  people_is_list = try(local.raw.people, null) == null || (can(length(local.raw.people)) && !can(keys(local.raw.people)) && !can(tostring(local.raw.people)))

  # Names and one-line texts. A name with a line break or a tab would break
  # every table and the calendar; a number or a boolean was meant as text and
  # has already lost its form (007 is 7). renew may have several lines.
  texts = concat(
    [for i, p in try(local.raw.people[*], []) : { path = "people[${i}]", value = p, lines = false }],
    [for i in local.issuer_names : { path = "issuers: ${jsonencode(i)}", value = i, lines = false }],
    flatten([for i in local.issuer_names : [
      for a in local.account_names[i] : { path = "issuers.${i}.accounts: ${jsonencode(a)}", value = a, lines = false }
    ]]),
    [for c in local.credential_names : { path = "credentials: ${jsonencode(c)}", value = c, lines = false }],
    [for a in local.also_names : { path = "also: ${jsonencode(a)}", value = a, lines = false }],
    flatten([for i in local.issuer_names : [
      for k in ["url", "renew"] : { path = "issuers.${i}.${k}", value = local.raw_issuers[i][k], lines = k == "renew" }
      if try(local.raw_issuers[i][k], null) != null
    ]]),
    flatten([for c in local.credential_names : [
      for k in ["account", "label", "scope", "renew"] : { path = "credentials.${c}.${k}", value = local.raw_credentials[c][k], lines = k == "renew" }
      if try(local.raw_credentials[c][k], null) != null
    ]]),
    flatten([for a in local.also_names : [
      for k in ["issuer", "expires", "account", "label", "scope", "location", "renew"] : { path = "also.${a}.${k}", value = var.also[a][k], lines = k == "renew" }
      if try(var.also[a][k], null) != null
    ]]),
  )
  rule_bad_texts = concat(
    local.people_is_list ? [] : ["people (a list)"],
    [
      for t in local.texts : t.path
      if !startswith(try(jsonencode(t.value), "0"), "\"") || try(trimspace(t.value) == "" || (!t.lines && length(regexall("[\\t\\r\\n]", trimspace(t.value))) > 0), true)
    ],
  )
  rule_repeated_people = [for p in distinct(local.people) : p if length([for q in local.people : q if q == p]) > 1]

  accounts = flatten([
    for i in local.issuer_names : [
      for a in local.account_names[i] : {
        issuer = i
        name   = a
        kind   = tostring(try(local.raw_issuers[i].accounts[a].kind, null))
        person = tostring(try(local.raw_issuers[i].accounts[a].person, null))
      }
    ]
  ])

  issuers = {
    for i in local.issuer_names : i => {
      url      = tostring(try(local.raw_issuers[i].url, null))
      renew    = tostring(try(local.raw_issuers[i].renew, null))
      expires  = try(regex(local.timestamp, tostring(try(local.raw_issuers[i].expires, null)))[0], tostring(try(local.raw_issuers[i].expires, null)))
      accounts = { for a in local.accounts : a.name => { kind = a.kind, person = a.person } if a.issuer == i }
    }
  }

  # A missing kind is reported by rule_missing_keys.
  rule_bad_kinds = [
    for a in local.accounts : "issuers.${a.issuer}.accounts.${a.name}.kind: ${a.kind}"
    if a.kind != null && !contains(["user", "service"], a.kind == null ? "" : a.kind)
  ]
  rule_persons = concat(
    [
      for a in local.accounts : "${a.issuer}/${a.name} is a user account and needs a person"
      if a.kind == "user" && a.person == null
    ],
    [
      for a in local.accounts : "${a.issuer}/${a.name} names ${a.person == null ? "" : a.person}, who is not in people"
      if a.kind == "user" && a.person != null && !contains(local.people, a.person == null ? "" : a.person)
    ],
    [
      for a in local.accounts : "${a.issuer}/${a.name} is a service account and must not name a person"
      if a.kind == "service" && a.person != null
    ],
  )
  rule_issuer_expires = [
    for i in local.issuer_names : "issuers.${i}.expires: ${local.issuers[i].expires == null ? "" : local.issuers[i].expires}"
    if local.issuers[i].expires != null && local.issuers[i].expires != "never"
  ]

  # {name} is the credential's name, {keys} its keys. {account} and {label}
  # only where the issuer has accounts: a credential of an issuer without
  # accounts has neither.
  placeholders = { for i in local.issuer_names : i => length(local.account_names[i]) > 0 ? ["account", "label", "name", "keys"] : ["name", "keys"] }
  # A placeholder is a lower-case word in braces; any other brace is text
  # (a shell command, a template of another tool).
  placeholder = "\\{([a-z]+)\\}"
  rule_placeholders = concat(
    flatten([
      for i in local.issuer_names : [
        for ph in distinct(flatten(regexall(local.placeholder, local.issuers[i].renew == null ? "" : local.issuers[i].renew))) :
        "issuers.${i}.renew: {${ph}}" if !contains(local.placeholders[i], ph)
      ]
    ]),
    flatten([
      for c in local.credentials_list : [
        for ph in distinct(flatten(regexall(local.placeholder, c.renew_own == null ? "" : c.renew_own))) :
        "credentials.${c.name}.renew: {${ph}}" if !contains(try(local.placeholders[c.issuer], ["name", "keys"]), ph)
      ]
    ]),
  )

  # ── Credentials ────────────────────────────────────────────────────────────

  credentials_raw = [
    for c in local.credential_names : {
      name       = c
      keys_given = try(local.raw_credentials[c].keys, null) != null
      keys_list_ok = try(local.raw_credentials[c].keys, null) == null || (
        can(length(local.raw_credentials[c].keys)) && !can(keys(local.raw_credentials[c].keys)) && !can(tostring(local.raw_credentials[c].keys))
      )
      keys_list = [for k in try(local.raw_credentials[c].keys[*], []) : k == null ? local.null_s : try(tostring(k), local.null_s)]
      issuer    = tostring(try(local.raw_credentials[c].issuer, null))
      account   = tostring(try(local.raw_credentials[c].account, null))
      label     = tostring(try(local.raw_credentials[c].label, null))
      scope     = tostring(try(local.raw_credentials[c].scope, null))
      expires   = tostring(try(local.raw_credentials[c].expires, null))
      checked   = tostring(try(local.raw_credentials[c].checked, null))
      renew     = tostring(try(local.raw_credentials[c].renew, null))
    }
  ]

  timestamp = "^([0-9]{4}-[0-9]{2}-[0-9]{2})T00:00:00Z$"
  date      = "^[0-9]{4}-[0-9]{2}-[0-9]{2}$"

  credentials_list = [
    for c in local.credentials_raw : {
      name    = c.name
      keys    = c.keys_given ? c.keys_list : tolist([c.name])
      keys_ok = c.keys_list_ok
      issuer  = c.issuer == null ? local.null_s : c.issuer
      account = c.account
      label   = c.label == null ? null : try(regex(local.timestamp, c.label)[0], trimspace(c.label))
      scope   = c.scope == null ? null : try(regex(local.timestamp, c.scope)[0], trimspace(c.scope))
      # Its own way to renew, instead of the issuer's.
      renew_own = c.renew
      # null when not given; "" when given empty, so the date rule reports it.
      expires_own    = c.expires == null ? null : try(regex(local.timestamp, c.expires)[0], c.expires)
      checked        = c.checked == null ? null : try(regex(local.timestamp, c.checked)[0], c.checked)
      issuer_known   = contains(local.issuer_names, c.issuer == null ? local.null_s : c.issuer)
      has_accounts   = length(try(local.account_names[c.issuer], [])) > 0
      issuer_expires = try(local.issuers[c.issuer].expires, null)
    }
  ]

  rule_unknown_issuers = concat(
    [for c in local.credentials_list : "${c.name}: ${c.issuer}" if !c.issuer_known && c.issuer != local.null_s],
    [for a in local.also_list : "${a.name}: ${a.issuer}" if !contains(local.issuer_names, a.issuer) && a.issuer != local.null_s],
  )
  rule_unknown_accounts = [
    for c in local.credentials_list : "${c.name}: ${c.issuer}/${c.account == null ? "" : c.account}"
    if c.has_accounts && c.account != null && !contains(try(local.account_names[c.issuer], []), c.account == null ? "" : c.account)
  ]

  # The two forms: an issuer with accounts, or one without.
  rule_incomplete = [
    for c in local.credentials_list :
    "${c.name} (${join(", ", [for k in ["account", "label", "scope", "checked"] : k if c[k] == null || c[k] == ""])})"
    if c.has_accounts && length([for k in ["account", "label", "scope", "checked"] : k if c[k] == null || c[k] == ""]) > 0
  ]
  rule_no_accounts = [
    for c in local.credentials_list :
    "${c.name} (${join(", ", [for k in ["account", "label", "checked"] : k if c[k] != null])})"
    if c.issuer_known && !c.has_accounts && length([for k in ["account", "label", "checked"] : k if c[k] != null]) > 0
  ]

  # Across the register and the credentials kept elsewhere: the account and
  # the label are what a credential is found by at the issuer.
  labelled = concat(
    [for c in local.credentials_list : { name = c.name, issuer = c.issuer, account = c.account, label = c.label }],
    [for a in local.also_list : { name = a.name, issuer = a.issuer, account = a.account, label = a.label }],
  )
  labels = {
    for c in local.labelled : "${c.issuer}/${c.account == null ? "" : c.account}: ${c.label == null ? "" : c.label}" => c.name...
    if c.account != null && c.label != null
  }
  rule_duplicate_labels = [for k, names in local.labels : "${k} (${join(", ", names)})" if length(names) > 1]

  rule_expires = concat(
    [
      for c in local.credentials_list : "${c.name} has none, and neither has issuer ${c.issuer}"
      if c.issuer_known && c.expires_own == null && c.issuer_expires == null
    ],
    [
      for c in local.credentials_list : "${c.name} has one, and so has issuer ${c.issuer}"
      if c.expires_own != null && c.issuer_expires != null
    ],
  )
  rule_bad_dates = concat(
    [
      for c in local.credentials_list : "credentials.${c.name}.expires: ${c.expires_own == null ? "" : c.expires_own}"
      if c.expires_own != null && c.expires_own != "never" && !(
        length(regexall(local.date, c.expires_own == null ? "" : c.expires_own)) > 0 &&
        can(timeadd("${c.expires_own == null ? "" : c.expires_own}T00:00:00Z", "0s"))
      )
    ],
    [
      for c in local.credentials_list : "credentials.${c.name}.checked: ${c.checked == null ? "" : c.checked}"
      if c.checked != null && c.checked != "" && !(
        length(regexall(local.date, c.checked == null ? "" : c.checked)) > 0 &&
        can(timeadd("${c.checked == null ? "" : c.checked}T00:00:00Z", "0s"))
      )
    ],
    [
      for a in local.also_list : "also.${a.name}.expires: ${a.expires}"
      if a.expires != "" && a.expires != "never" && !(length(regexall(local.date, a.expires)) > 0 && can(timeadd("${a.expires}T00:00:00Z", "0s")))
    ],
  )

  rule_bad_keys = [
    for c in local.credentials_list : c.name
    if !c.keys_ok || length(c.keys) == 0 || length(distinct(c.keys)) != length(c.keys) || contains(c.keys, local.null_s) ||
    anytrue([for k in c.keys : trimspace(k) == "" || length(regexall("[\\t\\r\\n]", k)) > 0])
  ]
  key_owners = {
    for pair in flatten([for c in local.credentials_list : [for k in distinct(c.keys) : { key = k, name = c.name }]]) :
    pair.key => pair.name...
  }
  rule_shared_keys = [for k, names in local.key_owners : "${k} (${join(", ", names)})" if length(names) > 1]

  rule_unused = concat(
    [for i in local.issuer_names : "issuer ${i}" if !contains([for c in local.labelled : c.issuer], i)],
    [
      for a in local.accounts : "account ${a.issuer}/${a.name}"
      if length([for c in local.labelled : c if c.issuer == a.issuer && c.account == a.name]) == 0
    ],
  )

  # ── Credentials kept elsewhere ─────────────────────────────────────────────

  # What OpenTofu makes and rotates is in no store, so it has no key and no
  # entry in the register; the root that makes it describes it (var.also). A
  # timestamp is cut back to its date.
  also_raw = [
    for name in local.also_names : {
      name      = name
      issuer    = try(tostring(var.also[name].issuer), null)
      account   = try(tostring(var.also[name].account), null)
      label     = try(tostring(var.also[name].label), null)
      scope     = try(tostring(var.also[name].scope), null)
      expires   = try(tostring(var.also[name].expires), null)
      location  = try(tostring(var.also[name].location), null)
      renew     = try(tostring(var.also[name].renew), null)
      automatic = try(var.also[name].automatic, null)
    }
  ]
  also_list = [
    for a in local.also_raw : {
      name    = a.name
      issuer  = a.issuer == null ? local.null_s : a.issuer
      account = a.account
      label   = a.label
      scope   = a.scope
      # A timestamp (what time_rotating gives) is cut back to its date.
      expires  = a.expires == null ? "" : can(formatdate("YYYY", a.expires)) ? substr(a.expires, 0, 10) : a.expires
      location = a.location
      renew    = a.renew
      # Renewed without anybody doing it by hand: `due` leaves it out until
      # it is overdue.
      automatic = try(tobool(a.automatic), false) == true
    }
  ]
  rule_also = concat(
    # `show` finds a credential by its name or by one of its keys.
    [
      for a in local.also_list : "${a.name} has the name of a credential or a key in the register"
      if contains(local.credential_names, a.name) || contains(keys(local.key_owners), a.name)
    ],
    [
      for a in local.also_raw : "${a.name}.automatic is true or false"
      if a.automatic != null && !contains(["true", "false"], jsonencode(a.automatic))
    ],
  )

  # ── Register against inventory ─────────────────────────────────────────────

  stored = { for e in var.inventory : e.key => e... }

  rule_many_locations = [
    for k, entries in local.stored : "${k} (${join(", ", sort(distinct([for e in entries : e.location])))})"
    if length(distinct([for e in entries : e.location])) > 1
  ]
  rule_not_stored = flatten([
    for c in local.credentials_list : [
      for k in distinct(c.keys) : "${c.name}: ${k}" if !contains(keys(local.stored), k) && k != local.null_s && k != ""
    ]
  ])
  rule_not_registered = [
    for k, entries in local.stored : "${k} (${entries[0].location})" if !contains(keys(local.key_owners), k)
  ]

  # The date the newest of a credential's values last changed.
  changed = {
    for c in local.credentials_list : c.name => try(reverse(sort(compact(flatten([
      for k in c.keys : [for e in try(local.stored[k], []) : e.changed]
    ]))))[0], null)
  }
  rule_stale = [
    for c in local.credentials_list : "${c.name} (changed ${local.changed[c.name]}, checked ${c.checked})"
    if try(timecmp("${c.checked}T00:00:00Z", "${local.changed[c.name]}T00:00:00Z") < 0, false)
  ]

  # ── Output ─────────────────────────────────────────────────────────────────

  # While rules are not enforced, a placeholder without a value shows as a
  # gap (<label?>) instead of vanishing.
  credentials = merge(local.credentials_also, local.credentials_register)

  credentials_also = {
    for a in local.also_list : a.name => {
      issuer    = a.issuer
      account   = a.account
      kind      = try(local.issuers[a.issuer].accounts[a.account].kind, null)
      person    = try(local.issuers[a.issuer].accounts[a.account].person, null)
      label     = a.label
      scope     = a.scope
      expires   = a.expires
      checked   = null
      keys      = []
      url       = try(local.issuers[a.issuer].url, null)
      renew     = a.renew
      stored    = [for l in a.location[*] : { key = a.name, location = l, changed = null, update = null }]
      changed   = null
      automatic = a.automatic
    }
  }

  credentials_register = {
    for c in local.credentials_list : c.name => {
      issuer  = c.issuer
      account = c.account
      kind    = try(local.issuers[c.issuer].accounts[c.account].kind, null)
      person  = try(local.issuers[c.issuer].accounts[c.account].person, null)
      label   = c.label
      scope   = c.scope
      expires = c.expires_own != null ? c.expires_own : c.issuer_expires
      checked = c.checked
      keys    = c.keys
      url     = try(local.issuers[c.issuer].url, null)
      renew = try(replace(replace(replace(replace(c.renew_own != null ? c.renew_own : local.issuers[c.issuer].renew,
        "{account}", c.account == null ? "<account?>" : c.account),
        "{label}", c.label == null ? "<label?>" : c.label),
        "{name}", c.name),
      "{keys}", join(", ", c.keys)), null)
      stored = flatten([
        for k in c.keys : [
          for e in try(local.stored[k], []) : { key = k, location = e.location, changed = e.changed, update = e.update }
        ]
      ])
      changed   = local.changed[c.name]
      automatic = false
    }
  }
}
