# One list of every DNS record: what the catalog derives (service names,
# routed devices, challenge names) and what the records file states
# (everything else), public and internal.
#
# Built as in the catalog module: lists first, rules on the lists, maps only
# by grouping, so a duplicate never lets one entry silently win. Conversions
# sit outside try(), so a value of the wrong type fails loudly. A null where a
# value is required becomes "<null>" inside the rules.

locals {
  raw    = var.records
  null_s = "<null>"

  raw_addresses = try(local.raw.addresses, null)
  raw_zones = {
    public   = try(local.raw.public, null)
    internal = try(local.raw.internal, null)
  }
  horizons = ["public", "internal"]

  # From the catalog. Internal names are written only where the catalog
  # switches DNS on (site.dns).
  site          = var.catalog.site
  services      = local.site.domains.services
  dns_on        = try(local.site.dns, null) != null
  challenges_on = length(var.catalog.acme_names) > 0

  # ── Structure ──────────────────────────────────────────────────────────────

  allowed_keys = {
    records         = ["schema", "addresses", "public", "internal"]
    address         = ["a", "aaaa"]
    public_zone     = ["mail", "records"]
    internal_zone   = ["records"]
    public_record   = ["to", "a", "aaaa", "cname", "txt", "mx", "caa", "other", "ttl", "note", "protect"]
    internal_record = ["to", "a", "aaaa", "cname", "ttl", "note"]
  }

  address_names = can(keys(local.raw_addresses)) ? sort(keys(local.raw_addresses)) : []
  zone_names = {
    for h in local.horizons : h => can(keys(local.raw_zones[h])) ? sort(keys(local.raw_zones[h])) : []
  }
  zone_list = flatten([
    for h in local.horizons : [for z in local.zone_names[h] : { horizon = h, zone = z, path = "${h}.${z}" }]
  ])
  record_list = flatten([
    for z in local.zone_list : [
      for n in(can(keys(local.raw_zones[z.horizon][z.zone].records)) ? sort(keys(local.raw_zones[z.horizon][z.zone].records)) : []) : {
        horizon = z.horizon
        zone    = z.zone
        name    = n
        path    = "${z.path}.records.${n}"
      }
    ]
  ])
  raw_records = { for r in local.record_list : r.path => local.raw_zones[r.horizon][r.zone].records[r.name] }

  rule_schema_version = try(local.raw.schema, null) == 1

  rule_not_maps = concat(
    [for k in ["addresses", "public", "internal"] : k if try(local.raw[k], null) != null && !can(keys(local.raw[k]))],
    [for n in local.address_names : "addresses.${n}" if !can(keys(local.raw_addresses[n]))],
    [for z in local.zone_list : z.path if local.raw_zones[z.horizon][z.zone] != null && !can(keys(local.raw_zones[z.horizon][z.zone]))],
    [for z in local.zone_list : "${z.path}.records" if try(local.raw_zones[z.horizon][z.zone].records, null) != null && !can(keys(local.raw_zones[z.horizon][z.zone].records))],
    [for r in local.record_list : r.path if local.raw_records[r.path] != null && !can(keys(local.raw_records[r.path]))],
  )

  objects = concat(
    [{ path = "records file", kind = "records", value = local.raw }],
    [for n in local.address_names : { path = "addresses.${n}", kind = "address", value = local.raw_addresses[n] }],
    [for z in local.zone_list : { path = z.path, kind = "${z.horizon}_zone", value = local.raw_zones[z.horizon][z.zone] }],
    [for r in local.record_list : { path = r.path, kind = "${r.horizon}_record", value = local.raw_records[r.path] }],
  )
  rule_unknown_keys = flatten([
    for o in local.objects : [
      for k in try(keys(o.value), []) : o.kind == "records" ? k : "${o.path}.${k}" if !contains(local.allowed_keys[o.kind], k)
    ]
  ])

  domain_regex = "^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$"
  # Relative to the zone: @ for the apex, labels that may start with an
  # underscore (_dmarc, selector1._domainkey), an optional leading wildcard,
  # or the wildcard alone.
  name_regex = "^(@|\\*|(\\*\\.)?[a-z0-9_]([a-z0-9_-]*[a-z0-9])?(\\.[a-z0-9_]([a-z0-9_-]*[a-z0-9])?)*)$"

  rule_bad_names = concat(
    [for z in local.zone_list : z.path if !can(regex(local.domain_regex, z.zone))],
    [for r in local.record_list : r.path if !can(regex(local.name_regex, r.name))],
  )

  rule_unsupported_mail = [
    for z in local.zone_list : "${z.path}.mail = ${try(tostring(local.raw_zones[z.horizon][z.zone].mail), local.null_s)}"
    if z.horizon == "public" && try(local.raw_zones[z.horizon][z.zone].mail, null) != null && try(local.raw_zones[z.horizon][z.zone].mail, null) != "none"
  ]

  rule_internal_without_dns = local.dns_on ? [] : [for z in local.zone_names.internal : "internal.${z}"]

  # The challenge names live in the public zone of the services domain and
  # point into the challenge zone; both have to be zones this file declares.
  rule_challenge_zones = !local.challenges_on ? [] : [
    for z in [local.services, try(local.site.acme.challenge_zone, null)] : "public.${z}"
    if z != null && !contains(local.zone_names.public, z)
  ]

  # ── Addresses ──────────────────────────────────────────────────────────────
  # An address has a name and, per family, either its value or `tofu`: then
  # the root supplies the value (var.addresses).

  families = ["a", "aaaa"]

  address_rows = flatten([
    for n in local.address_names : [
      for f in local.families : {
        name   = n
        family = f
        tofu   = try(local.raw_addresses[n][f] == "tofu", false)
        # From the file: a single address or a list of them.
        literal = try(local.raw_addresses[n][f] == "tofu", false) ? [] : try(
          [for x in tolist(local.raw_addresses[n][f]) : x == null ? local.null_s : tostring(x)],
          [tostring(local.raw_addresses[n][f])],
        )
      } if try(local.raw_addresses[n][f], null) != null
    ]
  ])

  # null: not known here (marked tofu, and no root to say).
  address_values = {
    for k, g in { for r in local.address_rows : "${r.name}/${r.family}" => r... } : k => (
      !g[0].tofu ? g[0].literal : (var.addresses == null ? null : try(var.addresses[g[0].name][g[0].family], null))
    )
  }
  address_families = { for n in local.address_names : n => [for r in local.address_rows : r.family if r.name == n] }

  addresses = {
    for n in local.address_names : n => {
      a    = contains(local.address_families[n], "a") ? local.address_values["${n}/a"] : null
      aaaa = contains(local.address_families[n], "aaaa") ? local.address_values["${n}/aaaa"] : null
      tofu = [for r in local.address_rows : r.family if r.name == n && r.tofu]
    }
  }

  rule_empty_addresses = [for n in local.address_names : n if can(keys(local.raw_addresses[n])) && length(local.address_families[n]) == 0]

  ipv4_regex = "^([0-9]{1,3}\\.){3}[0-9]{1,3}$"
  rule_bad_address_values = flatten([
    for r in local.address_rows : [
      for v in r.literal : "addresses.${r.name}.${r.family}: ${v}"
      if r.family == "a" ? (!can(regex(local.ipv4_regex, v)) || !can(cidrhost("${v}/32", 0))) : (!can(regex(":", v)) || !can(cidrhost("${v}/128", 0)))
    ]
  ])

  address_uses = [for r in local.record_list : { name = tostring(local.raw_records[r.path].to), by = r.path } if try(local.raw_records[r.path].to, null) != null]

  rule_undeclared_addresses = [for u in local.address_uses : "${u.by}: ${u.name}" if !contains(local.address_names, u.name)]
  rule_unused_addresses     = [for n in local.address_names : n if !contains([for u in local.address_uses : u.name], n)]

  # What the root gives must be what the file asks for, no more and no less.
  tofu_marked = [for r in local.address_rows : "${r.name}.${r.family}" if r.tofu]
  root_given = var.addresses == null ? [] : flatten([
    for n in sort(keys(var.addresses)) : [for f in local.families : "${n}.${f}" if var.addresses[n][f] != null]
  ])
  rule_root_addresses = var.addresses == null ? [] : concat(
    [for k in local.tofu_marked : "missing ${k}" if !contains(local.root_given, k)],
    [for k in local.root_given : "not marked tofu: ${k}" if !contains(local.tofu_marked, k)],
  )

  # ── Records from the file ──────────────────────────────────────────────────

  list_fields = ["a", "aaaa", "txt", "mx", "caa"]

  # A single value or a list of them.
  field_values = {
    for r in local.record_list : r.path => {
      for f in local.list_fields : f => try(local.raw_records[r.path][f], null) == null ? null : try(
        [for x in tolist(local.raw_records[r.path][f]) : x == null ? local.null_s : tostring(x)],
        [tostring(local.raw_records[r.path][f])],
      )
    }
  }

  other_types = {
    for r in local.record_list : r.path => can(keys(local.raw_records[r.path].other)) ? sort(keys(local.raw_records[r.path].other)) : []
  }

  ttl_keys = {
    for r in local.record_list : r.path => can(keys(local.raw_records[r.path].ttl)) ? sort(keys(local.raw_records[r.path].ttl)) : []
  }

  # A CNAME target without a dot is a name in the same zone; with one it is
  # a full name. Kept without the trailing dot.
  cname_rows = [
    for r in local.record_list : merge(r, {
      given    = tostring(local.raw_records[r.path].cname)
      relative = !can(regex("\\.", tostring(local.raw_records[r.path].cname)))
      target   = can(regex("\\.", tostring(local.raw_records[r.path].cname))) ? trimsuffix(tostring(local.raw_records[r.path].cname), ".") : "${tostring(local.raw_records[r.path].cname)}.${r.zone}"
    }) if try(local.raw_records[r.path].cname, null) != null
  ]

  file_sets = concat(
    flatten([
      for r in local.record_list : [
        for f in local.list_fields : {
          horizon = r.horizon, zone = r.zone, name = r.name, path = r.path, type = upper(f), ttl_key = f
          # A host in an MX is kept as a CNAME target is: the full name
          # without the final dot. "0 ." (no mail) keeps its dot.
          values = f != "mx" ? local.field_values[r.path][f] : [for v in local.field_values[r.path][f] : can(regex(" \\.$", v)) ? v : trimsuffix(v, ".")]
          to     = null, source = "records", detail = ""
        } if local.field_values[r.path][f] != null
      ]
    ]),
    [
      for c in local.cname_rows : {
        horizon = c.horizon, zone = c.zone, name = c.name, path = c.path, type = "CNAME", ttl_key = "cname"
        values  = [c.target], to = null, source = "records", detail = ""
      }
    ],
    flatten([
      for u in local.address_uses : [
        for r in local.record_list : [
          for f in lookup(local.address_families, u.name, []) : {
            horizon = r.horizon, zone = r.zone, name = r.name, path = r.path, type = upper(f), ttl_key = f
            values  = local.address_values["${u.name}/${f}"], to = u.name, source = "records", detail = "address ${u.name}"
          }
        ] if r.path == u.by
      ]
    ]),
    flatten([
      for r in local.record_list : [
        for t in local.other_types[r.path] : {
          horizon = r.horizon, zone = r.zone, name = r.name, path = r.path, type = t, ttl_key = lower(t)
          values  = try([for x in tolist(local.raw_records[r.path].other[t]) : x == null ? local.null_s : tostring(x)], [tostring(local.raw_records[r.path].other[t])])
          to      = null, source = "records", detail = ""
        }
      ]
    ]),
  )

  rule_empty_records = [
    for r in local.record_list : r.path
    if length([for s in local.file_sets : s if s.path == r.path]) == 0 && try(local.raw_records[r.path].to, null) == null
  ]

  rule_bad_record_values = flatten([
    for s in local.file_sets : [
      for v in s.values : "${s.path}.${s.ttl_key}: ${v}"
      if s.type == "A" ? (!can(regex(local.ipv4_regex, v)) || !can(cidrhost("${v}/32", 0))) : (!can(regex(":", v)) || !can(cidrhost("${v}/128", 0)))
    ] if contains(["A", "AAAA"], s.type) && s.to == null
  ])

  # <priority> <host>, the host a full name; "0 ." says the domain takes no mail.
  rule_bad_mx = flatten([
    for s in local.file_sets : [
      for v in s.values : "${s.path}.mx: ${v}"
      if !can(regex("^[0-9]{1,5} (\\.|[A-Za-z0-9_-]+(\\.[A-Za-z0-9_-]+)+)$", v))
    ] if s.type == "MX"
  ])

  # What an ACME client writes while it proves a name, and removes again: TXT
  # at _acme-challenge names, and at the catalog's challenge targets in the
  # challenge zone. Stated in the file, a driver would hold an old token in
  # place and fight the client.
  challenge_zone   = try(local.site.acme.challenge_zone, null)
  challenge_labels = [for fqdn in keys(var.catalog.acme_names) : var.catalog.acme_names[fqdn].label]
  rule_acme_owned = distinct([
    for s in local.file_sets : "${s.path}.txt"
    if s.type == "TXT" && (can(regex("^_acme-challenge(\\.|$)", s.name)) || (s.zone == local.challenge_zone && contains(local.challenge_labels, s.name)))
  ])

  first_class_types = ["A", "AAAA", "CNAME", "TXT", "MX", "CAA"]
  rule_bad_other_types = flatten([
    for r in local.record_list : [
      for t in local.other_types[r.path] : "${r.path}.other.${t}"
      if !can(regex("^[A-Z][A-Z0-9]*$", t)) || contains(local.first_class_types, t) || contains(["NS", "SOA"], t) && r.name == "@"
    ]
  ])

  # A note is one line: it is shown in a table, and a driver may write it
  # where the record is kept.
  rule_bad_notes = [
    for r in local.record_list : r.path
    if try(local.raw_records[r.path].note, null) != null && !can(regex("^\\S[^\\n\\r]{0,254}$", tostring(local.raw_records[r.path].note)))
  ]

  # A TTL is stated per type of the record it belongs to.
  rule_bad_ttls = flatten([
    for r in local.record_list : [
      for k in local.ttl_keys[r.path] : "${r.path}.ttl.${k}"
      if !contains([for s in local.file_sets : s.ttl_key if s.path == r.path], k) || !try(tonumber(local.raw_records[r.path].ttl[k]) >= 60 && floor(tonumber(local.raw_records[r.path].ttl[k])) == tonumber(local.raw_records[r.path].ttl[k]), false)
    ]
  ])

  # ── Records from the catalog and from `mail` ───────────────────────────────

  catalog_sets = concat(
    !local.dns_on ? [] : [
      for fqdn in sort(keys(var.catalog.service_names)) : {
        horizon = "internal", zone = local.services, name = var.catalog.service_names[fqdn].name, path = "", ttl_key = ""
        type    = var.catalog.service_names[fqdn].type
        # An instance name points at its peer, which only a driver can look up.
        values = var.catalog.service_names[fqdn].target == null ? null : [var.catalog.service_names[fqdn].target]
        to     = null
        source = "catalog"
        detail = var.catalog.service_names[fqdn].resource != null ? "routed device" : (
          var.catalog.service_names[fqdn].target == null ? "peer ${var.catalog.service_names[fqdn].instance}" : "alias of ${var.catalog.service_names[fqdn].instance}"
        )
      }
    ],
    [
      for fqdn in sort(keys(var.catalog.acme_names)) : {
        horizon = "public", zone = local.services, name = "_acme-challenge.${var.catalog.acme_names[fqdn].name}", path = "", ttl_key = ""
        type    = "CNAME", values = [var.catalog.acme_names[fqdn].target], to = null, source = "catalog", detail = "challenge of ${var.catalog.acme_names[fqdn].name}"
      }
    ],
  )

  # `mail: none`: the four records of a domain that sends and receives no
  # mail. A null MX refuses mail to it; SPF says no server sends as it; DMARC
  # tells receivers to reject what claims to, also for subdomains and with
  # strict alignment; an empty DKIM key under every selector makes any
  # signature in its name fail. The SPF value joins whatever TXT the file
  # states at the apex, since one record set holds every value of a name and
  # type.
  mail_sets = flatten([
    for z in local.zone_list : [
      { horizon = "public", zone = z.zone, name = "@", path = "", ttl_key = "", type = "MX", values = ["0 ."], to = null, source = "mail", detail = "no mail" },
      { horizon = "public", zone = z.zone, name = "@", path = "", ttl_key = "", type = "TXT", values = ["v=spf1 -all"], to = null, source = "mail", detail = "no mail" },
      { horizon = "public", zone = z.zone, name = "_dmarc", path = "", ttl_key = "", type = "TXT", values = ["v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s"], to = null, source = "mail", detail = "no mail" },
      { horizon = "public", zone = z.zone, name = "*._domainkey", path = "", ttl_key = "", type = "TXT", values = ["v=DKIM1; p="], to = null, source = "mail", detail = "no mail" },
    ] if z.horizon == "public" && try(local.raw_zones.public[z.zone].mail, null) == "none"
  ])

  # ── The list ───────────────────────────────────────────────────────────────

  set_rows = [
    for s in concat(local.file_sets, local.catalog_sets, local.mail_sets) : merge(s, {
      key  = "${s.horizon}/${s.zone}/${s.name}/${s.type}"
      spot = "${s.horizon}/${s.zone}/${s.name}"
    })
  ]

  records = {
    for k, g in { for s in local.set_rows : s.key => s... } : k => {
      horizon = g[0].horizon
      zone    = g[0].zone
      name    = g[0].name
      fqdn    = g[0].name == "@" ? g[0].zone : "${g[0].name}.${g[0].zone}"
      type    = g[0].type
      # null: the value is not known here (a peer, or an address from Tofu).
      values = length([for s in g : s if s.values == null]) > 0 ? null : flatten([for s in g : s.values])
      to     = one(distinct([for s in g : s.to if s.to != null]))
      ttl    = one(distinct([for s in g : tonumber(local.raw_records[s.path].ttl[s.ttl_key]) if s.path != "" && try(local.raw_records[s.path].ttl[s.ttl_key], null) != null]))
      source = join("+", distinct([for s in g : s.source]))
      detail = join(", ", distinct([for s in g : s.detail if s.detail != ""]))
      # Why the record exists, as the file says it for the name; and whether
      # the place it is kept should guard it against a change.
      note    = one(distinct([for s in g : tostring(local.raw_records[s.path].note) if s.path != "" && try(local.raw_records[s.path].note, null) != null]))
      protect = anytrue([for s in g : tobool(local.raw_records[s.path].protect) if s.path != "" && try(local.raw_records[s.path].protect, null) != null])
    }
  }

  # <prefix>:: is the network, not a host in it. What a cloud provider calls
  # the IPv6 address of a server is often just that, and a name pointing
  # there answers nothing.
  rule_network_addresses = flatten([
    for k in sort(keys(local.records)) : [
      for v in local.records[k].values : "${k}: ${v}" if endswith(v, "::")
    ] if local.records[k].type == "AAAA" && local.records[k].values != null
  ])

  zones = {
    public = {
      for z in local.zone_names.public : z => { mail = try(tostring(local.raw_zones.public[z].mail), null) }
    }
    internal = {
      for z in distinct(concat(local.dns_on ? [local.services] : [], local.zone_names.internal)) : z => {
        provider = try(local.site.dns.provider, null)
        catalog  = z == local.services
      }
    }
  }

  # One writer per name and type. The file may state a name and type once;
  # the only values that join are the TXT of `mail: none` and the file's.
  rule_duplicate_sets = [
    for k, g in { for s in local.file_sets : "${s.horizon}/${s.zone}/${s.name}/${s.type}" => s.detail... } :
    "${k} (${join(", ", [for d in g : d == "" ? "stated" : d])})" if length(g) > 1
  ]

  rule_cname_and_other = [
    for spot, g in { for s in local.file_sets : "${s.horizon}/${s.zone}/${s.name}" => s.type... } : spot
    if contains(g, "CNAME") && length(distinct(g)) > 1
  ]

  # A name the catalog derives belongs to the catalog.
  catalog_spots = distinct([for s in local.set_rows : s.spot if s.source == "catalog"])
  rule_catalog_names = distinct([
    for s in local.set_rows : s.path if s.source == "records" && contains(local.catalog_spots, s.spot)
  ])

  # The same name inside and outside would answer differently.
  internal_catalog_names = [for s in local.catalog_sets : s.name if s.horizon == "internal"]
  rule_public_shadows = distinct([
    for s in local.file_sets : s.path
    if s.horizon == "public" && s.zone == local.services && contains(local.internal_catalog_names, s.name)
  ])

  rule_mail_contradictions = distinct([
    for s in local.file_sets : "${s.path}.${s.ttl_key}"
    if s.horizon == "public" && try(local.raw_zones.public[s.zone].mail, null) == "none" && (
      (s.name == "@" && s.type == "MX") ||
      (s.name == "@" && s.type == "TXT" && length([for v in s.values : v if startswith(lower(v), "v=spf1")]) > 0) ||
      (s.name == "_dmarc" && s.type == "TXT") ||
      (s.name == "*._domainkey" && s.type == "TXT")
    )
  ])

  zone_spots = distinct([for s in local.set_rows : s.spot])
  rule_cname_targets = [
    for c in local.cname_rows : "${c.path}: ${c.given}"
    if c.relative && !contains(local.zone_spots, "${c.horizon}/${c.zone}/${c.given}")
  ]

  # A routed device is stated in the catalog; a second statement of its
  # address would have to be kept in step by hand.
  routed_addresses = [for s in local.catalog_sets : s.values[0] if s.detail == "routed device"]
  rule_routed_addresses = distinct(concat(
    flatten([
      for s in local.file_sets : [for v in s.values : "${s.path}: ${v}" if contains(local.routed_addresses, v)]
      if s.type == "A" && s.to == null
    ]),
    flatten([
      for r in local.address_rows : [for v in r.literal : "addresses.${r.name}: ${v}" if contains(local.routed_addresses, v)]
      if r.family == "a"
    ]),
  ))
}
