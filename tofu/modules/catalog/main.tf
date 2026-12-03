# Normalises a catalog (schema version 1) into maps keyed by stable names.
#
# Everything is built as a list first. Collisions are found on those lists
# (see the rule_* locals) and reported by the preconditions in outputs.tf;
# maps are only built with grouping (`=> x...`), so a duplicate key never
# lets one entry silently win and never crashes evaluation before the
# precondition can name it.
#
# Conversions (tostring, tolist, ...) sit outside try(): try() only covers a
# missing key, so a value of the wrong type fails loudly instead of falling
# back to a default. A null where a value is required (`aliases: { wiki: }`,
# `ports: [~]`) becomes "<null>" inside the rules, so the rule that owns it
# reports it instead of a string template failing first.

locals {
  raw      = var.catalog
  raw_site = try(local.raw.site, null)
  raw_apps = try(local.raw.apps, null)
  # Optional sections: the general groups, and things reached through a router.
  raw_groups = try(local.raw.groups, null)
  raw_routed = try(local.raw.routed, null)
  null_s     = "<null>"

  # ── Structure ──────────────────────────────────────────────────────────────

  allowed_keys = {
    catalog     = ["schema", "site", "groups", "apps", "routed", "conventions"]
    conventions = ["alias_names"]
    site        = ["domains", "environments", "dns", "acme", "allow_from", "identity"]
    domains     = ["services"]
    dns         = ["provider", "distribution_groups"]
    acme        = ["provider", "challenge_zone"]
    identity    = ["provider", "role_namespace"]
    app         = ["description", "access", "role", "size", "sign_in", "instances", "aliases"]
    role        = ["ports", "groups"]
    network     = ["routers", "resources"]
    resource    = ["description", "address", "range", "access"]
    size        = ["cores", "memory", "disk"]
    sign_in     = ["redirect_paths", "roles", "local", "refresh_tokens", "id_token_claims"]
    instance    = ["host", "guest", "upstream", "networks", "compose_project"]
    guest       = ["platform", "node", "vm_id", "ip"]
  }

  required_keys = {
    catalog  = ["schema", "site", "apps"]
    site     = ["domains", "environments"]
    domains  = ["services"]
    dns      = ["provider"]
    acme     = ["provider", "challenge_zone"]
    identity = ["provider", "role_namespace"]
    app      = ["access"]
    role     = ["ports"]
    network  = ["routers", "resources"]
    resource = ["access"]
    size     = ["cores", "memory", "disk"]
    sign_in  = ["redirect_paths"]
    guest    = ["platform", "node", "vm_id", "ip"]
  }

  supported = {
    dns      = ["netbird-zone", "powerdns"]
    acme     = ["hetzner"]
    identity = ["entra"]
    platform = ["proxmox-lxc"]
  }

  app_names = local.raw_apps == null ? [] : sort(keys(local.raw_apps))

  # instances and aliases are maps in v1 (v0 had a list of instances). Not a
  # map → no names here, and rule_not_maps says why.
  app_instance_names = {
    for app in local.app_names : app =>
    can(keys(local.raw_apps[app].instances)) ? sort(keys(local.raw_apps[app].instances)) : []
  }
  app_alias_names = {
    for app in local.app_names : app =>
    can(keys(local.raw_apps[app].aliases)) ? sort(keys(local.raw_apps[app].aliases)) : []
  }
  rule_not_maps = flatten([
    for app in local.app_names : [
      for k in ["instances", "aliases"] : "apps.${app}.${k}"
      if try(local.raw_apps[app][k], null) != null && !can(keys(local.raw_apps[app][k]))
    ]
  ])

  # ── Things and their roles ─────────────────────────────────────────────────
  # A thing is an app or a routed resource. Each has roles under `access`; a
  # role opens ports and has a user group of its own, <thing>-<role>.

  network_names = can(keys(local.raw_routed)) ? sort(keys(local.raw_routed)) : []
  network_resource_names = {
    for n in local.network_names : n =>
    can(keys(local.raw_routed[n].resources)) ? sort(keys(local.raw_routed[n].resources)) : []
  }

  resource_list = flatten([
    for n in local.network_names : [
      for r in local.network_resource_names[n] : {
        name        = r
        network     = n
        owner       = "routed.${n}.resources.${r}"
        description = try(local.raw_routed[n].resources[r].description, null) == null ? "" : tostring(local.raw_routed[n].resources[r].description)
        address     = try(local.raw_routed[n].resources[r].address, null) == null ? null : tostring(local.raw_routed[n].resources[r].address)
        range       = try(local.raw_routed[n].resources[r].range, null) == null ? null : tostring(local.raw_routed[n].resources[r].range)
      }
    ]
  ])

  # `access` is read where it is a map of roles; rule_access_not_maps reports
  # the rest (catalog 0.1.0 listed groups there).
  thing_rows = concat(
    [
      for app in local.app_names : {
        kind        = "app"
        thing       = app
        owner       = "apps.${app}"
        destination = "app-${app}"
        access      = try(local.raw_apps[app].access, null)
        roles       = can(keys(local.raw_apps[app].access)) ? sort(keys(local.raw_apps[app].access)) : []
      }
    ],
    [
      for r in local.resource_list : {
        kind        = "resource"
        thing       = r.name
        owner       = r.owner
        destination = "res-${r.name}"
        access      = try(local.raw_routed[r.network].resources[r.name].access, null)
        roles       = can(keys(local.raw_routed[r.network].resources[r.name].access)) ? sort(keys(local.raw_routed[r.network].resources[r.name].access)) : []
      }
    ],
  )

  role_rows = flatten([
    for t in local.thing_rows : [
      for role in t.roles : {
        kind        = t.kind
        thing       = t.thing
        owner       = t.owner
        destination = t.destination
        role        = role
        path        = "${t.owner}.access.${role}"
        group       = "${t.thing}-${role}"
        given_ports = try(t.access[role].ports, null) != null
        ports       = try(t.access[role].ports, null) == null ? [] : [for p in tolist(t.access[role].ports) : p == null ? local.null_s : tostring(p)]
        groups      = try(t.access[role].groups, null) == null ? [] : [for g in tolist(t.access[role].groups) : g == null ? local.null_s : tostring(g)]
      }
    ]
  ])

  # Every object in the catalog with its path and kind, to check keys once.
  objects = concat(
    [{ path = "catalog", kind = "catalog", value = local.raw }],
    [{ path = "site", kind = "site", value = local.raw_site }],
    [{ path = "conventions", kind = "conventions", value = try(local.raw.conventions, null) }],
    [for k in ["domains", "dns", "acme", "identity"] : { path = "site.${k}", kind = k, value = try(local.raw_site[k], null) }],
    flatten([
      for app in local.app_names : concat(
        [{ path = "apps.${app}", kind = "app", value = local.raw_apps[app] }],
        [{ path = "apps.${app}.size", kind = "size", value = try(local.raw_apps[app].size, null) }],
        [{ path = "apps.${app}.sign_in", kind = "sign_in", value = try(local.raw_apps[app].sign_in, null) }],
        flatten([
          for i in local.app_instance_names[app] : [
            { path = "apps.${app}.instances.${i}", kind = "instance", value = local.raw_apps[app].instances[i] },
            { path = "apps.${app}.instances.${i}.guest", kind = "guest", value = try(local.raw_apps[app].instances[i].guest, null) },
          ]
        ]),
      )
    ]),
    flatten([for t in local.thing_rows : [for role in t.roles : { path = "${t.owner}.access.${role}", kind = "role", value = t.access[role] }]]),
    [for n in local.network_names : { path = "routed.${n}", kind = "network", value = local.raw_routed[n] }],
    [for r in local.resource_list : { path = r.owner, kind = "resource", value = local.raw_routed[r.network].resources[r.name] }],
  )

  # Optional blocks that are absent are skipped. An app, instance, role,
  # network or resource written as a bare key (value null) still counts: an
  # app is reported as missing access, an instance as lacking host/guest.
  present_objects = [for o in local.objects : o if o.value != null || contains(["app", "instance", "role", "network", "resource"], o.kind)]

  rule_unknown_keys = flatten([
    for o in local.present_objects : [
      for k in try(keys(o.value), []) : "${o.path}.${k}" if !contains(local.allowed_keys[o.kind], k)
    ]
  ])
  rule_missing_keys = flatten([
    for o in local.present_objects : [
      for k in lookup(local.required_keys, o.kind, []) : "${o.path}.${k}" if try(o.value[k], null) == null
    ]
  ])
  rule_schema_version = try(local.raw.schema, null) == 1

  # Lists of strings whose entries must not be null.
  raw_lists = concat(
    [for k in ["environments", "allow_from"] : { path = "site.${k}", value = try(local.raw_site[k], null) }],
    [{ path = "site.dns.distribution_groups", value = try(local.raw_site.dns.distribution_groups, null) }],
    flatten([
      for app in local.app_names : concat(
        [for k in ["redirect_paths", "id_token_claims"] : { path = "apps.${app}.sign_in.${k}", value = try(local.raw_apps[app].sign_in[k], null) }],
        [for i in local.app_instance_names[app] : { path = "apps.${app}.instances.${i}.networks", value = try(local.raw_apps[app].instances[i].networks, null) }],
      )
    ]),
    flatten([for t in local.thing_rows : [for role in t.roles : [for k in ["ports", "groups"] : { path = "${t.owner}.access.${role}.${k}", value = try(t.access[role][k], null) }]]]),
    [for n in local.network_names : { path = "routed.${n}.routers", value = try(local.raw_routed[n].routers, null) }],
  )
  rule_null_entries = [
    for l in local.raw_lists : l.path
    if l.value != null && length([for x in try(tolist(l.value), []) : x if x == null]) > 0
  ]

  # ── Site ───────────────────────────────────────────────────────────────────

  domain       = try(local.raw_site.domains.services, null) == null ? null : tostring(local.raw_site.domains.services)
  environments = try(local.raw_site.environments, null) == null ? [] : [for e in tolist(local.raw_site.environments) : e == null ? local.null_s : tostring(e)]

  site = {
    domains      = { services = local.domain }
    environments = local.environments
    dns = try(local.raw_site.dns, null) == null ? null : {
      provider            = tostring(try(local.raw_site.dns.provider, null))
      distribution_groups = try(local.raw_site.dns.distribution_groups, null) == null ? [] : tolist(local.raw_site.dns.distribution_groups)
    }
    acme = try(local.raw_site.acme, null) == null ? null : {
      provider       = tostring(try(local.raw_site.acme.provider, null))
      challenge_zone = tostring(try(local.raw_site.acme.challenge_zone, null))
    }
    # Today's only value: the NetBird range (RFC 6598).
    allow_from = try(local.raw_site.allow_from, null) == null ? ["100.64.0.0/10"] : tolist(local.raw_site.allow_from)
    identity = try(local.raw_site.identity, null) == null ? null : {
      provider       = tostring(try(local.raw_site.identity.provider, null))
      role_namespace = tostring(try(local.raw_site.identity.role_namespace, null))
    }
  }

  rule_environments = length(local.environments) > 0

  rule_bad_environment_names = [for e in local.environments : e if !can(regex("^[a-z][a-z0-9]*$", e))]

  rule_unsupported_providers = [
    for k in ["dns", "acme", "identity"] :
    "site.${k}.provider = ${coalesce(try(local.site[k].provider, null), local.null_s)} (supported: ${join(", ", local.supported[k])})"
    if local.site[k] != null && !contains(local.supported[k], coalesce(try(local.site[k].provider, null), local.null_s))
  ]

  # App-role IDs are derived from this string; a trailing slash would change
  # every one of them.
  rule_bad_role_namespace = local.site.identity == null ? true : can(regex("^https://\\S*[^/]$", coalesce(local.site.identity.role_namespace, local.null_s)))

  # A missing domain is reported as a missing key; the placeholder only keeps
  # the string templates below from failing before that message is shown.
  fqdn_suffix = local.domain == null ? "invalid" : local.domain

  # ── Apps ───────────────────────────────────────────────────────────────────

  port_regex = "^(tcp|udp)/[1-9][0-9]{0,4}$"

  apps = {
    for app in local.app_names : app => {
      description = try(local.raw_apps[app].description, null) == null ? "" : tostring(local.raw_apps[app].description)
      access      = { for r in local.role_rows : r.role => { ports = r.ports, groups = r.groups, group = r.group } if r.owner == "apps.${app}" }
      role        = try(local.raw_apps[app].role, null) == null ? app : tostring(local.raw_apps[app].role)
      group       = "app-${app}"
      size = try(local.raw_apps[app].size, null) == null ? null : {
        cores  = tonumber(try(local.raw_apps[app].size.cores, null))
        memory = tonumber(try(local.raw_apps[app].size.memory, null))
        disk   = tonumber(try(local.raw_apps[app].size.disk, null))
      }
      sign_in = try(local.raw_apps[app].sign_in, null) == null ? null : {
        redirect_paths = try(local.raw_apps[app].sign_in.redirect_paths, null) == null ? [] : [for p in tolist(local.raw_apps[app].sign_in.redirect_paths) : p == null ? local.null_s : tostring(p)]
        roles = {
          for v in(can(keys(local.raw_apps[app].sign_in.roles)) ? sort(keys(local.raw_apps[app].sign_in.roles)) : []) :
          v => tostring(local.raw_apps[app].sign_in.roles[v])
        }
        local           = try(local.raw_apps[app].sign_in.local, null) == null ? null : tostring(local.raw_apps[app].sign_in.local)
        refresh_tokens  = try(local.raw_apps[app].sign_in.refresh_tokens, null) == null ? false : tobool(local.raw_apps[app].sign_in.refresh_tokens)
        id_token_claims = try(local.raw_apps[app].sign_in.id_token_claims, null) == null ? [] : [for c in tolist(local.raw_apps[app].sign_in.id_token_claims) : c == null ? local.null_s : tostring(c)]
      }
      instances = local.app_instance_names[app]
      aliases = {
        for a in local.app_alias_names[app] : a =>
        local.raw_apps[app].aliases[a] == null ? local.null_s : tostring(local.raw_apps[app].aliases[a])
      }
    }
  }

  rule_bad_app_names = [for app in local.app_names : app if !can(regex("^[a-z][a-z0-9]*(-[a-z0-9]+)*$", app))]

  # ── Roles ──────────────────────────────────────────────────────────────────

  rule_access_not_maps = [for t in local.thing_rows : "${t.owner}.access" if t.access != null && !can(keys(t.access))]
  rule_no_roles        = [for t in local.thing_rows : t.thing if can(keys(t.access)) && length(t.roles) == 0]

  # No dashes: <thing>-<role> can then be read one way only.
  rule_bad_role_names = [for r in local.role_rows : "${r.thing}: ${r.role}" if !can(regex("^[a-z][a-z0-9]*$", r.role))]

  # An absent `ports` is reported as a missing key; this catches the empty list.
  rule_empty_ports = [for r in local.role_rows : "${r.thing}: ${r.role}" if r.given_ports && length(r.ports) == 0]

  rule_bad_ports = flatten([
    for r in local.role_rows : [
      for p in r.ports : "${r.thing}: ${r.role}: ${p}"
      if p != "all" && p != local.null_s && (!can(regex(local.port_regex, p)) || try(tonumber(split("/", p)[1]) > 65535, true))
    ]
  ])

  # `all` opens every protocol. It has to be written, never implied by a
  # missing list, and a role either lists ports or says all.
  rule_all_not_alone = [for r in local.role_rows : "${r.thing}: ${r.role}" if contains(r.ports, "all") && length(r.ports) > 1]
  rule_all_on_app    = [for r in local.role_rows : "${r.thing}: ${r.role}" if r.kind == "app" && contains(r.ports, "all")]

  rule_repeated_entries = [
    for r in local.role_rows : "${r.thing}: ${r.role}"
    if length(distinct(r.ports)) != length(r.ports) || length(distinct(r.groups)) != length(r.groups)
  ]

  # ── Groups ─────────────────────────────────────────────────────────────────
  # General groups are declared once with where they come from. A role's own
  # user group is never written down; its name follows from thing and role.

  group_names = can(keys(local.raw_groups)) ? sort(keys(local.raw_groups)) : []
  general_groups = {
    for g in local.group_names : g => local.raw_groups[g] == null ? local.null_s : tostring(local.raw_groups[g])
  }
  group_origins = ["directory", "local"]

  rule_groups_not_map    = local.raw_groups == null || can(keys(local.raw_groups))
  rule_bad_group_origins = [for g in local.group_names : "${g}: ${local.general_groups[g]}" if !contains(local.group_origins, local.general_groups[g])]

  # Where a general group is named. A null entry is reported by
  # rule_null_entries, not here.
  group_uses = concat(
    flatten([for r in local.role_rows : [for g in r.groups : { group = g, by = "${r.path}.groups" }]]),
    [for g in try(local.site.dns.distribution_groups, []) : { group = g == null ? local.null_s : tostring(g), by = "site.dns.distribution_groups" }],
  )
  rule_undeclared_groups = distinct([
    for u in local.group_uses : "${u.by}: ${u.group}" if u.group != local.null_s && !contains(local.group_names, u.group)
  ])
  rule_unused_groups = [for g in local.group_names : g if !contains([for u in local.group_uses : u.group], g)]

  # Every group name the catalog gives out, to find two that are the same.
  # distinct(): a name stated twice for the same thing (a resource in two
  # networks) is reported by its own rule.
  group_name_rows = distinct(concat(
    [for g in local.group_names : { name = g, what = "general group" }],
    [for app in local.app_names : { name = "app-${app}", what = "app ${app}" }],
    [for r in local.resource_list : { name = "res-${r.name}", what = "routed resource ${r.name}" }],
    [for r in local.role_rows : { name = r.group, what = "role ${r.role} of ${r.thing}" }],
  ))
  rule_group_name_collisions = [
    for name, g in { for r in local.group_name_rows : r.name => r.what... } : "${name} (${join("; ", g)})" if length(g) > 1
  ]

  groups = {
    general = local.general_groups
    roles = {
      for name, g in { for r in local.role_rows : r.group => r... } : name => {
        kind  = g[0].kind
        thing = g[0].thing
        role  = g[0].role
      }
    }
  }

  # ── Routed things ──────────────────────────────────────────────────────────
  # What cannot run a client itself is reached through routing peers: a single
  # device (address) or a whole network (range).

  label_regex = "^[a-z0-9]([a-z0-9-]*[a-z0-9])?$"

  network_routers = {
    for n in local.network_names : n =>
    try(local.raw_routed[n].routers, null) == null ? [] : [for p in tolist(local.raw_routed[n].routers) : p == null ? local.null_s : tostring(p)]
  }

  resource_rows = [
    for r in local.resource_list : {
      name        = r.name
      network     = r.network
      description = r.description
      address     = r.address
      range       = r.range
      group       = "res-${r.name}"
      # Only a single device has a name in DNS.
      fqdn   = r.address == null ? null : "${r.name}.${local.fqdn_suffix}"
      access = { for x in local.role_rows : x.role => { ports = x.ports, groups = x.groups, group = x.group } if x.owner == r.owner }
    }
  ]

  routed = {
    networks = {
      for n in local.network_names : n => {
        routers   = local.network_routers[n]
        resources = local.network_resource_names[n]
      }
    }
    resources = {
      for name, g in { for r in local.resource_rows : r.name => r... } : name => g[0]
    }
  }

  rule_routed_not_maps = concat(
    local.raw_routed != null && !can(keys(local.raw_routed)) ? ["routed"] : [],
    flatten([
      for n in local.network_names : concat(
        local.raw_routed[n] != null && !can(keys(local.raw_routed[n])) ? ["routed.${n}"] : [],
        try(local.raw_routed[n].resources, null) != null && !can(keys(local.raw_routed[n].resources)) ? ["routed.${n}.resources"] : [],
        [for r in local.network_resource_names[n] : "routed.${n}.resources.${r}" if local.raw_routed[n].resources[r] != null && !can(keys(local.raw_routed[n].resources[r]))],
      )
    ]),
  )

  rule_bad_routed_names = concat(
    [for n in local.network_names : "routed.${n}" if !can(regex(local.label_regex, n))],
    flatten([for n in local.network_names : [for p in local.network_routers[n] : "routed.${n}.routers: ${p}" if p != local.null_s && !can(regex(local.label_regex, p))]]),
    [for r in local.resource_list : r.owner if !can(regex(local.label_regex, r.name))],
  )

  # Absent keys are reported as missing; these catch present but empty ones.
  rule_empty_routed = concat(
    [for n in local.network_names : "routed.${n}.routers" if try(local.raw_routed[n].routers, null) != null && length(local.network_routers[n]) == 0],
    [for n in local.network_names : "routed.${n}.resources" if can(keys(local.raw_routed[n].resources)) && length(local.network_resource_names[n]) == 0],
  )

  rule_repeated_routers = [for n in local.network_names : n if length(distinct(local.network_routers[n])) != length(local.network_routers[n])]

  rule_address_xor_range = [for r in local.resource_list : r.name if(r.address == null) == (r.range == null)]

  rule_bad_addresses = [
    for r in local.resource_list : "${r.name}: ${r.address}"
    if r.address != null && (!can(regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}$", r.address)) || !can(cidrhost("${r.address}/32", 0)))
  ]

  # The range as its network address (192.0.2.128/25, not 192.0.2.130/25).
  rule_bad_ranges = [
    for r in local.resource_list : "${r.name}: ${r.range}"
    if r.range != null && (!can(regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}/[0-9]{1,2}$", r.range)) || try(cidrsubnet(r.range, 0, 0) != r.range, true))
  ]

  rule_duplicate_resources = [
    for name, g in { for r in local.resource_list : r.name => r.network... } : "${name} (${join(", ", g)})" if length(g) > 1
  ]

  # A resource's name is the name of its user groups, and of its DNS record.
  rule_resource_name_taken = [
    for r in local.resource_list : r.name
    if contains(local.app_names, r.name) || contains(local.instance_names, r.name) || contains([for a in local.alias_list : a.alias], r.name)
  ]

  rule_duplicate_addresses = [
    for k, g in { for r in local.resource_list : coalesce(r.address, r.range, local.null_s) => r.name... } :
    "${k} (${join(", ", g)})" if length(g) > 1 && k != local.null_s
  ]

  # ── Instances ──────────────────────────────────────────────────────────────

  instance_regex = {
    for app in local.app_names : app => "^${app}-[0-9]{2}-(${join("|", local.environments)})$"
  }

  instance_list = flatten([
    for app in local.app_names : [
      for name in local.app_instance_names[app] : {
        name = name
        app  = app
        # Valid app and environment names contain no regex metacharacters;
        # invalid ones are reported by their own rules.
        env  = try(regex(local.instance_regex[app], name)[0], null)
        host = tostring(try(local.raw_apps[app].instances[name].host, null))
        guest = try(local.raw_apps[app].instances[name].guest, null) == null ? null : {
          platform = tostring(try(local.raw_apps[app].instances[name].guest.platform, null))
          node     = tostring(try(local.raw_apps[app].instances[name].guest.node, null))
          vm_id    = tonumber(try(local.raw_apps[app].instances[name].guest.vm_id, null))
          ip       = tostring(try(local.raw_apps[app].instances[name].guest.ip, null))
        }
        upstream        = tostring(try(local.raw_apps[app].instances[name].upstream, null))
        networks        = try(local.raw_apps[app].instances[name].networks, null) == null ? [] : [for n in tolist(local.raw_apps[app].instances[name].networks) : n == null ? local.null_s : tostring(n)]
        compose_project = tostring(try(local.raw_apps[app].instances[name].compose_project, null))
      }
    ]
  ])

  instance_names = [for i in local.instance_list : i.name]

  alias_list = flatten([
    for app in local.app_names : [
      for a in local.app_alias_names[app] : {
        alias    = a
        app      = app
        instance = local.apps[app].aliases[a]
      }
    ]
  ])

  instance_rows = [
    for i in local.instance_list : {
      name     = i.name
      app      = i.app
      env      = i.env
      host     = i.host
      guest    = i.guest
      upstream = i.upstream
      networks = i.networks
      # Default = the instance name, so two instances of one app can share a
      # host. Only host instances have a Compose project.
      compose_project = i.host == null ? null : (i.compose_project == null ? i.name : i.compose_project)
      fqdn            = "${i.name}.${local.fqdn_suffix}"
      aliases         = [for a in local.alias_list : a.alias if a.instance == i.name && a.app == i.app]
      hostnames = concat(
        ["${i.name}.${local.fqdn_suffix}"],
        [for a in local.alias_list : "${a.alias}.${local.fqdn_suffix}" if a.instance == i.name && a.app == i.app],
      )
    }
  ]

  instances = {
    for name, g in { for i in local.instance_rows : i.name => i... } : name => g[0]
  }

  rule_bad_instance_names = [for i in local.instance_list : "${i.app}: ${i.name}" if i.env == null]

  rule_duplicate_instances = [
    for name, g in { for i in local.instance_list : i.name => i.app... } : "${name} (${join(", ", g)})" if length(g) > 1
  ]

  # An empty host counts as no host.
  rule_host_xor_guest = [for i in local.instance_list : i.name if(i.host == null || i.host == "") == (i.guest == null)]

  upstream_regex = "^(([a-z0-9]([a-z0-9_-]*[a-z0-9])?)|127\\.0\\.0\\.1):([0-9]{1,5})$"
  rule_bad_upstreams = [
    for i in local.instance_list : "${i.name}: ${i.upstream}"
    if i.upstream != null && !(
      can(regex("^unix//\\S+$", i.upstream)) ||
      try(tonumber(regex(local.upstream_regex, i.upstream)[3]) >= 1 && tonumber(regex(local.upstream_regex, i.upstream)[3]) <= 65535, false)
    )
  ]

  # §4.3: ACME is always delegated, so Caddy (an upstream) needs site.acme.
  rule_upstream_without_acme = local.site.acme != null ? [] : [for i in local.instance_list : i.name if i.upstream != null]

  rule_guest_only_host_fields = [
    for i in local.instance_list : i.name
    if i.guest != null && (i.compose_project != null || length(i.networks) > 0)
  ]

  rule_bad_compose_projects = [
    for i in local.instance_list : "${i.name}: \"${i.compose_project}\""
    if i.compose_project != null && !can(regex("^[a-z0-9][a-z0-9_-]*$", i.compose_project))
  ]

  rule_duplicate_compose_projects = [
    for k, g in { for i in local.instance_rows : "${i.host}/${i.compose_project}" => i.name... if i.host != null } :
    "${k} (${join(", ", g)})" if length(g) > 1
  ]

  # ── Aliases and names ──────────────────────────────────────────────────────

  rule_bad_alias_names = [for a in local.alias_list : "${a.app}: ${a.alias}" if !can(regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?$", a.alias))]

  rule_alias_targets = [
    for a in local.alias_list : "${a.app}: ${a.alias} -> ${a.instance}"
    if !contains(local.app_instance_names[a.app], a.instance)
  ]

  rule_alias_is_instance = [for a in local.alias_list : "${a.app}: ${a.alias}" if contains(local.instance_names, a.alias)]

  rule_duplicate_aliases = [
    for alias, g in { for a in local.alias_list : a.alias => a.app... } : "${alias} (${join(", ", g)})" if length(g) > 1
  ]

  name_rows = concat(
    [for i in local.instance_list : { name = i.name, instance = i.name, target = null }],
    [for a in local.alias_list : { name = a.alias, instance = a.instance, target = "${a.instance}.${local.fqdn_suffix}" }],
  )

  # Instance names have no target here: they point at the peer of the same
  # name, whose DNS label only the DNS driver can look up. A routed device has
  # no peer; its name points at its address.
  service_rows = concat(
    [for r in local.name_rows : { fqdn = "${r.name}.${local.fqdn_suffix}", type = "CNAME", name = r.name, instance = r.instance, resource = null, target = r.target }],
    [for r in local.resource_list : { fqdn = "${r.name}.${local.fqdn_suffix}", type = "A", name = r.name, instance = null, resource = r.name, target = r.address } if r.address != null],
  )

  service_names = {
    for fqdn, g in { for r in local.service_rows : r.fqdn => r... } : fqdn => {
      type     = g[0].type
      name     = g[0].name
      instance = g[0].instance
      resource = g[0].resource
      target   = g[0].target
    }
  }

  # The only formula for challenge names: Caddy's dns_challenge_override_domain
  # and the _acme-challenge CNAME both take `target` from here. With app,
  # alias and environment names restricted to DNS labels (no dots), distinct
  # names always give distinct labels. A routed device asks for no certificate.
  acme_names = local.site.acme == null ? {} : {
    for fqdn, s in local.service_names : fqdn => {
      name   = s.name
      label  = replace(fqdn, ".", "-")
      target = "${replace(fqdn, ".", "-")}.${coalesce(local.site.acme.challenge_zone, local.null_s)}"
    } if s.instance != null
  }

  rule_long_labels = [
    for r in local.name_rows : "${r.name}.${local.fqdn_suffix}"
    if length(replace("${r.name}.${local.fqdn_suffix}", ".", "-")) > 63
  ]

  # ── Conventions ────────────────────────────────────────────────────────────
  # A repository's own rules on top of the kit's, written in catalog.yml.
  # alias_names: per environment (or `default`) the name every alias of an
  # instance in that environment must have; {app} and {env} are replaced.

  raw_alias_names = try(local.raw.conventions.alias_names, null)
  alias_name_patterns = local.raw_alias_names == null ? {} : {
    for k in keys(local.raw_alias_names) : k =>
    local.raw_alias_names[k] == null ? local.null_s : tostring(local.raw_alias_names[k])
    if k != "description"
  }

  conventions = {
    alias_names = local.raw_alias_names == null ? null : {
      description = try(local.raw_alias_names.description, null) == null ? "" : tostring(local.raw_alias_names.description)
      patterns    = local.alias_name_patterns
    }
  }

  rule_bad_convention_keys = [
    for k in keys(local.alias_name_patterns) : "conventions.alias_names.${k}"
    if k != "default" && !contains(local.environments, k)
  ]

  # Each alias with the environment of its instance and, if a pattern applies
  # to that environment, the name the convention expects.
  alias_envs = [
    for a in local.alias_list : {
      alias    = a.alias
      app      = a.app
      instance = a.instance
      env      = try(local.instances[a.instance].env, null)
    }
  ]
  alias_expectations = [
    for a in local.alias_envs : merge(a, {
      expected = replace(replace(
        lookup(local.alias_name_patterns, a.env, lookup(local.alias_name_patterns, "default", "")),
      "{app}", a.app), "{env}", a.env)
    })
    if a.env != null && (contains(keys(local.alias_name_patterns), a.env) || contains(keys(local.alias_name_patterns), "default"))
  ]

  rule_alias_name_convention = [
    for a in local.alias_expectations : "${a.alias} (${a.instance}) should be ${a.expected}" if a.alias != a.expected
  ]

  # ── Policies ───────────────────────────────────────────────────────────────

  # One policy per thing, role and protocol (an enforcer may allow only one
  # protocol per policy). From the role's own user group and the general
  # groups it names, to the thing. The name carries the protocol, so adding
  # one never renames, and it names no general group, so adding one does not
  # either.
  policy_rows = flatten([
    for r in local.role_rows : [
      for proto in distinct(concat(
        [for p in r.ports : split("/", p)[0] if can(regex(local.port_regex, p))],
        contains(r.ports, "all") ? ["all"] : [],
        )) : {
        key         = "${r.thing}/${r.role}/${proto}"
        name        = "${r.group} to ${r.destination} (${proto})"
        kind        = r.kind
        thing       = r.thing
        role        = r.role
        sources     = concat([r.group], r.groups)
        destination = r.destination
        protocol    = proto
        ports       = [for p in r.ports : split("/", p)[1] if can(regex(local.port_regex, p)) && split("/", p)[0] == proto]
      }
    ]
  ])

  policies = {
    for k, g in { for p in local.policy_rows : p.key => p... } : k => {
      name        = g[0].name
      kind        = g[0].kind
      thing       = g[0].thing
      role        = g[0].role
      sources     = g[0].sources
      destination = g[0].destination
      protocol    = g[0].protocol
      ports       = g[0].ports
    }
  }

  # ── Guests ─────────────────────────────────────────────────────────────────

  guest_rows = [
    for i in local.instance_list : {
      name     = i.name
      app      = i.app
      platform = coalesce(i.guest.platform, local.null_s)
      vm_id    = i.guest.vm_id
      vm_id_s  = coalesce(tostring(i.guest.vm_id), local.null_s)
      ip       = coalesce(i.guest.ip, local.null_s)
    } if i.guest != null
  ]

  guests = {
    for name, g in { for i in local.instance_list : i.name => i... if i.guest != null } : name => {
      app      = g[0].app
      platform = g[0].guest.platform
      node     = g[0].guest.node
      vm_id    = g[0].guest.vm_id
      ip       = g[0].guest.ip
      size     = local.apps[g[0].app].size
    }
  }

  rule_unsupported_platforms = [
    for g in local.guest_rows : "${g.name}: ${g.platform} (supported: ${join(", ", local.supported.platform)})"
    if !contains(local.supported.platform, g.platform)
  ]
  rule_bad_vm_ids = [
    for g in local.guest_rows : "${g.name}: ${g.vm_id_s}"
    if !try(g.vm_id >= 100 && floor(g.vm_id) == g.vm_id, false)
  ]
  rule_duplicate_vm_ids = [
    for k, g in { for r in local.guest_rows : "${r.platform}/${r.vm_id_s}" => r.name... } :
    "${k} (${join(", ", g)})" if length(g) > 1
  ]
  rule_duplicate_ips = [
    for k, g in { for r in local.guest_rows : "${r.platform}/${r.ip}" => r.name... } :
    "${k} (${join(", ", g)})" if length(g) > 1
  ]
  rule_bad_ips = [
    for g in local.guest_rows : "${g.name}: ${g.ip}"
    if !can(regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}$", g.ip)) || !can(cidrhost("${g.ip}/32", 0))
  ]

  # ── Sign-in ────────────────────────────────────────────────────────────────

  # One registration per app and environment with every name of that
  # environment's instances and the aliases pointing at them, plus
  # <app>-local when sign_in.local is set.
  sign_in_rows = concat(
    flatten([
      for app in local.app_names : [
        for env in distinct([for i in local.instance_list : i.env if i.app == app && i.env != null]) : {
          key   = "${app}-${env}"
          app   = app
          env   = env
          local = false
          urls = [
            for n in concat(
              [for i in local.instance_list : i.name if i.app == app && i.env == env],
              [for a in local.alias_list : a.alias if a.app == app && try(local.instances[a.instance].env, null) == env],
            ) : "https://${n}.${local.fqdn_suffix}"
          ]
        }
      ] if local.apps[app].sign_in != null
    ]),
    [
      for app in local.app_names : {
        key   = "${app}-local"
        app   = app
        env   = null
        local = true
        urls  = [local.apps[app].sign_in.local]
      } if local.apps[app].sign_in != null && try(local.apps[app].sign_in.local, null) != null
    ],
  )

  sign_in = {
    for k, g in { for r in local.sign_in_rows : r.key => r... } : k => {
      app             = g[0].app
      env             = g[0].env
      local           = g[0].local
      urls            = g[0].urls
      redirect_uris   = flatten([for u in g[0].urls : [for p in local.apps[g[0].app].sign_in.redirect_paths : "${u}${p}"]])
      roles           = local.apps[g[0].app].sign_in.roles
      refresh_tokens  = local.apps[g[0].app].sign_in.refresh_tokens
      id_token_claims = local.apps[g[0].app].sign_in.id_token_claims
    }
  }

  sign_in_apps = [for app in local.app_names : app if local.apps[app].sign_in != null]

  rule_sign_in_without_identity = local.site.identity != null ? [] : local.sign_in_apps

  rule_bad_redirect_paths = flatten([
    for app in local.sign_in_apps : concat(
      length(local.apps[app].sign_in.redirect_paths) == 0 ? ["${app}: (none)"] : [],
      [for p in local.apps[app].sign_in.redirect_paths : "${app}: ${p}" if !startswith(p, "/")],
    )
  ])

  rule_duplicate_registrations = [
    for k, g in { for r in local.sign_in_rows : r.key => r.app... } : "${k} (${join(", ", g)})" if length(g) > 1
  ]
}
