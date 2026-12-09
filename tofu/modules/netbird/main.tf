# Turns the catalog's access into NetBird: a group per thing, a group per
# role, a policy per thing, role and protocol, and the networks that reach
# what cannot run a client itself.
#
# Three kinds of groups, and who decides what is in them:
#   - the group of an app (app-<app>): this module, from the peers of the
#     app's instances;
#   - the group of a role (<thing>-<role>): created here, empty. Whoever
#     grants the role puts people in; this module never looks at its members;
#   - a general group (staff): looked up, or created empty when the root says
#     so. Its members are never this module's either.

locals {
  apps     = var.catalog.apps
  general  = var.catalog.groups.general
  roles    = var.catalog.groups.roles
  policies = var.catalog.policies
  networks = var.catalog.routed.networks
  routed   = var.catalog.routed.resources

  looked_up = toset([for g in keys(local.general) : g if !contains(var.create_groups, g)])

  rule_created_not_local = sort([for g in var.create_groups : g if lookup(local.general, g, "") != "local"])

  # An instance or a routing peer that has not enrolled yet is left out and
  # listed, not an error: the group and the policy exist before the peer does.
  app_peers = {
    for app, a in local.apps : app => sort([for i in a.instances : var.peers[i].id if contains(keys(var.peers), i)])
  }
  routers = {
    for row in flatten([
      for n, net in local.networks : [for p in net.routers : { key = "${n}/${p}", network = n, peer = p }]
    ]) : row.key => row if contains(keys(var.peers), row.peer)
  }
  pending = {
    instances = sort(flatten([for app, a in local.apps : [for i in a.instances : i if !contains(keys(var.peers), i)]]))
    routers   = sort(distinct(flatten([for n, net in local.networks : [for p in net.routers : p if !contains(keys(var.peers), p)]])))
  }

  # Every group the policies name, by the name the catalog gives it. The
  # catalog has checked that no two of them are the same.
  group_ids = merge(
    { for g in local.looked_up : g => data.netbird_group.general[g].id },
    { for g, r in netbird_group.general : g => r.id },
    { for g, r in netbird_group.role : g => r.id },
    { for app, r in netbird_group.app : local.apps[app].group => r.id },
    { for n, r in netbird_group.resource : local.routed[n].group => r.id },
  )
}

# ── Groups ───────────────────────────────────────────────────────────────────

data "netbird_group" "general" {
  for_each = local.looked_up
  name     = each.key
}

resource "netbird_group" "general" {
  for_each = var.create_groups
  name     = each.key

  lifecycle {
    ignore_changes = [peers, resources]
  }
}

resource "netbird_group" "role" {
  for_each = local.roles
  name     = each.key

  # Its members are whoever was granted the role.
  lifecycle {
    ignore_changes = [peers, resources]
  }
}

resource "netbird_group" "app" {
  for_each = local.apps
  name     = each.value.group
  # Sorted as the API returns them; otherwise every plan shows a change.
  peers = local.app_peers[each.key]
}

# ── Policies ─────────────────────────────────────────────────────────────────

# One rule per policy, one protocol per rule, one direction: the thing cannot
# open a connection to the devices of those who may reach it.
resource "netbird_policy" "this" {
  for_each = local.policies
  name     = each.value.name
  enabled  = true

  rule {
    name          = each.value.name
    action        = "accept"
    enabled       = true
    bidirectional = false
    protocol      = each.value.protocol
    ports         = each.value.protocol == "all" ? null : each.value.ports
    sources       = [for g in each.value.sources : local.group_ids[g]]
    destinations  = [local.group_ids[each.value.destination]]
  }
}

# ── Routed things ────────────────────────────────────────────────────────────

resource "netbird_network" "this" {
  for_each    = local.networks
  name        = each.key
  # Says who is meant to route, also while none of them has enrolled.
  description = "Routing peers: ${join(", ", each.value.routers)}"
}

resource "netbird_network_router" "this" {
  for_each   = local.routers
  network_id = netbird_network.this[each.value.network].id
  peer       = var.peers[each.value.peer].id
  enabled    = true
  # What is routed to cannot answer a NetBird address: the router stands in.
  masquerade = true
}

# The group a resource is in, so that a policy can name it as its destination.
resource "netbird_group" "resource" {
  for_each = local.routed
  name     = each.value.group

  # NetBird lists the resource here once it is assigned below.
  lifecycle {
    ignore_changes = [peers, resources]
  }
}

resource "netbird_network_resource" "this" {
  for_each    = local.routed
  network_id  = netbird_network.this[each.value.network].id
  name        = each.key
  description = each.value.description
  # A single device as a network of one.
  address = each.value.range != null ? each.value.range : "${each.value.address}/32"
  groups  = [netbird_group.resource[each.key].id]
  enabled = true
}

# ── Setup key ────────────────────────────────────────────────────────────────

resource "netbird_setup_key" "this" {
  count          = var.setup_key == null ? 0 : 1
  name           = var.setup_key.name
  type           = var.setup_key.type
  expiry_seconds = var.setup_key.expiry_seconds
  usage_limit    = var.setup_key.usage_limit
  ephemeral      = var.setup_key.ephemeral
  # A peer gets its groups from this module, not from the key it enrolled with.
}
