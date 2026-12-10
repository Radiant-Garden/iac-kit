# Writes one internal zone as a NetBird zone from the list of the dns module:
# one record per name and type, nothing of its own. Only peers in the
# distribution groups resolve it; names the zone does not know go on to
# public DNS.
#
# An instance name points at its peer, by the peer's name in NetBird's peer
# domain, so it follows the peer's address also after a re-enrolment. A peer
# exists only once a client has enrolled: until then every name that ends at
# the instance (its own name, an alias, a CNAME at the alias, at any depth and
# from any zone of the list) is left out and listed. Which instance a name
# ends at is in the list (`ends_at`, followed by the kit's program); this
# driver only asks whether that instance's peer has enrolled.

locals {
  # An instance name has no type in the list (`kind = "peer"`): what it is
  # written as is the driver's, and here it is a CNAME to the peer. A list
  # from before 0.9 gave it the type CNAME itself.
  sets = {
    for k in sort(keys(var.dns.records)) : "${var.dns.records[k].name}/${coalesce(var.dns.records[k].type, "CNAME")}" => merge(var.dns.records[k], { type = coalesce(var.dns.records[k].type, "CNAME") })
    if var.dns.records[k].horizon == "internal" && var.dns.records[k].zone == var.zone
  }

  rule_declared = contains(keys(var.dns.zones["internal"]), var.zone)

  # A list from before `kind` and `ends_at` (a root's own test fixture) is
  # read too: there an instance name is a catalog record without a value,
  # and it ends at itself.
  kind    = { for k, s in local.sets : k => try(s.kind, s.values == null && s.source == "catalog" ? "peer" : "stated") }
  ends_at = { for k, s in local.sets : k => try(s.ends_at, local.kind[k] == "peer" ? s.name : null) }

  # An instance name: the list has no value for it and says which peer.
  peer_names   = { for k, s in local.sets : k => try(s.peer, s.name) if local.kind[k] == "peer" }
  rule_unknown = sort([for k, s in local.sets : k if s.values == null && local.kind[k] != "peer"])

  # NetBird keeps one value per record.
  rule_many_values = sort([for k, s in local.sets : k if s.values != null && try(length(s.values), 0) > 1])

  # A CNAME cannot sit next to the peer's own record, so the peer domain must
  # not be this zone.
  rule_peer_domain = sort([for n, p in var.peers : "${n} (${p.dns_label})" if p.dns_label == var.zone || endswith(p.dns_label, ".${var.zone}")])

  # What is written. Left out: a name that ends at an instance whose peer
  # has not enrolled.
  enrolled = { for k, s in local.sets : k => local.ends_at[k] == null || contains(keys(var.peers), coalesce(local.ends_at[k], "-")) }
  content = {
    for k, s in local.sets : k => (
      !local.enrolled[k] ? null :
      local.kind[k] == "peer" ? try(var.peers[local.peer_names[k]].dns_label, null) :
      s.values == null ? null : s.values[0]
    )
  }
  written = { for k, s in local.sets : k => s if local.content[k] != null }
  pending = sort([for k, s in local.sets : s.fqdn if local.content[k] == null])
}

resource "netbird_dns_zone" "this" {
  name                 = var.zone
  domain               = var.zone
  enabled              = true
  enable_search_domain = false
  distribution_groups  = var.distribution_groups

  # Replacing the zone would take every record in it along.
  lifecycle {
    prevent_destroy = true
  }
}

resource "netbird_dns_record" "this" {
  for_each = local.written
  zone_id  = netbird_dns_zone.this.id
  name     = each.value.fqdn
  type     = each.value.type
  content  = local.content[each.key]
  ttl      = each.value.ttl != null ? each.value.ttl : var.ttl
}
