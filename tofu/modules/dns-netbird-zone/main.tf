# Writes one internal zone as a NetBird zone from the list of the dns module:
# one record per name and type, nothing of its own. Only peers in the
# distribution groups resolve it; names the zone does not know go on to
# public DNS.
#
# An instance name points at its peer, by the peer's name in NetBird's peer
# domain, so it follows the peer's address also after a re-enrolment. A peer
# exists only once a client has enrolled: until then the instance's name and
# the aliases that point at it are left out and listed.

locals {
  sets = {
    for k in sort(keys(var.dns.records)) : "${var.dns.records[k].name}/${var.dns.records[k].type}" => var.dns.records[k]
    if var.dns.records[k].horizon == "internal" && var.dns.records[k].zone == var.zone
  }

  rule_declared = contains(keys(var.dns.zones["internal"]), var.zone)

  # An instance name: the list has no value for it and says which peer.
  peer_names   = { for k, s in local.sets : k => s.name if s.values == null && s.source == "catalog" }
  unpublished  = [for k, n in local.peer_names : local.sets[k].fqdn if !contains(keys(var.peers), n)]
  rule_unknown = sort([for k, s in local.sets : k if s.values == null && s.source != "catalog"])

  # NetBird keeps one value per record.
  rule_many_values = sort([for k, s in local.sets : k if s.values != null && try(length(s.values), 0) > 1])

  # A CNAME cannot sit next to the peer's own record, so the peer domain must
  # not be this zone.
  rule_peer_domain = sort([for n, p in var.peers : "${n} (${p.dns_label})" if p.dns_label == var.zone || endswith(p.dns_label, ".${var.zone}")])

  # What points at a name that is not written is not written either: an
  # alias of such an instance, and a CNAME of the file at that alias. HCL has
  # no loop, so the chain is followed a fixed number of steps; a CNAME chain
  # is rarely longer than two.
  pointers   = { for k, s in local.sets : s.fqdn => s.values[0] if s.type == "CNAME" && s.values != null }
  dangling_1 = distinct(concat(local.unpublished, [for name, target in local.pointers : name if contains(local.unpublished, target)]))
  dangling_2 = distinct(concat(local.dangling_1, [for name, target in local.pointers : name if contains(local.dangling_1, target)]))
  dangling_3 = distinct(concat(local.dangling_2, [for name, target in local.pointers : name if contains(local.dangling_2, target)]))
  dangling   = distinct(concat(local.dangling_3, [for name, target in local.pointers : name if contains(local.dangling_3, target)]))

  # What is written. Left out: an instance without a peer, and what points at
  # the name of such an instance.
  content = {
    for k, s in local.sets : k => (
      contains(keys(local.peer_names), k) ? try(var.peers[s.name].dns_label, null) :
      s.values == null ? null :
      contains(local.dangling, s.fqdn) ? null : s.values[0]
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
