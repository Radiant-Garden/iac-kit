# Writes one internal zone to one PowerDNS server from the list of the dns
# module: one record set per name and type, nothing of its own. Two servers
# that stand alone are two calls, each with its own provider.
#
# An instance name answers by who asks. A guest has an address on the LAN and,
# once its peer has enrolled, one in NetBird: then the name is a Lua record
# that gives a sender inside the NetBird range the NetBird address and everyone
# else the LAN address. PowerDNS has to read the client's network from a
# recursor in front of it (the role powerdns sets that up), or every answer is
# the LAN address.
#
#   guest, peer enrolled       LUA   NetBird address inside the range, else LAN
#   guest, not enrolled yet    A     LAN address; listed under `incomplete`
#   shared host, enrolled      A     NetBird address
#   neither                    –     nothing; listed under `pending`
#
# Everything else as the list states it. A name that ends at an instance
# (an alias, a CNAME at it) is written once that instance is.

locals {
  sets = {
    for k in sort(keys(var.dns.records)) : k => var.dns.records[k]
    if var.dns.records[k].horizon == "internal" && var.dns.records[k].zone == var.zone
  }

  rule_declared = contains(keys(var.dns.zones["internal"]), var.zone)

  # The instance behind an instance name, and its two addresses.
  lan = { for i, g in var.guests : i => g.ip if try(g.ip, null) != null }
  nb  = { for i, p in var.peers : i => p.ip if try(p.ip, null) != null }

  peer_sets = { for k, s in local.sets : k => s if s.kind == "peer" }
  instance  = { for k, s in local.peer_sets : k => s.peer }
  peer_type = {
    for k, i in local.instance : k => (
      contains(keys(local.lan), i) && contains(keys(local.nb), i) ? "LUA" :
      contains(keys(local.lan), i) || contains(keys(local.nb), i) ? "A" : null
    )
  }

  # Every value that goes into Lua text is an IPv4 address.
  ipv4           = "^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$"
  rule_addresses = sort([for i, a in merge(local.lan, local.nb) : "${i} (${a})" if !can(regex(local.ipv4, a))])

  peer_values = {
    for k, i in local.instance : k => (
      local.peer_type[k] == "LUA" ? ["A \";if netmask({'${var.netbird_range}'}) then return '${local.nb[i]}' end return '${local.lan[i]}'\""] :
      local.peer_type[k] == "A" ? [try(local.lan[i], local.nb[i])] : null
    )
  }

  # Which instances have a record, so that what ends at them can be written.
  written_instances = toset([for k, i in local.instance : i if local.peer_type[k] != null])

  # A value the way PowerDNS holds it.
  #   CNAME, MX  the list has the host as a full name without the final dot
  #   TXT        quoted strings of at most 255 characters, \ and " escaped
  #   the rest   as written
  stated_values = {
    for k, s in local.sets : k => s.values == null ? null : [
      for v in s.values : (
        s.type == "CNAME" ? "${v}." :
        s.type == "MX" ? (endswith(v, " .") ? v : "${v}.") :
        s.type != "TXT" ? v :
        v == "" ? "\"\"" : join(" ", [
          for i in range(ceil(length(v) / 255)) :
          "\"${replace(replace(substr(v, i * 255, 255), "\\", "\\\\"), "\"", "\\\"")}\""
        ])
      )
    ] if s.kind != "peer"
  }

  rule_unknown = sort([for k, v in local.stated_values : k if v == null])

  # What is written, by <name>/<TYPE>: instance names with the type they get
  # here, the rest as stated once what they end at is written.
  ready = { for k, s in local.sets : k => s.ends_at == null || contains(local.written_instances, coalesce(s.ends_at, "-")) }
  records = merge(
    { for k, s in local.peer_sets : "${s.name}/${local.peer_type[k]}" => { set = s, type = local.peer_type[k], values = local.peer_values[k] } if local.peer_type[k] != null },
    { for k, v in local.stated_values : "${local.sets[k].name}/${local.sets[k].type}" => { set = local.sets[k], type = local.sets[k].type, values = v } if v != null && local.ready[k] },
  )

  incomplete = sort([for k, s in local.peer_sets : s.fqdn if local.peer_type[k] == "A" && contains(keys(local.lan), s.peer)])
  pending    = sort(concat([for k, s in local.peer_sets : s.fqdn if local.peer_type[k] == null], [for k, v in local.stated_values : local.sets[k].fqdn if v != null && !local.ready[k]]))
}

resource "powerdns_zone" "this" {
  name        = "${var.zone}."
  kind        = "Native"
  nameservers = var.nameservers

  lifecycle {
    # Replacing the zone would take every record in it along.
    prevent_destroy = true
    # The provider replaces the zone when its nameservers change.
    ignore_changes = [nameservers]
  }
}

resource "powerdns_record" "this" {
  for_each = local.records
  zone     = powerdns_zone.this.name
  name     = "${each.value.set.fqdn}."
  type     = each.value.type
  ttl      = each.value.set.ttl != null ? each.value.set.ttl : var.ttl
  records  = each.value.values
}
