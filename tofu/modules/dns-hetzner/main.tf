# Writes one public zone at Hetzner from the list of the dns module: one
# record set per name and type, nothing of its own. It is meant to be the only
# thing that writes to that zone, since a record set holds every value of its
# name and type.
#
# The provider comes from the root (`providers = { hcloud = ... }`), so a zone
# in another project is a second call with that project's provider.

locals {
  # Keyed by <name>/<TYPE>, which is unique within one zone.
  sets = {
    for k in sort(keys(var.dns.records)) : "${var.dns.records[k].name}/${var.dns.records[k].type}" => var.dns.records[k]
    if var.dns.records[k].horizon == "public" && var.dns.records[k].zone == var.zone
  }

  rule_declared = contains(keys(var.dns.zones["public"]), var.zone)

  # The list says what such a record points to, but not the value: the root
  # did not give the dns module its addresses.
  rule_unknown_values = [for k in sort(keys(local.sets)) : k if local.sets[k].values == null]

  # A value the way the zone holds it.
  #   CNAME, MX  the list has the host as a full name without the final dot
  #   TXT        quoted strings of at most 255 characters, \ and " escaped
  #   the rest   as written
  written = {
    for k, s in local.sets : k => s.values == null ? [] : [
      for v in s.values : (
        s.type == "CNAME" ? "${v}." :
        s.type == "MX" ? (endswith(v, " .") ? v : "${v}.") :
        s.type != "TXT" ? v :
        v == "" ? "\"\"" : join(" ", [
          for i in range(ceil(length(v) / 255)) :
          "\"${replace(replace(substr(v, i * 255, 255), "\\", "\\\\"), "\"", "\\\"")}\""
        ])
      )
    ]
  }
}

resource "hcloud_zone_rrset" "this" {
  # A set without a value is not written; rule_unknown_values fails the plan
  # for it and says why.
  for_each = { for k, s in local.sets : k => s if s.values != null }

  zone = var.zone
  name = each.value.name
  type = each.value.type
  ttl  = each.value.ttl

  # The file's note for the name goes along as the comment of each record.
  records = [for v in local.written[each.key] : { value = v, comment = try(each.value.note, null) }]

  labels = length(var.labels) > 0 ? var.labels : null

  # Always stated, so that a plan shows it as known. Left to the provider it
  # reads "known after apply" on every record set that changes, next to the
  # change that matters. On where the file says `protect: true`.
  change_protection = try(each.value.protect, false)
}
