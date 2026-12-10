output "records" {
  description = "The record sets this call writes, by <name>/<TYPE>: their id in PowerDNS."
  value       = { for k, r in powerdns_record.this : k => r.id }

  precondition {
    condition     = local.rule_declared
    error_message = "PowerDNS: ${var.zone} is not an internal zone of the list (the services domain needs site.dns in the catalog)."
  }
  precondition {
    condition     = length(local.rule_unknown) == 0
    error_message = "PowerDNS: the value of these records is not known; give the dns module the addresses the file marks tofu: ${join(", ", local.rule_unknown)}."
  }
  precondition {
    condition     = length(local.rule_addresses) == 0
    error_message = "PowerDNS: an address that would go into a Lua record is not an IPv4 address: ${join(", ", local.rule_addresses)}."
  }
}

output "incomplete" {
  description = "Instance names written with the LAN address only, because the peer has not enrolled yet: a sender inside the NetBird range gets the LAN address too. Sorted. They become Lua records with the first apply after the peer enrols."
  value       = local.incomplete
}

output "pending" {
  description = "The names not written: an instance that is neither a guest nor an enrolled peer, and what ends at it. Sorted."
  value       = local.pending
}

output "zone_id" {
  description = "The id of the zone in PowerDNS."
  value       = powerdns_zone.this.id
}
