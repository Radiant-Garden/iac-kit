output "records" {
  description = "The records this call writes, by <name>/<TYPE>: their id in NetBird."
  value       = { for k, r in netbird_dns_record.this : k => r.id }

  precondition {
    condition     = local.rule_declared
    error_message = "NetBird zone: ${var.zone} is not an internal zone of the list (the services domain needs site.dns in the catalog)."
  }
  precondition {
    condition     = length(local.rule_many_values) == 0
    error_message = "NetBird zone: a record has one value here: ${join(", ", local.rule_many_values)}."
  }
  precondition {
    condition     = length(local.rule_unknown) == 0
    error_message = "NetBird zone: the value of these records is not known; give the dns module the addresses the file marks tofu: ${join(", ", local.rule_unknown)}."
  }
  precondition {
    condition     = length(local.rule_peer_domain) == 0
    error_message = "NetBird zone: a peer's name lies inside the zone; the peer domain (an account setting) must be another domain than ${var.zone}: ${join(", ", local.rule_peer_domain)}."
  }
}

output "pending" {
  description = "The names not published yet: an instance whose peer has not enrolled, and what points at it. Sorted. They appear with the first apply after the peer enrols."
  value       = local.pending
}

output "zone_id" {
  description = "The id of the zone in NetBird."
  value       = netbird_dns_zone.this.id
}
