output "records" {
  description = "The record sets this call writes, by <name>/<TYPE>: their id at Hetzner."
  value       = { for k, r in hcloud_zone_rrset.this : k => r.id }

  precondition {
    condition     = local.rule_declared
    error_message = "DNS at Hetzner: ${var.zone} is not a public zone of the records file."
  }
  precondition {
    condition     = length(local.rule_unknown_values) == 0
    error_message = "DNS at Hetzner: the value of these records is not known; give the dns module the addresses the file marks tofu: ${join(", ", local.rule_unknown_values)}."
  }
}

output "import_ids" {
  description = "For every record set of this zone, by <name>/<TYPE>, the id to import it with. A root that takes over records made by hand uses it in an `import` block with `for_each`."
  value       = { for k, s in local.sets : k => "${var.zone}/${s.name}/${s.type}" }
}

output "zone" {
  description = "The zone this call writes."
  value       = var.zone
}
