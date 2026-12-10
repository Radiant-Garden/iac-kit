output "zones" {
  description = "The zones: `public` (name => { mail }) as the records file declares them, and `internal` (name => { provider, catalog }): the services domain where the catalog switches DNS on, and every further internal zone of the file."
  value       = local.model.zones
}

output "addresses" {
  description = "Addresses by name: { a, aaaa, tofu }. `a` and `aaaa` are lists, null where the address has none of that family or the value is not known here; `tofu` lists the families the root supplies."
  value       = local.addresses

  precondition {
    condition     = length(local.rule_root_addresses) == 0
    error_message = "DNS: the root must give exactly the addresses marked tofu: ${join(", ", local.rule_root_addresses)}."
  }
}

output "records" {
  description = "Every record set by <public|internal>/<zone>/<name>/<type>: { horizon, zone, name, fqdn, type, values, to, ttl, source, detail }. `values` is null where the value is not known here: an instance name (it points at its peer) or an address the root supplies (`to` names it). `source` is catalog, records, mail, or mail+records. `note` is the file's note for the name (null without one), `protect` whether the file asks for the record to be guarded where it is kept."
  value       = local.records

  precondition {
    condition     = length(local.rule_network_addresses) == 0
    error_message = "DNS: an aaaa that ends in :: is a network, not a host; give the address the server answers on: ${join(", ", local.rule_network_addresses)}."
  }
}
