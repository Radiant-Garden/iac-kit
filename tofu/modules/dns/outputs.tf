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
  description = "Every record set by <public|internal>/<zone>/<name>/<type> (an instance name: <public|internal>/<zone>/<name>/peer, with type null; the driver writes its own): { horizon, zone, name, fqdn, type, values, kind, peer, to, ends_at, ttl, source, detail }. `kind` says what the value is: `stated` (`values`), `peer` (an instance name: it points at the peer of the instance `peer` names) or `address` (it points at the address `to` names). `values` is null where the value is not known here: an instance name, or an address the root supplies. `ends_at` is the instance whose peer the name finally depends on, following CNAMEs through the list in the same horizon (an instance name ends at itself, an alias at its instance), null where it depends on none. `source` is catalog, records, mail, or mail+records. `note` is the file's note for the name (null without one), `protect` whether the file asks for the record to be guarded where it is kept."
  value       = local.records

  precondition {
    condition     = length(local.rule_network_addresses) == 0
    error_message = "DNS: an aaaa that ends in :: is a network, not a host; give the address the server answers on: ${join(", ", local.rule_network_addresses)}."
  }
}
