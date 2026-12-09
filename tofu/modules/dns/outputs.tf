# The module has no resources, so its rules are preconditions on outputs, as
# in the catalog module. Each rule has its own message and names what
# violates it.

output "zones" {
  description = "The zones: `public` (name => { mail }) as the records file declares them, and `internal` (name => { provider, catalog }): the services domain where the catalog switches DNS on, and every further internal zone of the file."
  value       = local.zones

  precondition {
    condition     = local.rule_schema_version
    error_message = "DNS: `schema` must be 1."
  }
  precondition {
    condition     = length(local.rule_unknown_keys) == 0
    error_message = "DNS: unknown keys: ${join(", ", local.rule_unknown_keys)}."
  }
  precondition {
    condition     = length(local.rule_not_maps) == 0
    error_message = "DNS: must be a map: ${join(", ", local.rule_not_maps)}."
  }
  precondition {
    condition     = length(local.rule_bad_names) == 0
    error_message = "DNS: a zone is a domain name, and a record's name is relative to its zone (@ for the zone itself), in lowercase: ${join(", ", local.rule_bad_names)}."
  }
  precondition {
    condition     = length(local.rule_unsupported_mail) == 0
    error_message = "DNS: mail can only be none (the domain sends and receives no mail); state other mail records one by one: ${join(", ", local.rule_unsupported_mail)}."
  }
  precondition {
    condition     = length(local.rule_internal_without_dns) == 0
    error_message = "DNS: internal zones need site.dns in the catalog, which says who writes them: ${join(", ", local.rule_internal_without_dns)}."
  }
  precondition {
    condition     = length(local.rule_challenge_zones) == 0
    error_message = "DNS: the catalog has challenge names; the services domain and the challenge zone must be declared public zones: ${join(", ", local.rule_challenge_zones)}."
  }
}

output "addresses" {
  description = "Addresses by name: { a, aaaa, tofu }. `a` and `aaaa` are lists, null where the address has none of that family or the value is not known here; `tofu` lists the families the root supplies."
  value       = local.addresses

  precondition {
    condition     = length(local.rule_empty_addresses) == 0
    error_message = "DNS: an address needs a, aaaa or both: ${join(", ", local.rule_empty_addresses)}."
  }
  precondition {
    condition     = length(local.rule_bad_address_values) == 0
    error_message = "DNS: a is an IPv4 address and aaaa an IPv6 address (or tofu): ${join(", ", local.rule_bad_address_values)}."
  }
  precondition {
    condition     = length(local.rule_undeclared_addresses) == 0
    error_message = "DNS: `to` must name a declared address: ${join(", ", local.rule_undeclared_addresses)}."
  }
  precondition {
    condition     = length(local.rule_unused_addresses) == 0
    error_message = "DNS: a declared address must be used by a record: ${join(", ", local.rule_unused_addresses)}."
  }
  precondition {
    condition     = length(local.rule_root_addresses) == 0
    error_message = "DNS: the root must give exactly the addresses marked tofu: ${join(", ", local.rule_root_addresses)}."
  }
}

output "records" {
  description = "Every record set by <public|internal>/<zone>/<name>/<type>: { horizon, zone, name, fqdn, type, values, to, ttl, source, detail }. `values` is null where the value is not known here: an instance name (it points at its peer) or an address the root supplies (`to` names it). `source` is catalog, records, mail, or mail+records. `note` is the file's note for the name (null without one), `protect` whether the file asks for the record to be guarded where it is kept."
  value       = local.records

  precondition {
    condition     = length(local.rule_empty_records) == 0
    error_message = "DNS: a record needs at least one value: ${join(", ", local.rule_empty_records)}."
  }
  precondition {
    condition     = length(local.rule_bad_record_values) == 0
    error_message = "DNS: a record's a is an IPv4 address and its aaaa an IPv6 address: ${join(", ", local.rule_bad_record_values)}."
  }
  precondition {
    condition     = length(local.rule_bad_mx) == 0
    error_message = "DNS: an mx is <priority> <host> with the host as a full name, or 0 . for a domain without mail: ${join(", ", local.rule_bad_mx)}."
  }
  precondition {
    condition     = length(local.rule_acme_owned) == 0
    error_message = "DNS: an ACME client writes and removes these TXT records itself; they are not stated: ${join(", ", local.rule_acme_owned)}."
  }
  precondition {
    condition     = length(local.rule_network_addresses) == 0
    error_message = "DNS: an aaaa that ends in :: is a network, not a host; give the address the server answers on: ${join(", ", local.rule_network_addresses)}."
  }
  precondition {
    condition     = length(local.rule_bad_other_types) == 0
    error_message = "DNS: a type under `other` is written in capitals and is none of the types that have a field of their own, nor NS or SOA of the zone itself: ${join(", ", local.rule_bad_other_types)}."
  }
  precondition {
    condition     = length(local.rule_bad_notes) == 0
    error_message = "DNS: a note is one line of at most 255 characters: ${join(", ", local.rule_bad_notes)}."
  }
  precondition {
    condition     = length(local.rule_bad_ttls) == 0
    error_message = "DNS: a ttl is stated per type the record has, as whole seconds of at least 60: ${join(", ", local.rule_bad_ttls)}."
  }
  precondition {
    condition     = length(local.rule_duplicate_sets) == 0
    error_message = "DNS: the same name and type is stated twice: ${join(", ", local.rule_duplicate_sets)}."
  }
  precondition {
    condition     = length(local.rule_cname_and_other) == 0
    error_message = "DNS: a name with a CNAME has no other record: ${join(", ", local.rule_cname_and_other)}."
  }
  precondition {
    condition     = length(local.rule_catalog_names) == 0
    error_message = "DNS: a name the catalog derives (a service name, a routed device, a challenge name) gets no record from the file: ${join(", ", local.rule_catalog_names)}."
  }
  precondition {
    condition     = length(local.rule_public_shadows) == 0
    error_message = "DNS: a public record of the services domain must not have a name the catalog uses inside: ${join(", ", local.rule_public_shadows)}."
  }
  precondition {
    condition     = length(local.rule_mail_contradictions) == 0
    error_message = "DNS: mail: none already states the zone's MX, SPF, DMARC and DKIM records: ${join(", ", local.rule_mail_contradictions)}."
  }
  precondition {
    condition     = length(local.rule_cname_targets) == 0
    error_message = "DNS: a CNAME without a dot points at a name of the same zone, which must exist: ${join(", ", local.rule_cname_targets)}."
  }
  precondition {
    condition     = length(local.rule_routed_addresses) == 0
    error_message = "DNS: this is the address of a routed device in the catalog; point at the device's name instead: ${join(", ", local.rule_routed_addresses)}."
  }
}
