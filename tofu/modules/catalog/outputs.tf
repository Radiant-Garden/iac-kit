# The module has no resources, so its rules are preconditions on outputs: a
# `check` block would only warn. Each rule has its own message and names what
# violates it.

output "site" {
  description = "The site block with defaults applied."
  value       = local.site

  precondition {
    condition     = local.rule_schema_version
    error_message = "Catalog: `schema` must be 1."
  }
  precondition {
    condition     = length(local.rule_unknown_keys) == 0
    error_message = "Catalog: unknown keys: ${join(", ", local.rule_unknown_keys)}."
  }
  precondition {
    condition     = length(local.rule_missing_keys) == 0
    error_message = "Catalog: missing required keys: ${join(", ", local.rule_missing_keys)}."
  }
  precondition {
    condition     = local.rule_environments
    error_message = "Catalog: site.environments must list at least one environment."
  }
  precondition {
    condition     = length(local.rule_null_entries) == 0
    error_message = "Catalog: list entries must not be empty (null): ${join(", ", local.rule_null_entries)}."
  }
  precondition {
    condition     = length(local.rule_bad_environment_names) == 0
    error_message = "Catalog: environment names must be lowercase letters and digits, starting with a letter: ${join(", ", local.rule_bad_environment_names)}."
  }
  precondition {
    condition     = length(local.rule_unsupported_providers) == 0
    error_message = "Catalog: unsupported provider: ${join(", ", local.rule_unsupported_providers)}."
  }
  precondition {
    condition     = local.rule_bad_role_namespace
    error_message = "Catalog: site.identity.role_namespace must be an https:// URL without a trailing slash (app-role IDs are derived from it)."
  }
}

output "apps" {
  description = "Apps by name, with defaults applied, `role` resolved, `group` (app-<app>) added, and `access`: the app's roles, each with ports, the general groups that hold it and the name of its own user group."
  value       = local.apps

  precondition {
    condition     = length(local.rule_bad_app_names) == 0
    error_message = "Catalog: app names must be DNS labels (lowercase letters, digits, single dashes, starting with a letter): ${join(", ", local.rule_bad_app_names)}."
  }
}

output "groups" {
  description = "User groups: `general` (declared in the catalog, name => directory or local) and `roles` (the user group of every role, name => { kind, thing, role })."
  value       = local.groups

  precondition {
    condition     = local.rule_groups_not_map
    error_message = "Catalog: groups must be a map of group name to directory or local."
  }
  precondition {
    condition     = length(local.rule_bad_group_origins) == 0
    error_message = "Catalog: a general group comes from the directory or is local: ${join(", ", local.rule_bad_group_origins)}."
  }
  precondition {
    condition     = length(local.rule_undeclared_groups) == 0
    error_message = "Catalog: general groups must be declared under groups: ${join(", ", local.rule_undeclared_groups)}."
  }
  precondition {
    condition     = length(local.rule_unused_groups) == 0
    error_message = "Catalog: a declared group must be named by a role or by site.dns.distribution_groups: ${join(", ", local.rule_unused_groups)}."
  }
  precondition {
    condition     = length(local.rule_group_name_collisions) == 0
    error_message = "Catalog: two groups would get the same name: ${join(", ", local.rule_group_name_collisions)}."
  }
}

output "routed" {
  description = "Things reached through routing peers: `networks` (name => { routers, resources }) and `resources` (name => { network, description, address or range, group, fqdn, access })."
  value       = local.routed

  precondition {
    condition     = length(local.rule_routed_not_maps) == 0
    error_message = "Catalog: routed, its networks and their resources must be maps: ${join(", ", local.rule_routed_not_maps)}."
  }
  precondition {
    condition     = length(local.rule_bad_routed_names) == 0
    error_message = "Catalog: networks, routers and resources must have DNS labels as names (lowercase letters, digits, dashes): ${join(", ", local.rule_bad_routed_names)}."
  }
  precondition {
    condition     = length(local.rule_empty_routed) == 0
    error_message = "Catalog: a routed network needs at least one router and one resource: ${join(", ", local.rule_empty_routed)}."
  }
  precondition {
    condition     = length(local.rule_repeated_routers) == 0
    error_message = "Catalog: routers must not repeat an entry: ${join(", ", local.rule_repeated_routers)}."
  }
  precondition {
    condition     = length(local.rule_address_xor_range) == 0
    error_message = "Catalog: a routed resource needs exactly one of address and range: ${join(", ", local.rule_address_xor_range)}."
  }
  precondition {
    condition     = length(local.rule_bad_addresses) == 0
    error_message = "Catalog: address must be an IPv4 address: ${join(", ", local.rule_bad_addresses)}."
  }
  precondition {
    condition     = length(local.rule_bad_ranges) == 0
    error_message = "Catalog: range must be an IPv4 network in CIDR form, written as its network address: ${join(", ", local.rule_bad_ranges)}."
  }
  precondition {
    condition     = length(local.rule_duplicate_resources) == 0
    error_message = "Catalog: resource names must be unique across networks: ${join(", ", local.rule_duplicate_resources)}."
  }
  precondition {
    condition     = length(local.rule_resource_name_taken) == 0
    error_message = "Catalog: a routed resource must not have the name of an app, an instance or an alias: ${join(", ", local.rule_resource_name_taken)}."
  }
  precondition {
    condition     = length(local.rule_duplicate_addresses) == 0
    error_message = "Catalog: an address or range must not be stated twice: ${join(", ", local.rule_duplicate_addresses)}."
  }
}

output "instances" {
  description = "Instances by name: app, env, host or guest, upstream, networks, compose_project, fqdn, aliases, hostnames (the instance first, then its aliases)."
  value       = local.instances

  precondition {
    condition     = length(local.rule_bad_instance_names) == 0
    error_message = "Catalog: instance names must be <app>-<nn>-<env> with <env> from site.environments: ${join(", ", local.rule_bad_instance_names)}."
  }
  precondition {
    condition     = length(local.rule_duplicate_instances) == 0
    error_message = "Catalog: instance names must be unique across apps: ${join(", ", local.rule_duplicate_instances)}."
  }
  precondition {
    condition     = length(local.rule_host_xor_guest) == 0
    error_message = "Catalog: an instance needs exactly one of host and guest: ${join(", ", local.rule_host_xor_guest)}."
  }
  precondition {
    condition     = length(local.rule_bad_upstreams) == 0
    error_message = "Catalog: upstream must be <name>:<port>, 127.0.0.1:<port> or unix//<path>: ${join(", ", local.rule_bad_upstreams)}."
  }
  precondition {
    condition     = length(local.rule_guest_only_host_fields) == 0
    error_message = "Catalog: compose_project and networks apply to host instances only: ${join(", ", local.rule_guest_only_host_fields)}."
  }
  precondition {
    condition     = length(local.rule_duplicate_compose_projects) == 0
    error_message = "Catalog: compose_project must be unique per host: ${join(", ", local.rule_duplicate_compose_projects)}."
  }
  precondition {
    condition     = length(local.rule_not_maps) == 0
    error_message = "Catalog: instances and aliases must be maps (catalog v1; v0 listed instances): ${join(", ", local.rule_not_maps)}."
  }
  precondition {
    condition     = length(local.rule_upstream_without_acme) == 0
    error_message = "Catalog: an instance with an upstream needs site.acme (certificates are always delegated): ${join(", ", local.rule_upstream_without_acme)}."
  }
  precondition {
    condition     = length(local.rule_bad_compose_projects) == 0
    error_message = "Catalog: compose_project must be lowercase letters, digits, - and _: ${join(", ", local.rule_bad_compose_projects)}."
  }
}

output "service_names" {
  description = "Names by FQDN: { type, name, instance, resource, target }. An instance name and an alias have type CNAME; an alias points at its instance, and an instance name has no target here because it points at the peer of that name. A routed device has type A and its address as target."
  value       = local.service_names

  precondition {
    condition     = length(local.rule_alias_targets) == 0
    error_message = "Catalog: an alias must point at an instance of its own app: ${join(", ", local.rule_alias_targets)}."
  }
  precondition {
    condition     = length(local.rule_alias_is_instance) == 0
    error_message = "Catalog: an alias must not equal an instance name: ${join(", ", local.rule_alias_is_instance)}."
  }
  precondition {
    condition     = length(local.rule_duplicate_aliases) == 0
    error_message = "Catalog: alias names must be unique across apps: ${join(", ", local.rule_duplicate_aliases)}."
  }
  precondition {
    condition     = length(local.rule_long_labels) == 0
    error_message = "Catalog: the challenge label (the FQDN with dots replaced by dashes) must be at most 63 characters: ${join(", ", local.rule_long_labels)}."
  }
  precondition {
    condition     = length(local.rule_bad_alias_names) == 0
    error_message = "Catalog: alias names must be DNS labels (lowercase letters, digits, dashes): ${join(", ", local.rule_bad_alias_names)}."
  }
}

output "acme_names" {
  description = "Challenge names by FQDN: { name, label, target }. target = <label>.<challenge zone>, label = the FQDN with dots replaced by dashes. Empty without site.acme."
  value       = local.acme_names
}

output "policies" {
  description = "Access policies by <thing>/<role>/<protocol>: { name, kind (app or resource), thing, role, sources (the role's user group, then the general groups it names), destination, protocol (tcp, udp or all), ports }."
  value       = local.policies

  precondition {
    condition     = length(local.rule_access_not_maps) == 0
    error_message = "Catalog: access must be a map of roles, each with its ports (catalog 0.1.0 listed groups there): ${join(", ", local.rule_access_not_maps)}."
  }
  precondition {
    condition     = length(local.rule_no_roles) == 0
    error_message = "Catalog: access must have at least one role: ${join(", ", local.rule_no_roles)}."
  }
  precondition {
    condition     = length(local.rule_bad_role_names) == 0
    error_message = "Catalog: role names must be lowercase letters and digits, starting with a letter: ${join(", ", local.rule_bad_role_names)}."
  }
  precondition {
    condition     = length(local.rule_empty_ports) == 0
    error_message = "Catalog: ports must list at least one port: ${join(", ", local.rule_empty_ports)}."
  }
  precondition {
    condition     = length(local.rule_bad_ports) == 0
    error_message = "Catalog: ports must be tcp/<port> or udp/<port> with a port from 1 to 65535: ${join(", ", local.rule_bad_ports)}."
  }
  precondition {
    condition     = length(local.rule_all_not_alone) == 0
    error_message = "Catalog: a role lists its ports or says all, not both: ${join(", ", local.rule_all_not_alone)}."
  }
  precondition {
    condition     = length(local.rule_all_on_app) == 0
    error_message = "Catalog: ports: [all] is for routed resources; a role of an app lists its ports: ${join(", ", local.rule_all_on_app)}."
  }
  precondition {
    condition     = length(local.rule_repeated_entries) == 0
    error_message = "Catalog: ports and groups must not repeat an entry: ${join(", ", local.rule_repeated_entries)}."
  }
}

output "guests" {
  description = "Placement of guest instances by instance name: { app, platform, node, vm_id, ip, size }."
  value       = local.guests

  precondition {
    condition     = length(local.rule_bad_ips) == 0
    error_message = "Catalog: guest.ip must be an IPv4 address: ${join(", ", local.rule_bad_ips)}."
  }
  precondition {
    condition     = length(local.rule_duplicate_vm_ids) == 0
    error_message = "Catalog: vm_id must be unique per platform: ${join(", ", local.rule_duplicate_vm_ids)}."
  }
  precondition {
    condition     = length(local.rule_duplicate_ips) == 0
    error_message = "Catalog: guest.ip must be unique per platform: ${join(", ", local.rule_duplicate_ips)}."
  }
  precondition {
    condition     = length(local.rule_unsupported_platforms) == 0
    error_message = "Catalog: unsupported guest.platform: ${join(", ", local.rule_unsupported_platforms)}."
  }
  precondition {
    condition     = length(local.rule_bad_vm_ids) == 0
    error_message = "Catalog: vm_id must be an integer of at least 100: ${join(", ", local.rule_bad_vm_ids)}."
  }
}

output "sign_in" {
  description = "Sign-in registrations by <app>-<env> and <app>-local: { app, env, local, urls, redirect_uris, roles, refresh_tokens, id_token_claims }."
  value       = local.sign_in

  precondition {
    condition     = length(local.rule_duplicate_registrations) == 0
    error_message = "Catalog: sign-in registration names must be unique: ${join(", ", local.rule_duplicate_registrations)}."
  }
  precondition {
    condition     = length(local.rule_sign_in_without_identity) == 0
    error_message = "Catalog: sign_in needs site.identity: ${join(", ", local.rule_sign_in_without_identity)}."
  }
  precondition {
    condition     = length(local.rule_bad_redirect_paths) == 0
    error_message = "Catalog: redirect_paths must list at least one path, each starting with /: ${join(", ", local.rule_bad_redirect_paths)}."
  }
}

output "conventions" {
  description = "The repository's own conventions from catalog.yml (null when absent), e.g. alias_names = { description, patterns = { <env> or default = pattern } }."
  value       = local.conventions

  precondition {
    condition     = length(local.rule_bad_convention_keys) == 0
    error_message = "Catalog: conventions name environments that are not in site.environments: ${join(", ", local.rule_bad_convention_keys)}."
  }
  precondition {
    condition     = length(local.rule_alias_name_convention) == 0
    error_message = "Catalog: convention alias_names (${local.conventions.alias_names == null ? "" : local.conventions.alias_names.description}): ${join("; ", local.rule_alias_name_convention)}."
  }
}
