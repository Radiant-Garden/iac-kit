output "site" {
  description = "The site block with defaults applied."
  value       = local.model.site
}

output "apps" {
  description = "Apps by name, with defaults applied, `role` resolved, `group` (app-<app>) added, and `access`: the app's roles, each with ports, the general groups that hold it and the name of its own user group."
  value       = local.model.apps
}

output "groups" {
  description = "User groups: `general` (declared in the catalog, name => directory or local) and `roles` (the user group of every role, name => { kind, thing, role })."
  value       = local.model.groups
}

output "routed" {
  description = "Things reached through routing peers: `networks` (name => { routers, resources }) and `resources` (name => { network, description, address or range, group, fqdn, access })."
  value       = local.model.routed
}

output "instances" {
  description = "Instances by name: app, env, host or guest, upstream, networks, compose_project, fqdn, aliases, hostnames (the instance first, then its aliases)."
  value       = local.model.instances
}

output "service_names" {
  description = "Names by FQDN: { type, name, instance, resource, target }. An instance name and an alias have type CNAME; an alias points at its instance, and an instance name has no target here because it points at the peer of that name. A routed device has type A and its address as target."
  value       = local.model.service_names
}

output "acme_names" {
  description = "Challenge names by FQDN: { name, label, target }. target = <label>.<challenge zone>, label = the FQDN with dots replaced by dashes. Empty without site.acme."
  value       = local.model.acme_names
}

output "policies" {
  description = "Access policies by <thing>/<role>/<protocol>: { name, kind (app or resource), thing, role, sources (the role's user group, then the general groups it names), destination, protocol (tcp, udp or all), ports }."
  value       = local.model.policies
}

output "guests" {
  description = "Placement of guest instances by instance name: { app, platform, node, vm_id, ip, storage (null: the platform module's default), size and start_order (the app's, null when not stated) }."
  value       = local.model.guests
}

output "sign_in" {
  description = "Sign-in registrations by <app>-<env> and <app>-local: { app, env, local, urls, redirect_uris, roles, refresh_tokens, id_token_claims }."
  value       = local.model.sign_in
}

output "conventions" {
  description = "The repository's own conventions from catalog.yml (null when absent), e.g. alias_names = { description, patterns = { <env> or default = pattern } }."
  value       = local.model.conventions
}

output "model" {
  description = "The whole model as JSON, as the program gave it, with `form`: what the dns module hands on to the program, so the catalog is evaluated once."
  value = {
    json = module.checked.model
    form = module.checked.form
  }
}
