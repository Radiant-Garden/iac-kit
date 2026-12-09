output "groups" {
  description = "Every group the catalog names, by name: its id in NetBird. General groups, the group of each role, of each app and of each routed resource."
  value       = local.group_ids

  precondition {
    condition     = length(local.rule_created_not_local) == 0
    error_message = "NetBird: only a general group the catalog declares local can be created here: ${join(", ", local.rule_created_not_local)}."
  }
}

output "policies" {
  description = "The policies, by <thing>/<role>/<protocol>: their id in NetBird."
  value       = { for k, p in netbird_policy.this : k => p.id }
}

output "pending" {
  description = "What has not enrolled yet: `instances` are in no group so far, `routers` route nothing so far. They join with the first apply after they enrol."
  value       = local.pending
}

output "setup_key" {
  description = "The setup key, or null without one. It is in the state, never in a file."
  value       = var.setup_key == null ? null : netbird_setup_key.this[0].key
  sensitive   = true
}
