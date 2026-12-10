# The datastores of each node. A module of its own because the provider's
# data source can be neither mocked nor overridden in a test; this module can
# (override_module).

terraform {
  required_providers {
    proxmox = {
      source = "bpg/proxmox"
    }
  }
}

variable "nodes" {
  description = "The nodes to ask."
  type        = set(string)
  nullable    = false
}

data "proxmox_datastores" "this" {
  for_each  = var.nodes
  node_name = each.key
}

output "ids" {
  description = "The ids of the datastores, by node."
  value       = { for n, d in data.proxmox_datastores.this : n => sort([for s in coalesce(d.datastores, []) : s.id]) }
}
