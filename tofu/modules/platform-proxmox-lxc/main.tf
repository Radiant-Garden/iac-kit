# One unprivileged Debian container per guest of the catalog whose platform is
# proxmox-lxc. One call per cluster. Nothing about a guest is derived here: the
# catalog says where it runs and how big it is; this module says how a
# container is made on this cluster.
#
# No plan deletes or rebuilds a guest (prevent_destroy). How to take one away
# on purpose, and what each change does to a running guest: README.md.

locals {
  guests = {
    for name, g in var.catalog.guests : name => {
      app         = g.app
      description = var.catalog.apps[g.app].description
      node        = g.node
      vm_id       = g.vm_id
      ip          = g.ip
      storage     = coalesce(g.storage, var.storage)
      cores       = g.size.cores
      memory      = g.size.memory
      disk        = g.size.disk
      start_order = g.start_order
      fqdn        = var.catalog.instances[name].fqdn
      # hostnames: the instance's FQDN first, then its aliases'.
      aliases = slice(var.catalog.instances[name].hostnames, 1, length(var.catalog.instances[name].hostnames))
    } if g.platform == "proxmox-lxc"
  }
  nodes   = toset([for g in local.guests : g.node])
  lookups = length(local.guests) > 0 ? 1 : 0

  # The cluster as it is: its nodes, and the containers the token can see.
  # Datastores and the template are asked only of nodes that exist, so that a
  # node the cluster lacks gets the precondition's message, not an API error.
  cluster_nodes = flatten(data.proxmox_virtual_environment_nodes.cluster[*].names)
  known_nodes   = toset([for n in local.nodes : n if contains(local.cluster_nodes, n)])
  existing      = { for c in flatten(data.proxmox_virtual_environment_containers.cluster[*].containers) : tostring(c.vm_id) => c }

  network = "${cidrhost("${var.network.gateway}/${var.network.prefix}", 0)}/${var.network.prefix}"
}

data "proxmox_virtual_environment_nodes" "cluster" {
  count = local.lookups
}

data "proxmox_virtual_environment_containers" "cluster" {
  count = local.lookups
}

module "datastores" {
  source = "./datastores"
  nodes  = local.known_nodes
}

# Fails the plan when the template is missing on a node that has a guest.
data "proxmox_file" "template" {
  for_each     = local.known_nodes
  node_name    = each.key
  datastore_id = var.template_datastore
  content_type = "vztmpl"
  file_name    = var.template
}

resource "proxmox_virtual_environment_container" "this" {
  for_each = local.guests

  node_name = each.value.node
  vm_id     = each.value.vm_id
  pool_id   = var.pool
  description = join("\n", concat(
    [each.value.description == "" ? each.value.app : "${each.value.app}: ${each.value.description}"],
    ["FQDN: ${each.value.fqdn}"],
    length(each.value.aliases) > 0 ? ["Aliases: ${join(", ", each.value.aliases)}"] : [],
    [var.note],
  ))
  # Sorted and each once, as Proxmox gives them back; otherwise every plan
  # shows a change.
  tags = sort(distinct(concat(var.tags, [each.value.app])))

  unprivileged  = true
  start_on_boot = true
  started       = true

  dynamic "startup" {
    for_each = each.value.start_order == null ? [] : [each.value.start_order]
    content {
      order = startup.value
    }
  }

  # systemd in Debian 13 needs nesting in an unprivileged container.
  features {
    nesting = true
  }

  operating_system {
    template_file_id = data.proxmox_file.template[each.value.node].id
    type             = "debian"
  }

  cpu {
    cores = each.value.cores
  }

  memory {
    dedicated = each.value.memory
    swap      = var.swap
  }

  disk {
    datastore_id = each.value.storage
    size         = each.value.disk
  }

  network_interface {
    name   = "eth0"
    bridge = var.network.bridge
  }

  initialization {
    hostname = each.key

    ip_config {
      ipv4 {
        address = "${each.value.ip}/${var.network.prefix}"
        gateway = var.network.gateway
      }
    }

    dns {
      domain  = var.catalog.site.domains.services
      servers = var.network.resolvers
    }

    user_account {
      keys = var.ssh_keys
    }
  }

  lifecycle {
    # No plan deletes or rebuilds a guest. A literal: no variable switches it
    # off. Taking a guest away on purpose: README.md.
    prevent_destroy = true

    ignore_changes = [
      # /dev/net/tun for NetBird, passed in by root by hand.
      device_passthrough,
      # A newer template must not rebuild running guests.
      operating_system,
      # Set at creation for the first Ansible run; afterwards Ansible's.
      initialization[0].user_account,
      # A change would reboot every guest, the resolvers among them; after
      # creation resolv.conf is Ansible's.
      initialization[0].dns,
    ]

    precondition {
      condition     = contains(local.cluster_nodes, each.value.node)
      error_message = "${each.key}: the cluster has no node ${each.value.node} (it has: ${join(", ", local.cluster_nodes)}). guest.node in the catalog names it."
    }
    precondition {
      condition     = contains(lookup(module.datastores.ids, each.value.node, [each.value.storage]), each.value.storage)
      error_message = "${each.key}: node ${each.value.node} has no datastore ${each.value.storage} that the token can see (it sees: ${join(", ", lookup(module.datastores.ids, each.value.node, []))}). The name comes from guest.storage in the catalog or, without it, from the module's storage."
    }
    precondition {
      condition     = cidrhost("${each.value.ip}/${var.network.prefix}", 0) == cidrhost(local.network, 0)
      error_message = "${each.key}: ${each.value.ip} is outside the network ${local.network}."
    }
    precondition {
      condition     = try(local.existing[tostring(each.value.vm_id)].name, each.key) == each.key
      error_message = "${each.key}: vm_id ${each.value.vm_id} is taken by ${try(local.existing[tostring(each.value.vm_id)].name, "")} on ${try(local.existing[tostring(each.value.vm_id)].node_name, "")}. guest.vm_id in the catalog names another."
    }
    precondition {
      condition     = try(local.existing[tostring(each.value.vm_id)].node_name, each.value.node) == each.value.node
      error_message = "${each.key}: the guest is on ${try(local.existing[tostring(each.value.vm_id)].node_name, "")}, the catalog says ${each.value.node}. Moving it would rebuild it; migrate it in Proxmox, or correct guest.node."
    }
  }
}
