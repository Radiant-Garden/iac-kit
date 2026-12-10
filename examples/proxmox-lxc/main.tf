# Example root: the example catalog's guests as containers on one Proxmox VE
# cluster.
#
#   tofu init && tofu validate
#   tofu test          # plans it with a mocked provider
#
# Against a real cluster the provider reads its endpoint and token from the
# environment (PROXMOX_VE_ENDPOINT, PROXMOX_VE_API_TOKEN), never from a file.
# The token's rights: the module's README.

terraform {
  required_version = ">= 1.11.0"

  required_providers {
    proxmox = {
      source  = "bpg/proxmox"
      version = "0.121.0" # before 1.0: pinned exactly, raised on purpose
    }
  }
}

provider "proxmox" {}

module "catalog" {
  source = "../../tofu/modules/catalog"
  file   = "${path.module}/../catalog/catalog.yml"
}

module "guests" {
  source  = "../../tofu/modules/platform-proxmox-lxc"
  catalog = module.catalog

  network = {
    bridge    = "vmbr0"
    prefix    = 24
    gateway   = "192.0.2.1"
    resolvers = ["192.0.2.2"] # at creation only
  }
  template = "debian-13-standard_13.6-1_amd64.tar.zst"
  storage  = "local-lvm" # where a guest without guest.storage lies
  pool     = "iac"
  ssh_keys = [file("${path.module}/ansible.pub")] # root, at creation only
  tags     = ["ansible", "iac"]
  note     = "Managed by OpenTofu (example-infra)"
}

# Taking a guest away on purpose, without a state command: uncomment both
# blocks with its name, apply ("1 forgotten"), then delete it in Proxmox by
# hand. The blocks can stay; the next plan is empty.
#
# moved {
#   from = module.guests.proxmox_virtual_environment_container.this["resolver-02-prod"]
#   to   = proxmox_virtual_environment_container.forgotten_resolver_02_prod
# }
#
# removed {
#   from = proxmox_virtual_environment_container.forgotten_resolver_02_prod
#   lifecycle {
#     destroy = false
#   }
# }
