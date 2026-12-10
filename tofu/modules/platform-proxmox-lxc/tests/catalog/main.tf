# Test helper: the catalog module's outputs for the example catalog, as a root
# would hand them to the platform-proxmox-lxc module.

terraform {
  # Named only because the test file mocks this provider for every run; the
  # helper itself creates nothing.
  required_providers {
    proxmox = {
      source = "bpg/proxmox"
    }
  }
}

module "catalog" {
  source = "../../../catalog"
  file   = "${path.module}/../../../../../examples/catalog/catalog.yml"
}

output "catalog" {
  value = {
    site      = module.catalog.site
    apps      = module.catalog.apps
    instances = module.catalog.instances
    guests    = module.catalog.guests
  }
}
