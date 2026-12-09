# Test helper: the catalog module's outputs for the example catalog, as a root
# would hand them to the netbird module.

terraform {
  # Named only because the test file mocks this provider for every run; the
  # helper itself creates nothing.
  required_providers {
    netbird = {
      source = "netbirdio/netbird"
    }
  }
}

module "catalog" {
  source  = "../../../catalog"
  catalog = yamldecode(file("${path.module}/../../../../../examples/catalog/catalog.yml"))
}

output "catalog" {
  value = {
    apps     = module.catalog.apps
    groups   = module.catalog.groups
    policies = module.catalog.policies
    routed   = module.catalog.routed
  }
}
