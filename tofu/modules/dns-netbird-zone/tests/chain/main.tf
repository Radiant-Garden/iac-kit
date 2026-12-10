# Test helper: the list of the dns module for tests/chain/catalog.yml and
# tests/chain/records.yml, CNAME chains of every length.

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
  source = "../../../catalog"
  file   = "${path.module}/catalog.yml"
}

module "dns" {
  source  = "../../../dns"
  file    = "${path.module}/records.yml"
  catalog = module.catalog
}

output "zones" {
  value = module.dns.zones
}

output "records" {
  value = module.dns.records
}
