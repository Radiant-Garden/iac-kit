# Test helper: the list of the dns module and the guests of the catalog for
# the example catalog and records file, as a root would hand them to
# dns-powerdns.

terraform {
  # Named only because the test file mocks this provider for every run; the
  # helper itself creates nothing.
  required_providers {
    powerdns = {
      source = "pan-net/powerdns"
    }
  }
}

module "catalog" {
  source = "../../../catalog"
  file   = "${path.module}/../../../../../examples/catalog/catalog.yml"
}

module "dns" {
  source    = "../../../dns"
  file      = "${path.module}/../../../../../examples/dns/records.yml"
  catalog   = module.catalog
  addresses = jsondecode(file("${path.module}/../../../../../examples/dns/addresses.json"))
}

output "zones" {
  value = module.dns.zones
}

output "records" {
  value = module.dns.records
}

output "guests" {
  value = module.catalog.guests
}
