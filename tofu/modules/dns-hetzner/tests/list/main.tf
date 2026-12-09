# Test helper: the list of the dns module for the example catalog and records
# file, as a root would hand it to dns-hetzner.

terraform {
  # Named only because the test file mocks this provider for every run; the
  # helper itself creates nothing.
  required_providers {
    hcloud = {
      source = "hetznercloud/hcloud"
    }
  }
}

variable "with_addresses" {
  description = "Whether the root gives the addresses the records file marks tofu."
  type        = bool
  default     = true
}

module "catalog" {
  source  = "../../../catalog"
  catalog = yamldecode(file("${path.module}/../../../../../examples/catalog/catalog.yml"))
}

module "dns" {
  source    = "../../../dns"
  records   = yamldecode(file("${path.module}/../../../../../examples/dns/records.yml"))
  catalog   = module.catalog
  addresses = var.with_addresses ? jsondecode(file("${path.module}/../../../../../examples/dns/addresses.json")) : null
}

output "zones" {
  value = module.dns.zones
}

output "records" {
  value = module.dns.records
}
