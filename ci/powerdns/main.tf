# The root ci/check-powerdns.sh applies against a real PowerDNS in a
# container: the example catalog and records file, written by dns-powerdns.
# The peers are given here, not looked up: wiki-01-prod (a shared host) and
# resolver-01-prod (a guest) have enrolled, resolver-02-prod (a guest) has not,
# the rest have not either. The script's second phase enrols resolver-02-prod.

terraform {
  required_version = ">= 1.11.0"

  required_providers {
    powerdns = {
      source  = "pan-net/powerdns"
      version = "1.5.0"
    }
  }
}

variable "server_url" {
  type = string
}

variable "api_key" {
  type      = string
  sensitive = true
}

variable "peers" {
  type = map(object({ ip = string }))
  default = {
    "wiki-01-prod"     = { ip = "100.64.0.11" }
    "resolver-01-prod" = { ip = "100.64.0.21" }
  }
}

provider "powerdns" {
  server_url = var.server_url
  api_key    = var.api_key
}

module "catalog" {
  source = "../../tofu/modules/catalog"
  file   = "${path.module}/../../examples/catalog/catalog.yml"
}

module "dns" {
  source  = "../../tofu/modules/dns"
  file    = "${path.module}/../../examples/dns/records.yml"
  catalog = module.catalog
}

module "dns_internal" {
  source      = "../../tofu/modules/dns-powerdns"
  zone        = module.catalog.site.domains.services
  dns         = module.dns
  guests      = module.catalog.guests
  peers       = var.peers
  nameservers = ["resolver-01-prod.svc.example.org.", "resolver-02-prod.svc.example.org."]
}

output "incomplete" {
  value = module.dns_internal.incomplete
}

output "pending" {
  value = module.dns_internal.pending
}
