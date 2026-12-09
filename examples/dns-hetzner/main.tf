# Example root: the three public zones of the example, written at Hetzner from
# the one list of the dns module. Two Hetzner projects, as recommended for the
# challenge zone: an API token reads and writes a whole project, so the token
# a server uses for certificates should reach nothing but that zone.
#
#   tofu init && tofu validate
#   tofu test          # plans it with a mocked provider

terraform {
  required_version = ">= 1.11.0"

  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = ">= 1.58"
    }
  }
}

variable "hcloud_token" {
  description = "API token of the project that holds the public zones."
  type        = string
  sensitive   = true
}

variable "hcloud_acme_token" {
  description = "API token of the project that holds only the challenge zone."
  type        = string
  sensitive   = true
}

variable "web" {
  description = "The addresses the web server answers on. A real root takes them from its server resource."
  type        = object({ ipv4 = string, ipv6 = string })
}

provider "hcloud" {
  token = var.hcloud_token
}

provider "hcloud" {
  alias = "acme"
  token = var.hcloud_acme_token
}

module "catalog" {
  source  = "../../tofu/modules/catalog"
  catalog = yamldecode(file("${path.module}/../catalog/catalog.yml"))
}

module "dns" {
  source  = "../../tofu/modules/dns"
  records = yamldecode(file("${path.module}/../dns/records.yml"))
  catalog = module.catalog

  # What the records file marks `tofu`.
  addresses = {
    web = { a = [var.web.ipv4], aaaa = [var.web.ipv6] }
  }
}

# One call per zone; each is the only thing that writes to its zone.
module "dns_public" {
  source = "../../tofu/modules/dns-hetzner"
  zone   = "example.org"
  dns    = module.dns

  # Shown in the console next to every record set this call writes.
  labels = { managed-by = "iac-kit" }
}

module "dns_services" {
  source = "../../tofu/modules/dns-hetzner"
  zone   = module.catalog.site.domains.services
  dns    = module.dns

  # Its challenge names point into the challenge zone, which this root makes:
  # the zone first, so that no name points at a zone that is not there yet.
  depends_on = [hcloud_zone.challenge]
}

# The challenge zone is the one zone this root creates. Replacing it would
# take every record in it along.
resource "hcloud_zone" "challenge" {
  provider = hcloud.acme
  name     = module.catalog.site.acme.challenge_zone
  mode     = "primary"

  lifecycle {
    prevent_destroy = true
  }
}

module "dns_challenge" {
  source    = "../../tofu/modules/dns-hetzner"
  providers = { hcloud = hcloud.acme }
  zone      = hcloud_zone.challenge.name
  dns       = module.dns
}

output "written" {
  description = "What each zone holds after an apply, by <name>/<TYPE>."
  value = {
    (module.dns_public.zone)    = keys(module.dns_public.records)
    (module.dns_services.zone)  = keys(module.dns_services.records)
    (module.dns_challenge.zone) = keys(module.dns_challenge.records)
  }
}
