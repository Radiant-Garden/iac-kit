# Example root for internal names in PowerDNS: a root of its own, apart from
# the public records and from NetBird, so that one PowerDNS server that is down
# fails no other plan, and no root holds every credential.
#
#   tofu init && tofu validate
#   tofu test          # plans it with mocked providers
#
# Two servers that stand alone, each written by its own call. With one of them
# down, a plain plan fails; plan and apply the other one alone:
#
#   tofu plan -exclude=module.dns_internal_02
#
# The next plain plan after the server is back shows what it missed.
#
# The NetBird nameserver group that sends NetBird clients to these servers
# belongs in the root that holds NetBird: the module's README shows it.

terraform {
  required_version = ">= 1.11.0"

  required_providers {
    netbird = {
      source  = "netbirdio/netbird"
      version = "0.0.11" # before 1.0: pinned exactly, raised on purpose
    }
    powerdns = {
      source  = "pan-net/powerdns"
      version = "1.5.0"
    }
  }
}

variable "netbird_token" {
  description = "A NetBird access token of a service user, to look the peers up."
  type        = string
  sensitive   = true
}

variable "powerdns_api_keys" {
  description = "The API key of each server, by instance name. One key per server."
  type        = map(string)
  sensitive   = true
}

provider "netbird" {
  token = var.netbird_token
}

module "catalog" {
  source = "../../tofu/modules/catalog"
  file   = "${path.module}/../catalog/catalog.yml"
}

module "dns" {
  source    = "../../tofu/modules/dns"
  file      = "${path.module}/../dns/records.yml"
  catalog   = module.catalog
  addresses = jsondecode(file("${path.module}/../dns/addresses.json"))
}

# Every instance's peer: its address in NetBird.
module "peers" {
  source = "../../tofu/modules/netbird-peers"
  names  = toset(keys(module.catalog.instances))
}

# The API is reached through NetBird, at the server's NetBird address: never by
# a name the server answers itself.
provider "powerdns" {
  alias      = "resolver_01"
  server_url = "http://${try(module.peers.peers["resolver-01-prod"].ip, "0.0.0.0")}:8081"
  api_key    = var.powerdns_api_keys["resolver-01-prod"]
}

provider "powerdns" {
  alias      = "resolver_02"
  server_url = "http://${try(module.peers.peers["resolver-02-prod"].ip, "0.0.0.0")}:8081"
  api_key    = var.powerdns_api_keys["resolver-02-prod"]
}

locals {
  nameservers = ["resolver-01-prod.svc.example.org.", "resolver-02-prod.svc.example.org."]
}

module "dns_internal_01" {
  source    = "../../tofu/modules/dns-powerdns"
  providers = { powerdns = powerdns.resolver_01 }

  zone        = module.catalog.site.domains.services
  dns         = module.dns
  guests      = module.catalog.guests
  peers       = module.peers.peers
  nameservers = local.nameservers
}

module "dns_internal_02" {
  source    = "../../tofu/modules/dns-powerdns"
  providers = { powerdns = powerdns.resolver_02 }

  zone        = module.catalog.site.domains.services
  dns         = module.dns
  guests      = module.catalog.guests
  peers       = module.peers.peers
  nameservers = local.nameservers
}

output "waiting" {
  description = "Names that wait for a peer: written with the LAN address only (incomplete), or not at all (pending). Both servers get the same."
  value = {
    incomplete = module.dns_internal_01.incomplete
    pending    = module.dns_internal_01.pending
  }
}
