# Example root: the example catalog turned into NetBird. Peers are looked up
# once and given to both: the groups and policies, and the internal zone.
#
#   tofu init && tofu validate
#   tofu test          # plans it with a mocked provider

terraform {
  required_version = ">= 1.11.0"

  required_providers {
    netbird = {
      source  = "netbirdio/netbird"
      version = "0.0.11" # before 1.0: pinned exactly, raised on purpose
    }
  }
}

variable "netbird_token" {
  description = "A NetBird access token of a service user."
  type        = string
  sensitive   = true
}

provider "netbird" {
  token = var.netbird_token
}

module "catalog" {
  source  = "../../tofu/modules/catalog"
  catalog = yamldecode(file("${path.module}/../catalog/catalog.yml"))
}

module "dns" {
  source  = "../../tofu/modules/dns"
  records = yamldecode(file("${path.module}/internal.yml"))
  catalog = module.catalog
}

# Every peer the catalog expects: its instances and its routing peers.
module "peers" {
  source = "../../tofu/modules/netbird-peers"
  names = toset(concat(
    keys(module.catalog.instances),
    flatten([for n in values(module.catalog.routed.networks) : n.routers]),
  ))
}

module "netbird" {
  source  = "../../tofu/modules/netbird"
  catalog = module.catalog
  peers   = module.peers.peers

  # "contractors" is kept by hand in NetBird and does not exist yet.
  create_groups = ["contractors"]
  setup_key     = { name = "example" }
}

module "dns_internal" {
  source = "../../tofu/modules/dns-netbird-zone"
  zone   = module.catalog.site.domains.services
  dns    = module.dns
  peers  = module.peers.peers

  distribution_groups = [for g in module.catalog.site.dns.distribution_groups : module.netbird.groups[g]]
}

output "pending" {
  description = "What waits for a peer to enrol: instances and routers without one, and the names not published because of it."
  value = {
    peers = module.peers.missing
    names = module.dns_internal.pending
  }
}

# Never in a file: a play reads it with `tofu output -raw setup_key`.
output "setup_key" {
  value     = module.netbird.setup_key
  sensitive = true
}
