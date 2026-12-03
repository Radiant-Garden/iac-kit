# Example root: reads a catalog and a records file and exposes the one list
# of every DNS record as `output "dns"`.
#
#   tofu init && tofu plan
#   tofu plan -var records_file=invalid/cname-and-other.yml   # fails, see invalid/

variable "catalog_file" {
  description = "Catalog to read, relative to this directory."
  type        = string
  default     = "../catalog/catalog.yml"
}

variable "records_file" {
  description = "Records file to read, relative to this directory."
  type        = string
  default     = "records.yml"
}

variable "addresses" {
  description = "The addresses the records file marks `tofu`. A real root takes them from its server resources."
  type = map(object({
    a    = optional(list(string))
    aaaa = optional(list(string))
  }))
  default = null
}

module "catalog" {
  source  = "../../tofu/modules/catalog"
  catalog = yamldecode(file("${path.module}/${var.catalog_file}"))
}

module "dns" {
  source    = "../../tofu/modules/dns"
  records   = yamldecode(file("${path.module}/${var.records_file}"))
  catalog   = module.catalog
  addresses = var.addresses
}

output "dns" {
  value = {
    zones     = module.dns.zones
    addresses = module.dns.addresses
    records   = module.dns.records
  }
}
