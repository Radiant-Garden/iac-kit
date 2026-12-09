variable "zone" {
  description = "The internal zone to write, by name: the catalog's services domain, or a further internal zone of the records file."
  type        = string
  nullable    = false
}

variable "dns" {
  description = "The dns module's outputs: `module.dns`, or an object with `zones` and `records`."
  type        = any
  nullable    = false
}

variable "peers" {
  description = "The peers that exist, by name: the `peers` output of the netbird-peers module. An instance name points at its peer's name in the peer domain."
  type = map(object({
    id        = optional(string)
    dns_label = string
    ip        = optional(string)
  }))
  default  = {}
  nullable = false
}

variable "distribution_groups" {
  description = "The ids of the groups whose peers resolve the zone, e.g. [for g in module.catalog.site.dns.distribution_groups : module.netbird.groups[g]]."
  type        = set(string)
  nullable    = false
}

variable "ttl" {
  description = "The TTL of a record the list states none for, in seconds."
  type        = number
  default     = 300
  nullable    = false
}
