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

variable "guests" {
  description = "The catalog's guests (`module.catalog.guests`): an instance that is a guest has an address on the LAN, which a sender outside the NetBird range gets."
  type        = any
  default     = {}
  nullable    = false
}

variable "peers" {
  description = "The peers that exist, by name: the `peers` output of the netbird-peers module. A sender inside the NetBird range gets the peer's address."
  type = map(object({
    id        = optional(string)
    dns_label = optional(string)
    ip        = optional(string)
  }))
  default  = {}
  nullable = false
}

variable "nameservers" {
  description = "The zone's NS records, full names with the final dot. Set when the zone is created and never changed by this module: a change would make the provider replace the zone with every record in it."
  type        = list(string)
  nullable    = false

  validation {
    condition     = length(var.nameservers) > 0 && alltrue([for n in var.nameservers : endswith(n, ".")])
    error_message = "nameservers: at least one, each a full name with the final dot (\"resolver-01-prod.svc.example.org.\")."
  }
}

variable "netbird_range" {
  description = "The NetBird range, in CIDR form: a sender inside it gets a peer's NetBird address, everyone else its LAN address."
  type        = string
  default     = "100.64.0.0/10"
  nullable    = false

  validation {
    condition     = can(cidrhost(var.netbird_range, 0)) && can(regex("^[0-9.]+/[0-9]+$", var.netbird_range))
    error_message = "netbird_range: an IPv4 network in CIDR form, e.g. 100.64.0.0/10."
  }
}

variable "ttl" {
  description = "The TTL of a record the list states none for, in seconds."
  type        = number
  default     = 300
  nullable    = false
}
