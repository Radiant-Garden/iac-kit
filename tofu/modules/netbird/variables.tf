variable "catalog" {
  description = "The catalog module's outputs: `module.catalog`, or an object with `apps`, `groups`, `policies` and `routed`."
  type        = any
  nullable    = false
}

variable "peers" {
  description = "The peers that exist, by name: the `peers` output of the netbird-peers module, asked for every instance and every routing peer of the catalog."
  type = map(object({
    id        = string
    dns_label = optional(string)
    ip        = optional(string)
  }))
  default  = {}
  nullable = false
}

variable "create_groups" {
  description = "General groups this call creates instead of looking them up. Only groups the catalog declares `local`. Created empty; who is in them is never this module's."
  type        = set(string)
  default     = []
  nullable    = false
}

variable "setup_key" {
  description = "A setup key for enrolling peers, or null for none. `expiry_seconds` and `usage_limit` 0 mean no limit."
  type = object({
    name           = string
    type           = optional(string, "reusable")
    expiry_seconds = optional(number, 0)
    usage_limit    = optional(number, 0)
    ephemeral      = optional(bool, false)
  })
  default = null
}
