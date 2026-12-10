variable "catalog" {
  description = "The catalog module's outputs: `module.catalog`, or an object with `site`, `apps`, `instances` and `guests`."
  type        = any
  nullable    = false
}

variable "network" {
  description = "The LAN the guests sit in: the bridge on every node, the prefix length, the gateway, and the resolvers a guest gets at creation (empty: the node's). The resolvers and the search domain are set at creation only; afterwards they are Ansible's."
  type = object({
    bridge    = string
    prefix    = number
    gateway   = string
    resolvers = optional(list(string), [])
  })
  nullable = false

  validation {
    condition     = var.network.prefix >= 8 && var.network.prefix <= 30 && can(cidrhost("${var.network.gateway}/${var.network.prefix}", 0))
    error_message = "network: prefix is a length from 8 to 30 and gateway an IPv4 address, e.g. { prefix = 24, gateway = \"192.0.2.1\" }."
  }
}

variable "template" {
  description = "The file name of the container template, e.g. debian-13-standard_13.6-1_amd64.tar.zst. It has to lie in `template_datastore` on every node that has a guest; a guest ignores a change of it after creation."
  type        = string
  nullable    = false
}

variable "template_datastore" {
  description = "The datastore the template lies in, on every node."
  type        = string
  default     = "local"
  nullable    = false
}

variable "storage" {
  description = "The datastore a guest's disk lies on when its `guest.storage` states none. Changing it rebuilds every guest that relies on it, which the guard refuses: such a guest states its storage first."
  type        = string
  nullable    = false
}

variable "pool" {
  description = "The pool the guests are put in, or null for none."
  type        = string
  default     = null
}

variable "ssh_keys" {
  description = "Public keys for root, set at creation only: what the first Ansible run logs in with. Afterwards the keys are Ansible's."
  type        = list(string)
  nullable    = false

  validation {
    condition     = length(var.ssh_keys) > 0
    error_message = "ssh_keys: at least one key, or nobody can log in to a new guest."
  }
}

variable "tags" {
  description = "Tags on every guest, besides the app's name."
  type        = list(string)
  default     = []
  nullable    = false

  # Proxmox gives other forms back changed, and every plan would show a change.
  validation {
    condition     = alltrue([for t in var.tags : can(regex("^[a-z0-9_][a-z0-9_+.-]*$", t))])
    error_message = "tags: lowercase letters, digits and _ + . -, not starting with + . or -."
  }
}

variable "swap" {
  description = "Swap per guest, in MiB. Changing it reboots every guest."
  type        = number
  default     = 512
  nullable    = false
}

variable "note" {
  description = "The last line of every guest's description, e.g. which repository manages it."
  type        = string
  default     = "Managed by OpenTofu"
  nullable    = false
}
