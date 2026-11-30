variable "register" {
  description = "The decoded register, e.g. yamldecode(file(\"secrets/register.yml\")). See schema/secrets.v1.schema.json."
  # `any` on purpose, as in the catalog module: an object type would silently
  # drop a misspelled key.
  type     = any
  nullable = false
}

variable "inventory" {
  description = "What the store holds, one entry per key: `location` is where (a file, a vault path), `changed` the date the value last changed (YYYY-MM-DD, null when unknown), `update` the command that edits it. From a store module such as secrets-sops."
  type = list(object({
    key      = string
    location = string
    changed  = optional(string)
    update   = optional(string)
  }))
  default  = []
  nullable = false

  # Written by a module, not by hand, so a wrong shape is that module's bug
  # and fails here; a `changed` that is no date would switch off the rule
  # that compares it.
  validation {
    condition     = alltrue([for e in var.inventory : e.key != null && e.key != "" && e.location != null && e.location != ""])
    error_message = "Every inventory entry needs a key and a location."
  }
  validation {
    condition     = alltrue([for e in var.inventory : e.changed == null || can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}$", e.changed))])
    error_message = "An inventory entry's changed is a date (YYYY-MM-DD) or null."
  }
}

variable "also" {
  description = "Credentials that are not in the register because everything about them is derived: OpenTofu makes and rotates them (a setup key, an application password), so they are in the state and not in a store. By name: `issuer` (declared in the register) and `expires` (a date, a timestamp or `never`); optionally `account`, `label` (what it is called at the issuer), `scope`, `location` (where the value is, e.g. `tofu state`), `renew`, and `automatic` (true when it renews itself). Usually a `tofu output` in this shape."
  # `any`, like the register: an object type would silently drop a misspelled key.
  type     = any
  default  = {}
  nullable = false
}

variable "enforce" {
  description = "false evaluates without the rules: for lookups in a register that is still incomplete. The outputs then hold whatever could be derived (null where something is missing)."
  type        = bool
  default     = true
  nullable    = false
}
