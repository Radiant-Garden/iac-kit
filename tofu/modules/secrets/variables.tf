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
}

variable "also" {
  description = "Credentials that are not in the register because everything about them is derived: OpenTofu makes and rotates them (a setup key, an application password), so they are in the state and not in a store. By name: `issuer` (declared in the register) and `expires` (a date, a timestamp or `never`); optionally `account`, `label` (what it is called at the issuer), `scope`, `location` (where the value is, e.g. `tofu state`) and `renew`. Usually a `tofu output` in this shape."
  type = map(object({
    issuer   = string
    expires  = string
    account  = optional(string)
    label    = optional(string)
    scope    = optional(string)
    location = optional(string)
    renew    = optional(string)
  }))
  default  = {}
  nullable = false
}

variable "enforce" {
  description = "false evaluates without the rules: for lookups in a register that is still incomplete. The outputs then hold whatever could be derived (null where something is missing)."
  type        = bool
  default     = true
  nullable    = false
}
