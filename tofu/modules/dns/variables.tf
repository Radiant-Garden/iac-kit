variable "records" {
  description = "The decoded records file, e.g. yamldecode(file(\"dns/records.yml\")). See schema/dns.v1.schema.json."
  # `any` on purpose, as in the catalog module: an object type would silently
  # drop a misspelled key.
  type     = any
  nullable = false
}

variable "catalog" {
  description = "The catalog module's outputs: `module.catalog`, or an object with `site`, `service_names` and `acme_names`."
  type        = any
  nullable    = false
}

variable "addresses" {
  description = "The addresses the records file marks `tofu`, by name: { a = [...], aaaa = [...] }. Given by a root that knows them (from a server resource); left null where only the file is read (bin/dns), and those records then say what they point to instead of a value."
  type = map(object({
    a    = optional(list(string))
    aaaa = optional(list(string))
  }))
  default = null
}
