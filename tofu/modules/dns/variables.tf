variable "file" {
  description = "Path of the records file, e.g. \"$${path.module}/dns/records.yml\". The kit's program reads it as written, so its messages name file and line. See schema/dns.v1.schema.json."
  type        = string
  nullable    = false
}

variable "catalog" {
  description = "The catalog module's outputs: `module.catalog`, whose `model` the program is handed, so the catalog is evaluated once. An object with `site`, `service_names` and `acme_names` works too (a test's fixture)."
  type        = any
  nullable    = false
}

variable "addresses" {
  description = "The addresses the records file marks `tofu`, by name: { a = [...], aaaa = [...] }. Given by a root that knows them (from a server resource); left null where only the file is read (kit dns), and those records then say what they point to instead of a value."
  type = map(object({
    a    = optional(list(string))
    aaaa = optional(list(string))
  }))
  default = null
}
