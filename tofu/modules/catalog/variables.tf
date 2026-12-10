variable "file" {
  description = "Path of catalog.yml, e.g. \"$${path.module}/catalog.yml\". The kit's program reads it as written, so its messages name file and line. See schema/catalog.v1.schema.json."
  type        = string
  nullable    = false
}
