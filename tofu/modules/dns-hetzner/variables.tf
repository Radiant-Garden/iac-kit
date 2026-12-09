variable "zone" {
  description = "The zone to write, by name. It has to exist, and to be a public zone of the records file."
  type        = string
  nullable    = false
}

variable "labels" {
  description = "Labels for every record set this call writes, e.g. { managed-by = \"iac-kit\" }: a person in the console then sees what is managed here. Empty: none are set."
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "dns" {
  description = "The dns module's outputs: `module.dns`, or an object with `zones` and `records`."
  type        = any
  nullable    = false
}
