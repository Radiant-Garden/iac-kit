variable "zone" {
  description = "The zone to write, by name. It has to exist, and to be a public zone of the records file."
  type        = string
  nullable    = false
}

variable "dns" {
  description = "The dns module's outputs: `module.dns`, or an object with `zones` and `records`."
  type        = any
  nullable    = false
}
