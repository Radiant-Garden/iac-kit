variable "names" {
  description = "The peers to look up, by name: instance names, and the names of routing peers."
  type        = set(string)
  nullable    = false
}
