variable "config" {
  description = "The decoded .sops.yaml, e.g. yamldecode(file(\".sops.yaml\"))."
  type        = any
  nullable    = false
}

variable "paths" {
  description = "Every file under the directory of .sops.yaml, relative to it (e.g. from `git ls-files`)."
  type        = list(string)
  nullable    = false
}

variable "marked" {
  description = "Files among `paths` that carry SOPS metadata (a `mac`), whatever their name. They are read as well, so an encrypted file that no rule covers is found."
  type        = list(string)
  default     = []
  nullable    = false
}

variable "contents" {
  description = "Content of each file in the output `candidates`, by path; null when the file can't be read as text. The module reads no file itself."
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "changed" {
  description = "When each value last changed: path => key => date (YYYY-MM-DD), e.g. from `git blame`. Missing entries give `changed = null`."
  type        = map(map(string))
  default     = {}
  nullable    = false
}

variable "enforce" {
  description = "false evaluates without the rules: for lookups in a register that is still incomplete. The outputs then hold whatever could be derived (null where something is missing)."
  type        = bool
  default     = true
  nullable    = false
}
