# The program's verdict on the records file, checked where OpenTofu shows a
# broken file best: as "Invalid value for variable", with the kit's message,
# every broken rule on a line of its own with file and line. Nothing after
# this module is evaluated for a broken file, so that is the only error.

variable "records" {
  description = "The program's verdict: ok, errors (the kit's message when not ok), and the list as JSON."
  type = object({
    ok     = bool
    errors = string
    model  = string
  })

  validation {
    condition     = var.records.ok
    error_message = var.records.errors
  }
}

output "model" {
  description = "The list as JSON, as the program gave it."
  value       = var.records.model
}
