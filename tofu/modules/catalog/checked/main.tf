# The program's verdict on the catalog, checked where OpenTofu shows a broken
# file best: as "Invalid value for variable", with the kit's message, every
# broken rule on a line of its own with file and line. Nothing after this
# module is evaluated for a broken file, so that is the only error.

variable "catalog" {
  description = "The program's verdict: ok, errors (the kit's message when not ok), and the model as JSON with its form."
  type = object({
    ok     = bool
    errors = string
    model  = string
    form   = string
  })

  validation {
    condition     = var.catalog.ok
    error_message = var.catalog.errors
  }
}

output "model" {
  description = "The model as JSON, as the program gave it."
  value       = var.catalog.model
}

output "form" {
  description = "The number of the model's form."
  value       = var.catalog.form
}
