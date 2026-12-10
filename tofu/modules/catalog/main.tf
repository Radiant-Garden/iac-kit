# The kit's program checks the catalog and derives the model; this module
# starts it and hands the model to OpenTofu. Every rule, and every value
# derived from the file, is in the program (internal/catalog), not here.
#
# The program comes from this module's own checkout of the kit (bin/kit
# builds it on first use), so the tag that pins this module pins the program.
# It reads the file and nothing else: no network, no environment. For a
# broken catalog the program answers a verdict, not a failure, and checked/
# turns it into "Invalid value for variable" with the kit's message, every
# broken rule on a line of its own. "External Program Execution Failed" is
# left for a fault of the program itself.

data "external" "catalog" {
  program = ["${path.module}/../../../bin/kit", "tofu", "catalog"]
  query = {
    file = abspath(var.file)
    # As the root wrote it: what messages name.
    shown = var.file
  }
}

# A root's test may stand in for the program with a fixture of only model
# and form; that is a valid catalog.
locals {
  verdict = {
    ok     = try(data.external.catalog.result.ok, "true") == "true"
    errors = try(data.external.catalog.result.errors, "")
    model  = data.external.catalog.result.model
    form   = try(data.external.catalog.result.form, "")
  }
}

module "checked" {
  source  = "./checked"
  catalog = local.verdict
}

locals {
  model = jsondecode(module.checked.model)
}
