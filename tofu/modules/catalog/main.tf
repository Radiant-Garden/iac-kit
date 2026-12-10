# The kit's program checks the catalog and derives the model; this module
# starts it and hands the model to OpenTofu. Every rule, and every value
# derived from the file, is in the program (internal/catalog), not here.
#
# The program comes from this module's own checkout of the kit (bin/kit
# builds it on first use), so the tag that pins this module pins the program.
# It reads the file and nothing else: no network, no environment. A broken
# catalog fails the plan under "External Program Execution Failed", with
# every broken rule on a line of its own.

data "external" "catalog" {
  program = ["${path.module}/../../../bin/kit", "tofu", "catalog"]
  query = {
    file = abspath(var.file)
  }
}

locals {
  model = jsondecode(data.external.catalog.result.model)
}
