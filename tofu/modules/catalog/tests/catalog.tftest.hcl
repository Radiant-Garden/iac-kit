# tofu test for the catalog module, run from tofu/modules/catalog, with the
# real program.
#
# Every output equals examples/catalog/expected.json, which is checked by hand
# against the rules. jsonencode() on both sides compares values and ignores
# list/tuple and map/object type differences. The rules themselves, and every
# invalid catalog, are tested by `go test ./internal/catalog`.

run "valid" {
  command = plan

  variables {
    file = "../../../examples/catalog/catalog.yml"
  }

  assert {
    condition = alltrue([
      for k, v in jsondecode(file("../../../examples/catalog/expected.json")) :
      jsonencode(v) == jsonencode({
        site       = output.site, apps = output.apps, instances = output.instances, service_names = output.service_names,
        acme_names = output.acme_names, policies = output.policies, groups = output.groups, routed = output.routed,
        guests     = output.guests, sign_in = output.sign_in, conventions = output.conventions,
      }[k])
    ])
    error_message = "an output differs from expected.json"
  }
  assert {
    condition     = output.model.form == "1" && jsonencode(jsondecode(output.model.json)) == jsonencode(jsondecode(file("../../../examples/catalog/expected.json")))
    error_message = "output.model differs from expected.json"
  }
}

# A fixture in place of the program, as a root's own tests can do it.
run "fixture" {
  command = plan

  override_data {
    target = data.external.catalog
    values = {
      result = {
        model = "{\"site\":{\"domains\":{\"services\":\"svc.example.org\"}},\"apps\":{},\"instances\":{},\"service_names\":{},\"acme_names\":{},\"policies\":{},\"groups\":{\"general\":{},\"roles\":{}},\"routed\":{\"networks\":{},\"resources\":{}},\"guests\":{},\"sign_in\":{},\"conventions\":{\"alias_names\":null}}"
        form  = "1"
      }
    }
  }

  variables {
    file = "does-not-matter.yml"
  }

  assert {
    condition     = output.site.domains.services == "svc.example.org"
    error_message = "the fixture did not reach the outputs"
  }
}

# A broken catalog: the program's verdict is not ok, and checked/ fails its
# variable with the kit's message ("Invalid value for variable"). A run
# cannot expect a failure of a module, so this runs checked/ on its own;
# ci/check-frame.sh plans a root with a broken catalog and reads the error.
run "broken" {
  command = plan

  module {
    source = "./checked"
  }

  variables {
    catalog = {
      ok     = false
      errors = "Catalog: app names must be DNS labels: Wiki. (catalog.yml:31)"
      model  = "null"
      form   = ""
    }
  }

  expect_failures = [var.catalog]
}
