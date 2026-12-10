# tofu test for the dns module, run from tofu/modules/dns, with the real
# program.
#
# "valid" compares every output with examples/dns/expected.json, which is
# checked by hand, not taken over from the program unread. The rules on the
# file, and every invalid file in examples/dns/invalid/, are tested by
# `go test ./internal/records`. What is tested here is what this module
# does itself: binding the addresses a root gives, and its two rules on them.

run "catalog" {
  # apply, not plan: only an applied run hands its outputs to the runs after it.
  # The catalog module has no resources, so nothing is created.
  command = apply

  module {
    source = "../catalog"
  }

  variables {
    file = "../../../examples/catalog/catalog.yml"
  }
}

run "valid" {
  command = plan

  variables {
    file    = "../../../examples/dns/records.yml"
    catalog = { model = run.catalog.model }
  }

  assert {
    condition     = jsonencode(output.zones) == jsonencode(jsondecode(file("../../../examples/dns/expected.json")).zones)
    error_message = "output.zones differs from expected.json: ${jsonencode(output.zones)}"
  }
  assert {
    condition     = jsonencode(output.addresses) == jsonencode(jsondecode(file("../../../examples/dns/expected.json")).addresses)
    error_message = "output.addresses differs from expected.json: ${jsonencode(output.addresses)}"
  }
  assert {
    condition     = jsonencode(output.records) == jsonencode(jsondecode(file("../../../examples/dns/expected.json")).records)
    error_message = "output.records differs from expected.json: ${jsonencode(output.records)}"
  }
}

# The catalog as an object of the three outputs the module reads, as a root's
# test may hand it: the same list.
run "catalog_as_outputs" {
  command = plan

  variables {
    file    = "../../../examples/dns/records.yml"
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  assert {
    condition     = jsonencode(output.records) == jsonencode(jsondecode(file("../../../examples/dns/expected.json")).records)
    error_message = "output.records differs from expected.json: ${jsonencode(output.records)}"
  }
}

# A root that knows the addresses marked tofu: the records carry the values.
run "addresses_from_the_root" {
  command = plan

  variables {
    file      = "../../../examples/dns/records.yml"
    catalog   = { model = run.catalog.model }
    addresses = jsondecode(file("../../../examples/dns/addresses.json"))
  }

  assert {
    condition     = jsonencode(output.records["public/example.org/www/A"].values) == jsonencode(["203.0.113.5"])
    error_message = "www A should carry the root's address: ${jsonencode(output.records["public/example.org/www/A"])}"
  }
  assert {
    condition     = jsonencode(output.records["public/example.org/@/AAAA"].values) == jsonencode(["2001:db8::5"])
    error_message = "the apex AAAA should carry the root's address: ${jsonencode(output.records["public/example.org/@/AAAA"])}"
  }
  assert {
    condition     = output.records["public/example.org/www/A"].to == "web"
    error_message = "www A should still say which address it points to"
  }
  assert {
    condition     = jsonencode(output.addresses.web) == jsonencode({ a = ["203.0.113.5"], aaaa = ["2001:db8::5"], tofu = ["a", "aaaa"] })
    error_message = "the address should carry the root's values: ${jsonencode(output.addresses.web)}"
  }
  assert {
    condition     = jsonencode(output.records["internal/svc.example.org/nas/A"].values) == jsonencode(["192.0.2.60"])
    error_message = "an address stated in the file keeps its value: ${jsonencode(output.records["internal/svc.example.org/nas/A"])}"
  }
}

run "addresses_from_the_root_missing" {
  command = plan

  variables {
    file      = "../../../examples/dns/records.yml"
    catalog   = { model = run.catalog.model }
    addresses = { web = { a = ["203.0.113.5"] } }
  }

  expect_failures = [output.addresses]
}

run "addresses_from_the_root_not_marked" {
  command = plan

  variables {
    file      = "../../../examples/dns/records.yml"
    catalog   = { model = run.catalog.model }
    addresses = { web = { a = ["203.0.113.5"], aaaa = ["2001:db8::5"] }, office = { a = ["203.0.113.10"] } }
  }

  expect_failures = [output.addresses]
}

# What a cloud provider calls a server's IPv6 address can be the network.
run "addresses_from_the_root_network" {
  command = plan

  variables {
    file      = "../../../examples/dns/records.yml"
    catalog   = { model = run.catalog.model }
    addresses = { web = { a = ["203.0.113.5"], aaaa = ["2001:db8:1234::"] } }
  }

  expect_failures = [output.records]
}

# A fixture in place of the program, as a root's own tests can do it.
run "fixture" {
  command = plan

  override_data {
    target = data.external.dns
    values = {
      result = {
        model = "{\"zones\":{\"public\":{\"example.org\":{\"mail\":null}},\"internal\":{}},\"addresses\":{\"web\":{\"a\":null,\"aaaa\":null,\"tofu\":[\"a\"]}},\"records\":{\"public/example.org/www/A\":{\"horizon\":\"public\",\"zone\":\"example.org\",\"name\":\"www\",\"fqdn\":\"www.example.org\",\"type\":\"A\",\"values\":null,\"to\":\"web\",\"ttl\":null,\"source\":\"records\",\"detail\":\"address web\",\"note\":null,\"protect\":false}}}"
      }
    }
  }

  variables {
    file      = "does-not-matter.yml"
    catalog   = { model = run.catalog.model }
    addresses = { web = { a = ["203.0.113.5"] } }
  }

  assert {
    condition     = jsonencode(output.records["public/example.org/www/A"].values) == jsonencode(["203.0.113.5"])
    error_message = "the fixture's record should carry the root's address: ${jsonencode(output.records)}"
  }
}

# The same module with another catalog. It comes after every run that reads
# run.catalog: tofu test keeps one state per module source, so from here on
# only this run's outputs can be read.
run "catalog_no_dns" {
  command = apply

  module {
    source = "../catalog"
  }

  variables {
    file = "../../../examples/dns/catalogs/no-dns.yml"
  }
}

# DNS switched off in the catalog: no internal zone, no derived record.
run "dns_off" {
  command = plan

  variables {
    file    = "tests/dns-off.yml"
    catalog = { model = run.catalog_no_dns.model }
  }

  assert {
    condition     = length(output.zones["internal"]) == 0 && jsonencode(keys(output.records)) == jsonencode(["public/example.org/www/A"])
    error_message = "with DNS off only the file's public records remain: ${jsonencode(keys(output.records))}"
  }
}

# A broken file: checked/ fails its variable with the kit's message. A run
# cannot expect a failure of a module, so this runs checked/ on its own;
# ci/check-frame.sh plans a root with a broken file and reads the error.
run "broken" {
  command = plan

  module {
    source = "./checked"
  }

  variables {
    records = {
      ok     = false
      errors = "DNS: a name with a CNAME has no other record: www. (records.yml:9)"
      model  = "null"
    }
  }

  expect_failures = [var.records]
}
