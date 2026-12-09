# tofu test for the dns module, run from tofu/modules/dns.
#
# The catalog module runs first; its outputs are this module's input, as in a
# real root. "valid" compares every output with examples/dns/expected.json,
# which is checked by hand against the rules, not taken over unread.
#
# Every file in examples/dns/invalid/ has a run below that expects the output
# named in its "# expect-output:" header to fail the plan. ci/check-dns.sh
# checks the message and that this list is complete.

run "catalog" {
  # apply, not plan: only an applied run hands its outputs to the runs after it.
  # The catalog module has no resources, so nothing is created.
  command = apply

  module {
    source = "../catalog"
  }

  variables {
    catalog = yamldecode(file("../../../examples/catalog/catalog.yml"))
  }
}

run "valid" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/records.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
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

# A root that knows the addresses marked tofu: the records carry the values.
run "addresses_from_the_root" {
  command = plan

  variables {
    records   = yamldecode(file("../../../examples/dns/records.yml"))
    catalog   = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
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
}

run "addresses_from_the_root_missing" {
  command = plan

  variables {
    records   = yamldecode(file("../../../examples/dns/records.yml"))
    catalog   = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
    addresses = { web = { a = ["203.0.113.5"] } }
  }

  expect_failures = [output.addresses]
}

run "addresses_from_the_root_not_marked" {
  command = plan

  variables {
    records   = yamldecode(file("../../../examples/dns/records.yml"))
    catalog   = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
    addresses = { web = { a = ["203.0.113.5"], aaaa = ["2001:db8::5"] }, office = { a = ["203.0.113.10"] } }
  }

  expect_failures = [output.addresses]
}

run "invalid_address_empty" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/address-empty.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.addresses]
}

run "invalid_address_undeclared" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/address-undeclared.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.addresses]
}

run "invalid_address_unused" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/address-unused.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.addresses]
}

run "invalid_address_value" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/address-value.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.addresses]
}

run "invalid_addresses_list" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/addresses-list.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.zones]
}

run "invalid_catalog_name" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/catalog-name.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.records]
}

run "invalid_challenge_zone_undeclared" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/challenge-zone-undeclared.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.zones]
}

run "invalid_cname_and_other" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/cname-and-other.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.records]
}

run "invalid_cname_target" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/cname-target.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.records]
}

run "invalid_duplicate_set" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/duplicate-set.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.records]
}

run "invalid_mail_none_and_mx" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/mail-none-and-mx.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.records]
}

run "invalid_mail_unsupported" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/mail-unsupported.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.zones]
}

run "invalid_other_type" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/other-type.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.records]
}

run "invalid_public_shadows_internal" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/public-shadows-internal.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.records]
}

run "invalid_record_empty" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/record-empty.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.records]
}

run "invalid_record_name" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/record-name.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.zones]
}

run "invalid_record_value" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/record-value.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.records]
}

run "invalid_routed_address" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/routed-address.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.records]
}

run "invalid_schema_version" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/schema-version.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.zones]
}

run "invalid_ttl_type" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/ttl-type.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.records]
}

run "invalid_unknown_key" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/unknown-key.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.zones]
}

run "invalid_mx_host" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/mx-host.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.records]
}

run "invalid_acme_token" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/acme-token.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.records]
}

run "invalid_aaaa_network" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/aaaa-network.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.records]
}

# What a cloud provider calls a server's IPv6 address can be the network.
run "addresses_from_the_root_network" {
  command = plan

  variables {
    records   = yamldecode(file("../../../examples/dns/records.yml"))
    catalog   = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
    addresses = { web = { a = ["203.0.113.5"], aaaa = ["2001:db8:1234::"] } }
  }

  expect_failures = [output.records]
}

run "invalid_note_lines" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/note-lines.yml"))
    catalog = { site = run.catalog.site, service_names = run.catalog.service_names, acme_names = run.catalog.acme_names }
  }

  expect_failures = [output.records]
}

# The same module with another catalog. It comes after every run that reads
# run.catalog: tofu test keeps one state per module source, so from here on
# only this run's outputs can be read.
run "catalog_no_dns" {
  # apply, not plan: only an applied run hands its outputs to the runs after it.
  # The catalog module has no resources, so nothing is created.
  command = apply

  module {
    source = "../catalog"
  }

  variables {
    catalog = yamldecode(file("../../../examples/dns/catalogs/no-dns.yml"))
  }
}

# DNS switched off in the catalog: no internal zone, no derived record.
run "dns_off" {
  command = plan

  variables {
    records = { schema = 1, public = { "example.org" = { records = { www = { a = "203.0.113.10" } } } } }
    catalog = { site = run.catalog_no_dns.site, service_names = run.catalog_no_dns.service_names, acme_names = run.catalog_no_dns.acme_names }
  }

  assert {
    condition     = length(output.zones["internal"]) == 0 && jsonencode(keys(output.records)) == jsonencode(["public/example.org/www/A"])
    error_message = "with DNS off only the file's public records remain: ${jsonencode(keys(output.records))}"
  }
}

run "invalid_internal_without_dns" {
  command = plan

  variables {
    records = yamldecode(file("../../../examples/dns/invalid/internal-without-dns.yml"))
    catalog = { site = run.catalog_no_dns.site, service_names = run.catalog_no_dns.service_names, acme_names = run.catalog_no_dns.acme_names }
  }

  expect_failures = [output.zones]
}
