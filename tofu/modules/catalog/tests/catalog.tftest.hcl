# tofu test for the catalog module, run from tofu/modules/catalog.
#
# "valid" compares every output with examples/catalog/expected.json, which is
# checked by hand against the rules, not taken over from the module unread. jsonencode() on both sides compares values
# and ignores list/tuple and map/object type differences.
#
# Every catalog in examples/catalog/invalid/ has a run below that expects the
# output named in its "# expect-output:" header to fail the plan.
# ci/check-examples.sh checks the message and that this list is
# complete.

run "valid" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/catalog.yml"))
  }

  assert {
    condition     = jsonencode(output.site) == jsonencode(jsondecode(file("../../../examples/catalog/expected.json")).site)
    error_message = "output.site differs from expected.json: ${jsonencode(output.site)}"
  }
  assert {
    condition     = jsonencode(output.apps) == jsonencode(jsondecode(file("../../../examples/catalog/expected.json")).apps)
    error_message = "output.apps differs from expected.json: ${jsonencode(output.apps)}"
  }
  assert {
    condition     = jsonencode(output.instances) == jsonencode(jsondecode(file("../../../examples/catalog/expected.json")).instances)
    error_message = "output.instances differs from expected.json: ${jsonencode(output.instances)}"
  }
  assert {
    condition     = jsonencode(output.service_names) == jsonencode(jsondecode(file("../../../examples/catalog/expected.json")).service_names)
    error_message = "output.service_names differs from expected.json: ${jsonencode(output.service_names)}"
  }
  assert {
    condition     = jsonencode(output.acme_names) == jsonencode(jsondecode(file("../../../examples/catalog/expected.json")).acme_names)
    error_message = "output.acme_names differs from expected.json: ${jsonencode(output.acme_names)}"
  }
  assert {
    condition     = jsonencode(output.policies) == jsonencode(jsondecode(file("../../../examples/catalog/expected.json")).policies)
    error_message = "output.policies differs from expected.json: ${jsonencode(output.policies)}"
  }
  assert {
    condition     = jsonencode(output.groups) == jsonencode(jsondecode(file("../../../examples/catalog/expected.json")).groups)
    error_message = "output.groups differs from expected.json: ${jsonencode(output.groups)}"
  }
  assert {
    condition     = jsonencode(output.routed) == jsonencode(jsondecode(file("../../../examples/catalog/expected.json")).routed)
    error_message = "output.routed differs from expected.json: ${jsonencode(output.routed)}"
  }
  assert {
    condition     = jsonencode(output.guests) == jsonencode(jsondecode(file("../../../examples/catalog/expected.json")).guests)
    error_message = "output.guests differs from expected.json: ${jsonencode(output.guests)}"
  }
  assert {
    condition     = jsonencode(output.conventions) == jsonencode(jsondecode(file("../../../examples/catalog/expected.json")).conventions)
    error_message = "output.conventions differs from expected.json: ${jsonencode(output.conventions)}"
  }
  assert {
    condition     = jsonencode(output.sign_in) == jsonencode(jsondecode(file("../../../examples/catalog/expected.json")).sign_in)
    error_message = "output.sign_in differs from expected.json: ${jsonencode(output.sign_in)}"
  }
}

run "invalid_access_empty" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/access-empty.yml"))
  }

  expect_failures = [output.policies]
}

run "invalid_access_list" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/access-list.yml"))
  }

  expect_failures = [output.policies]
}

run "invalid_alias_duplicate" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/alias-duplicate.yml"))
  }

  expect_failures = [output.service_names]
}

run "invalid_alias_is_instance" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/alias-is-instance.yml"))
  }

  expect_failures = [output.service_names]
}

run "invalid_alias_label_length" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/alias-label-length.yml"))
  }

  expect_failures = [output.service_names]
}

run "invalid_alias_name" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/alias-name.yml"))
  }

  expect_failures = [output.service_names]
}

run "invalid_alias_target_empty" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/alias-target-empty.yml"))
  }

  expect_failures = [output.service_names]
}

run "invalid_alias_target" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/alias-target.yml"))
  }

  expect_failures = [output.service_names]
}

run "invalid_app_bare" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/app-bare.yml"))
  }

  expect_failures = [output.site]
}

run "invalid_app_name" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/app-name.yml"))
  }

  expect_failures = [output.apps]
}

run "invalid_compose_project_duplicate" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/compose-project-duplicate.yml"))
  }

  expect_failures = [output.instances]
}

run "invalid_compose_project_format" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/compose-project-format.yml"))
  }

  expect_failures = [output.instances]
}

run "invalid_convention_alias_name" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/convention-alias-name.yml"))
  }

  expect_failures = [output.conventions]
}

run "invalid_convention_environment" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/convention-environment.yml"))
  }

  expect_failures = [output.conventions]
}

run "invalid_environment_name" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/environment-name.yml"))
  }

  expect_failures = [output.site]
}

run "invalid_environments_empty" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/environments-empty.yml"))
  }

  expect_failures = [output.site]
}

run "invalid_group_name_collision" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/group-name-collision.yml"))
  }

  expect_failures = [output.groups]
}

run "invalid_group_origin" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/group-origin.yml"))
  }

  expect_failures = [output.groups]
}

run "invalid_group_undeclared" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/group-undeclared.yml"))
  }

  expect_failures = [output.groups]
}

run "invalid_group_unused" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/group-unused.yml"))
  }

  expect_failures = [output.groups]
}

run "invalid_groups_list" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/groups-list.yml"))
  }

  expect_failures = [output.groups]
}

run "invalid_guest_host_fields" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/guest-host-fields.yml"))
  }

  expect_failures = [output.instances]
}

run "invalid_guest_ip" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/guest-ip.yml"))
  }

  expect_failures = [output.guests]
}

run "invalid_guest_networks" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/guest-networks.yml"))
  }

  expect_failures = [output.instances]
}

run "invalid_guest_platform" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/guest-platform.yml"))
  }

  expect_failures = [output.guests]
}

run "invalid_host_and_guest" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/host-and-guest.yml"))
  }

  expect_failures = [output.instances]
}

run "invalid_host_missing" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/host-missing.yml"))
  }

  expect_failures = [output.instances]
}

run "invalid_instance_duplicate" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/instance-duplicate.yml"))
  }

  expect_failures = [output.instances]
}

run "invalid_instance_name" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/instance-name.yml"))
  }

  expect_failures = [output.instances]
}

run "invalid_instances_list" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/instances-list.yml"))
  }

  expect_failures = [output.instances]
}

run "invalid_ip_duplicate" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/ip-duplicate.yml"))
  }

  expect_failures = [output.guests]
}

run "invalid_label_length" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/label-length.yml"))
  }

  expect_failures = [output.service_names]
}

run "invalid_missing_key" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/missing-key.yml"))
  }

  expect_failures = [output.site]
}

run "invalid_null_entry" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/null-entry.yml"))
  }

  expect_failures = [output.site]
}

run "invalid_port_format" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/port-format.yml"))
  }

  expect_failures = [output.policies]
}

run "invalid_port_range" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/port-range.yml"))
  }

  expect_failures = [output.policies]
}

run "invalid_ports_all_app" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/ports-all-app.yml"))
  }

  expect_failures = [output.policies]
}

run "invalid_ports_all_mixed" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/ports-all-mixed.yml"))
  }

  expect_failures = [output.policies]
}

run "invalid_ports_empty" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/ports-empty.yml"))
  }

  expect_failures = [output.policies]
}

run "invalid_provider_unsupported" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/provider-unsupported.yml"))
  }

  expect_failures = [output.site]
}

run "invalid_redirect_path" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/redirect-path.yml"))
  }

  expect_failures = [output.sign_in]
}

run "invalid_repeated_entry" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/repeated-entry.yml"))
  }

  expect_failures = [output.policies]
}

run "invalid_resource_address_and_range" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/resource-address-and-range.yml"))
  }

  expect_failures = [output.routed]
}

run "invalid_resource_address_duplicate" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/resource-address-duplicate.yml"))
  }

  expect_failures = [output.routed]
}

run "invalid_resource_address" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/resource-address.yml"))
  }

  expect_failures = [output.routed]
}

run "invalid_resource_duplicate" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/resource-duplicate.yml"))
  }

  expect_failures = [output.routed]
}

run "invalid_resource_name_taken" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/resource-name-taken.yml"))
  }

  expect_failures = [output.routed]
}

run "invalid_resource_range" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/resource-range.yml"))
  }

  expect_failures = [output.routed]
}

run "invalid_role_name" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/role-name.yml"))
  }

  expect_failures = [output.policies]
}

run "invalid_role_namespace" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/role-namespace.yml"))
  }

  expect_failures = [output.site]
}

run "invalid_routed_empty" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/routed-empty.yml"))
  }

  expect_failures = [output.routed]
}

run "invalid_routed_list" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/routed-list.yml"))
  }

  expect_failures = [output.routed]
}

run "invalid_routed_name" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/routed-name.yml"))
  }

  expect_failures = [output.routed]
}

run "invalid_routers_repeat" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/routers-repeat.yml"))
  }

  expect_failures = [output.routed]
}

run "invalid_schema_version" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/schema-version.yml"))
  }

  expect_failures = [output.site]
}

run "invalid_sign_in_duplicate" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/sign-in-duplicate.yml"))
  }

  expect_failures = [output.sign_in]
}

run "invalid_sign_in_without_identity" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/sign-in-without-identity.yml"))
  }

  expect_failures = [output.sign_in]
}

run "invalid_unknown_key" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/unknown-key.yml"))
  }

  expect_failures = [output.site]
}

run "invalid_upstream_format" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/upstream-format.yml"))
  }

  expect_failures = [output.instances]
}

run "invalid_upstream_port" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/upstream-port.yml"))
  }

  expect_failures = [output.instances]
}

run "invalid_upstream_without_acme" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/upstream-without-acme.yml"))
  }

  expect_failures = [output.instances]
}

run "invalid_vm_id_duplicate" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/vm-id-duplicate.yml"))
  }

  expect_failures = [output.guests]
}

run "invalid_vm_id" {
  command = plan

  variables {
    catalog = yamldecode(file("../../../examples/catalog/invalid/vm-id.yml"))
  }

  expect_failures = [output.guests]
}
