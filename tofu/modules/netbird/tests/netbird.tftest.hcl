# tofu test for the netbird module. The provider is mocked: nothing is asked
# of NetBird. A helper (tests/catalog) gives the catalog module's outputs for
# the example catalog; the peers are given directly, some enrolled, some not.

# The mock gives every resource of one type the same made-up id, and an
# override replaces a whole resource, not one instance. So each kind of group
# gets an id of its own in the runs that look at policies: the tests can then tell an app's group from a
# role's, a resource's and a general one, but not one role's group from
# another's. Which group a policy names is read from one map by the catalog's
# names (local.group_ids); that the map is right for every single group shows
# only against NetBird.
mock_provider "netbird" {}

run "catalog" {
  # apply, not plan: only an applied run hands its outputs to the runs after it.
  command = apply

  module {
    source = "./tests/catalog"
  }
}

variables {
  # Enrolled: two of the wiki's three instances, the tracker, one of two routers.
  peers = {
    "wiki-01-prod"       = { id = "peer-wiki-1" }
    "wiki-01-dev"        = { id = "peer-wiki-dev" }
    "tracker-01-staging" = { id = "peer-tracker" }
    "router-01"          = { id = "peer-router-1" }
  }
}

run "example" {
  command = apply

  override_resource {
    target = netbird_group.app
    values = { id = "id-of-an-app-group" }
  }

  override_resource {
    target = netbird_group.role
    values = { id = "id-of-a-role-group" }
  }

  override_resource {
    target = netbird_group.resource
    values = { id = "id-of-a-resource-group" }
  }

  override_resource {
    target = netbird_group.general
    values = { id = "id-of-a-created-general-group" }
  }

  override_data {
    target = data.netbird_group.general
    values = { id = "id-of-a-general-group" }
  }

  variables {
    catalog = run.catalog.catalog
  }

  # Groups
  assert {
    condition     = jsonencode(keys(netbird_group.app)) == jsonencode(["metrics", "resolver", "tracker", "wiki"]) && netbird_group.app["wiki"].name == "app-wiki"
    error_message = "a group per app, named as the catalog says: ${jsonencode({ for k, g in netbird_group.app : k => g.name })}"
  }
  assert {
    condition     = jsonencode(netbird_group.app["wiki"].peers) == jsonencode(["peer-wiki-1", "peer-wiki-dev"]) && length(netbird_group.app["metrics"].peers) == 0
    error_message = "an app's group holds the peers of its instances that have enrolled, sorted: ${jsonencode(netbird_group.app["wiki"].peers)}"
  }
  assert {
    condition = jsonencode(keys(netbird_group.role)) == jsonencode([
      "machines-admin", "machines-user", "metrics-scrape", "printer-admin", "printer-user", "resolver-user", "tracker-user", "wiki-admin", "wiki-user",
    ])
    error_message = "a group per role of every thing: ${jsonencode(keys(netbird_group.role))}"
  }
  assert {
    condition     = jsonencode(keys(data.netbird_group.general)) == jsonencode(["contractors", "staff"]) && length(netbird_group.general) == 0
    error_message = "general groups are looked up unless the root asks for one to be created"
  }

  # Policies
  assert {
    condition     = length(netbird_policy.this) == 10
    error_message = "a policy per thing, role and protocol: ${jsonencode(keys(netbird_policy.this))}"
  }
  assert {
    condition     = netbird_policy.this["wiki/user/tcp"].name == "wiki-user to app-wiki (tcp)" && netbird_policy.this["wiki/user/tcp"].rule[0].protocol == "tcp" && jsonencode(netbird_policy.this["wiki/user/tcp"].rule[0].ports) == jsonencode(["443"])
    error_message = "name, protocol and ports come from the catalog: ${jsonencode(netbird_policy.this["wiki/user/tcp"])}"
  }
  assert {
    condition     = jsonencode(netbird_policy.this["wiki/user/tcp"].rule[0].sources) == jsonencode(["id-of-a-role-group", "id-of-a-general-group"])
    error_message = "the sources are the role's own group, then the general groups it names"
  }
  assert {
    condition     = jsonencode(netbird_policy.this["wiki/admin/tcp"].rule[0].sources) == jsonencode(["id-of-a-role-group"]) && jsonencode(netbird_policy.this["wiki/admin/tcp"].rule[0].destinations) == jsonencode(["id-of-an-app-group"])
    error_message = "a role no general group holds has its own group as the only source; the destination is the app's group"
  }
  assert {
    condition     = netbird_policy.this["wiki/user/tcp"].rule[0].bidirectional == false && netbird_policy.this["wiki/user/tcp"].rule[0].action == "accept"
    error_message = "one direction only"
  }
  assert {
    condition     = netbird_policy.this["machines/admin/all"].rule[0].protocol == "all" && length(netbird_policy.this["machines/admin/all"].rule[0].ports) == 0
    error_message = "a role that opens everything has the protocol all and no ports: ${jsonencode(netbird_policy.this["machines/admin/all"].rule[0])}"
  }
  assert {
    condition     = jsonencode(netbird_policy.this["printer/user/tcp"].rule[0].destinations) == jsonencode(["id-of-a-resource-group"]) && jsonencode(netbird_policy.this["printer/user/tcp"].rule[0].sources) == jsonencode(["id-of-a-role-group", "id-of-a-general-group"])
    error_message = "the destination of a routed resource's policy is the resource's group"
  }

  # Routed things
  assert {
    condition     = jsonencode(keys(netbird_network.this)) == jsonencode(["office"])
    error_message = "a network per entry under routed"
  }
  assert {
    condition     = jsonencode(keys(netbird_network_router.this)) == jsonencode(["office/router-01"]) && netbird_network_router.this["office/router-01"].peer == "peer-router-1" && netbird_network_router.this["office/router-01"].masquerade == true
    error_message = "a router per routing peer that has enrolled: ${jsonencode(keys(netbird_network_router.this))}"
  }
  assert {
    condition     = netbird_network_resource.this["printer"].address == "192.0.2.50/32" && netbird_network_resource.this["machines"].address == "192.0.2.128/25"
    error_message = "a device is a network of one; a range stands as written"
  }
  assert {
    condition     = jsonencode(netbird_network_resource.this["printer"].groups) == jsonencode(["id-of-a-resource-group"]) && netbird_group.resource["printer"].name == "res-printer"
    error_message = "a resource is in its own group"
  }

  # What is not there yet
  assert {
    condition     = jsonencode(output.pending) == jsonencode({ instances = ["metrics-01-prod", "resolver-01-prod", "resolver-02-prod", "wiki-02-prod"], routers = ["router-02"] })
    error_message = "what has not enrolled is listed: ${jsonencode(output.pending)}"
  }
  assert {
    condition     = output.groups["staff"] == "id-of-a-general-group" && output.groups["app-wiki"] == "id-of-an-app-group" && output.groups["wiki-admin"] == "id-of-a-role-group" && output.groups["res-printer"] == "id-of-a-resource-group" && length(output.groups) == 17
    error_message = "every group of the catalog is given out by its name"
  }
  assert {
    condition     = length(netbird_setup_key.this) == 0 && output.setup_key == null
    error_message = "no setup key unless asked for"
  }
}

run "a_local_group_created" {
  command = apply

  override_resource {
    target = netbird_group.app
    values = { id = "id-of-an-app-group" }
  }

  override_resource {
    target = netbird_group.role
    values = { id = "id-of-a-role-group" }
  }

  override_resource {
    target = netbird_group.resource
    values = { id = "id-of-a-resource-group" }
  }

  override_resource {
    target = netbird_group.general
    values = { id = "id-of-a-created-general-group" }
  }

  override_data {
    target = data.netbird_group.general
    values = { id = "id-of-a-general-group" }
  }

  variables {
    catalog       = run.catalog.catalog
    create_groups = ["contractors"]
  }

  assert {
    condition     = jsonencode(keys(netbird_group.general)) == jsonencode(["contractors"]) && jsonencode(keys(data.netbird_group.general)) == jsonencode(["staff"])
    error_message = "the group asked for is created, the other looked up"
  }
  assert {
    condition     = jsonencode(netbird_policy.this["tracker/user/tcp"].rule[0].sources) == jsonencode(["id-of-a-role-group", "id-of-a-general-group", "id-of-a-created-general-group"])
    error_message = "a policy names the created group"
  }
}

run "a_directory_group_cannot_be_created" {
  command = plan

  variables {
    catalog       = run.catalog.catalog
    create_groups = ["staff"]
  }

  expect_failures = [output.groups]
}

run "setup_key" {
  command = apply

  variables {
    catalog   = run.catalog.catalog
    setup_key = { name = "example" }
  }

  assert {
    condition     = netbird_setup_key.this[0].name == "example" && netbird_setup_key.this[0].type == "reusable" && netbird_setup_key.this[0].expiry_seconds == 0 && netbird_setup_key.this[0].usage_limit == 0
    error_message = "a reusable key without limits unless said otherwise"
  }
}

run "nobody_enrolled" {
  command = plan

  variables {
    catalog = run.catalog.catalog
    peers   = {}
  }

  assert {
    condition     = length(netbird_network_router.this) == 0 && length(netbird_group.app["wiki"].peers) == 0 && length(netbird_policy.this) == 10
    error_message = "groups and policies exist before any peer does; routers follow the peers"
  }
}
