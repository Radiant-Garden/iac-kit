# tofu test for the platform-proxmox-lxc module. The provider is mocked:
# nothing is asked of Proxmox. A helper (tests/catalog) gives the catalog
# module's outputs for the example catalog: two guests of the app resolver,
# resolver-01-prod on pve-01 with the default storage, resolver-02-prod on
# pve-02 on the datastore tank, both with start order 1.
#
# Plan runs only: under prevent_destroy an applied run passes and then fails
# when the test cleans up.
#
# The datastores data source can be neither mocked nor overridden; the module
# asks it through a module of its own (datastores/), which each run overrides:
# pve-01 has local and local-lvm, pve-02 also tank. A file-level override
# would also apply to the helper's run, which has no such module.

mock_provider "proxmox" {
  mock_data "proxmox_virtual_environment_nodes" {
    defaults = { names = ["pve-01", "pve-02"] }
  }
  # No container exists yet.
  mock_data "proxmox_virtual_environment_containers" {
    defaults = { containers = [] }
  }
  # The container's template_file_id has to look like a volume id.
  mock_data "proxmox_file" {
    defaults = { id = "local:vztmpl/debian-13-standard_13.6-1_amd64.tar.zst" }
  }
}

run "catalog" {
  # apply, not plan: only an applied run hands its outputs to the runs after it.
  # The helper creates nothing, so cleaning it up is harmless.
  command = apply

  module {
    source = "./tests/catalog"
  }
}

variables {
  catalog = run.catalog.catalog
  network = {
    bridge    = "vmbr0"
    prefix    = 24
    gateway   = "192.0.2.1"
    resolvers = ["192.0.2.2"]
  }
  template = "debian-13-standard_13.6-1_amd64.tar.zst"
  storage  = "local-lvm"
  pool     = "iac"
  ssh_keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExample ansible"]
  tags     = ["iac", "ansible"]
}

run "example" {
  command = plan

  override_module {
    target  = module.datastores
    outputs = { ids = { "pve-01" = ["local", "local-lvm"], "pve-02" = ["local", "local-lvm", "tank"] } }
  }

  assert {
    condition     = jsonencode(keys(proxmox_virtual_environment_container.this)) == jsonencode(["resolver-01-prod", "resolver-02-prod"])
    error_message = "one container per guest: ${jsonencode(keys(proxmox_virtual_environment_container.this))}"
  }
  assert {
    condition = alltrue([
      proxmox_virtual_environment_container.this["resolver-01-prod"].node_name == "pve-01",
      proxmox_virtual_environment_container.this["resolver-01-prod"].vm_id == 201,
      proxmox_virtual_environment_container.this["resolver-02-prod"].node_name == "pve-02",
      proxmox_virtual_environment_container.this["resolver-02-prod"].vm_id == 202,
    ])
    error_message = "node and vm_id come from the catalog"
  }
  assert {
    condition = alltrue([
      proxmox_virtual_environment_container.this["resolver-01-prod"].disk[0].datastore_id == "local-lvm",
      proxmox_virtual_environment_container.this["resolver-02-prod"].disk[0].datastore_id == "tank",
      proxmox_virtual_environment_container.this["resolver-01-prod"].disk[0].size == 8,
    ])
    error_message = "the guest's storage, else the module's; the app's disk size"
  }
  assert {
    condition = alltrue([
      proxmox_virtual_environment_container.this["resolver-01-prod"].cpu[0].cores == 1,
      proxmox_virtual_environment_container.this["resolver-01-prod"].memory[0].dedicated == 1024,
      proxmox_virtual_environment_container.this["resolver-01-prod"].memory[0].swap == 512,
      proxmox_virtual_environment_container.this["resolver-01-prod"].startup[0].order == 1,
    ])
    error_message = "the app's size and start order; the module's swap"
  }
  assert {
    condition     = jsonencode(proxmox_virtual_environment_container.this["resolver-01-prod"].tags) == jsonencode(["ansible", "iac", "resolver"])
    error_message = "tags sorted and each once: ${jsonencode(proxmox_virtual_environment_container.this["resolver-01-prod"].tags)}"
  }
  assert {
    condition     = proxmox_virtual_environment_container.this["resolver-01-prod"].description == "resolver: Internal DNS resolver\nFQDN: resolver-01-prod.svc.example.org\nAliases: resolver.svc.example.org\nManaged by OpenTofu"
    error_message = "app and description, FQDN, aliases, the note: ${jsonencode(proxmox_virtual_environment_container.this["resolver-01-prod"].description)}"
  }
  assert {
    condition     = proxmox_virtual_environment_container.this["resolver-02-prod"].description == "resolver: Internal DNS resolver\nFQDN: resolver-02-prod.svc.example.org\nManaged by OpenTofu"
    error_message = "no aliases line without aliases: ${jsonencode(proxmox_virtual_environment_container.this["resolver-02-prod"].description)}"
  }
  assert {
    condition = alltrue([
      proxmox_virtual_environment_container.this["resolver-01-prod"].initialization[0].hostname == "resolver-01-prod",
      proxmox_virtual_environment_container.this["resolver-01-prod"].initialization[0].ip_config[0].ipv4[0].address == "192.0.2.11/24",
      proxmox_virtual_environment_container.this["resolver-01-prod"].initialization[0].ip_config[0].ipv4[0].gateway == "192.0.2.1",
      proxmox_virtual_environment_container.this["resolver-01-prod"].initialization[0].dns[0].domain == "svc.example.org",
      jsonencode(proxmox_virtual_environment_container.this["resolver-01-prod"].initialization[0].dns[0].servers) == jsonencode(["192.0.2.2"]),
      proxmox_virtual_environment_container.this["resolver-01-prod"].network_interface[0].bridge == "vmbr0",
    ])
    error_message = "hostname, address, gateway, search domain, resolvers, bridge"
  }
  assert {
    condition = alltrue([
      proxmox_virtual_environment_container.this["resolver-01-prod"].unprivileged,
      proxmox_virtual_environment_container.this["resolver-01-prod"].features[0].nesting,
      proxmox_virtual_environment_container.this["resolver-01-prod"].start_on_boot,
      proxmox_virtual_environment_container.this["resolver-01-prod"].started,
      proxmox_virtual_environment_container.this["resolver-01-prod"].pool_id == "iac",
      proxmox_virtual_environment_container.this["resolver-01-prod"].operating_system[0].type == "debian",
    ])
    error_message = "unprivileged, nesting, started and started on boot, in the pool, Debian"
  }
}

# The guests exist already, where the catalog says: nothing refused.
run "existing" {
  command = plan

  override_module {
    target  = module.datastores
    outputs = { ids = { "pve-01" = ["local", "local-lvm"], "pve-02" = ["local", "local-lvm", "tank"] } }
  }

  override_data {
    target = data.proxmox_virtual_environment_containers.cluster
    values = { containers = [
      { name = "resolver-01-prod", node_name = "pve-01", vm_id = 201, status = "running", tags = [], template = false },
      { name = "resolver-02-prod", node_name = "pve-02", vm_id = 202, status = "running", tags = [], template = false },
      { name = "something-else", node_name = "pve-01", vm_id = 300, status = "running", tags = [], template = false },
    ] }
  }

  assert {
    condition     = length(proxmox_virtual_environment_container.this) == 2
    error_message = "both guests planned"
  }
}

run "vm_id_taken" {
  command = plan

  override_module {
    target  = module.datastores
    outputs = { ids = { "pve-01" = ["local", "local-lvm"], "pve-02" = ["local", "local-lvm", "tank"] } }
  }

  override_data {
    target = data.proxmox_virtual_environment_containers.cluster
    values = { containers = [{ name = "made-by-hand", node_name = "pve-01", vm_id = 201, status = "running", tags = [], template = false }] }
  }

  expect_failures = [proxmox_virtual_environment_container.this]
}

run "on_another_node" {
  command = plan

  override_module {
    target  = module.datastores
    outputs = { ids = { "pve-01" = ["local", "local-lvm"], "pve-02" = ["local", "local-lvm", "tank"] } }
  }

  override_data {
    target = data.proxmox_virtual_environment_containers.cluster
    values = { containers = [{ name = "resolver-01-prod", node_name = "pve-02", vm_id = 201, status = "running", tags = [], template = false }] }
  }

  expect_failures = [proxmox_virtual_environment_container.this]
}

run "node_missing" {
  command = plan

  override_module {
    target  = module.datastores
    outputs = { ids = { "pve-01" = ["local", "local-lvm"], "pve-02" = ["local", "local-lvm", "tank"] } }
  }

  override_data {
    target = data.proxmox_virtual_environment_nodes.cluster
    values = { names = ["pve-01"] }
  }

  expect_failures = [proxmox_virtual_environment_container.this]
}

run "storage_missing" {
  command = plan

  override_module {
    target  = module.datastores
    outputs = { ids = { "pve-01" = ["local", "local-lvm"], "pve-02" = ["local", "local-lvm"] } }
  }

  expect_failures = [proxmox_virtual_environment_container.this]
}

run "address_outside" {
  command = plan

  override_module {
    target  = module.datastores
    outputs = { ids = { "pve-01" = ["local", "local-lvm"], "pve-02" = ["local", "local-lvm", "tank"] } }
  }

  variables {
    network = { bridge = "vmbr0", prefix = 24, gateway = "198.51.100.1" }
  }

  expect_failures = [proxmox_virtual_environment_container.this]
}

# A catalog without guests: nothing is made, and Proxmox is not asked.
run "no_guests" {
  command = plan

  override_module {
    target  = module.datastores
    outputs = { ids = { "pve-01" = ["local", "local-lvm"], "pve-02" = ["local", "local-lvm", "tank"] } }
  }

  variables {
    catalog = {
      site      = run.catalog.catalog.site
      apps      = run.catalog.catalog.apps
      instances = run.catalog.catalog.instances
      guests    = {}
    }
  }

  assert {
    condition     = length(proxmox_virtual_environment_container.this) == 0 && length(data.proxmox_virtual_environment_nodes.cluster) == 0 && length(data.proxmox_file.template) == 0
    error_message = "no guests, no containers, no look-ups"
  }
}

run "no_key" {
  command = plan

  override_module {
    target  = module.datastores
    outputs = { ids = { "pve-01" = ["local", "local-lvm"], "pve-02" = ["local", "local-lvm", "tank"] } }
  }

  variables {
    ssh_keys = []
  }

  expect_failures = [var.ssh_keys]
}

run "tag_form" {
  command = plan

  override_module {
    target  = module.datastores
    outputs = { ids = { "pve-01" = ["local", "local-lvm"], "pve-02" = ["local", "local-lvm", "tank"] } }
  }

  variables {
    tags = ["IaC"]
  }

  expect_failures = [var.tags]
}
