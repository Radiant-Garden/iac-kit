# Plans the example root with a mocked provider: the catalog's two guests as
# containers on a cluster of two nodes where none exists yet. Nothing is
# asked of Proxmox.

mock_provider "proxmox" {
  mock_data "proxmox_virtual_environment_nodes" {
    defaults = { names = ["pve-01", "pve-02"] }
  }
  mock_data "proxmox_virtual_environment_containers" {
    defaults = { containers = [] }
  }
  mock_data "proxmox_file" {
    defaults = { id = "local:vztmpl/debian-13-standard_13.6-1_amd64.tar.zst" }
  }
}

run "plan" {
  command = plan

  # The datastores data source can be neither mocked nor overridden.
  override_module {
    target  = module.guests.module.datastores
    outputs = { ids = { "pve-01" = ["local", "local-lvm"], "pve-02" = ["local", "local-lvm", "tank"] } }
  }

  # The module has no outputs, so this run checks the wiring: the root plans,
  # and every precondition holds. What each container gets is asserted in the
  # module's own tests.
  assert {
    condition     = length(module.catalog.guests) == 2
    error_message = "the example catalog has two guests"
  }
}
