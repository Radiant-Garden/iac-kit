# Plans the example root with a mocked provider: the peer lookup, the groups
# and policies, and the internal zone wired together. Nothing is asked of
# NetBird. The mock answers "one peer" for every name.

mock_provider "netbird" {
  mock_data "netbird_peers" {
    defaults = { ids = ["peer-1"] }
  }
  mock_data "netbird_peer" {
    defaults = { dns_label = "peer.peers.example.net", ip = "100.64.0.10" }
  }
}

variables {
  netbird_token = "not-a-token"
}

run "plan" {
  command = plan

  assert {
    condition     = length(module.peers.peers) == 9 && length(module.peers.missing) == 0
    error_message = "seven instances and two routing peers are asked for: ${jsonencode(keys(module.peers.peers))}"
  }
  assert {
    condition     = length(module.netbird.policies) == 10 && length(output.pending.names) == 0
    error_message = "ten policies, and every name published when every peer is there"
  }
  assert {
    condition     = length(module.dns_internal.records) == 15
    error_message = "seven instances, five aliases, the printer, and two records of the file: ${jsonencode(keys(module.dns_internal.records))}"
  }
}
