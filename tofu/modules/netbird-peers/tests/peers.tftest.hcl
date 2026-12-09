# tofu test for the netbird-peers module. The provider is mocked: nothing is
# asked of NetBird.

mock_provider "netbird" {
  mock_data "netbird_peers" {
    defaults = { ids = ["peer-1"] }
  }
  mock_data "netbird_peer" {
    defaults = { dns_label = "label.peers.example.org", ip = "100.64.0.10" }
  }
}

# The mock answers the same for every name, and an override replaces a whole
# data source, not one instance of it. So "some exist, some do not" cannot be
# played here; the modules that take this module's output are tested with a
# mix, given to them directly.

run "all_enrolled" {
  command = plan

  variables {
    names = ["wiki-01-prod", "router-01"]
  }

  assert {
    condition     = jsonencode(keys(output.peers)) == jsonencode(["router-01", "wiki-01-prod"]) && length(output.missing) == 0
    error_message = "the peers that exist: ${jsonencode(keys(output.peers))}, missing ${jsonencode(output.missing)}"
  }
  assert {
    condition     = output.peers["wiki-01-prod"].dns_label == "label.peers.example.org" && output.peers["wiki-01-prod"].ip == "100.64.0.10"
    error_message = "name in the peer domain and address come from NetBird: ${jsonencode(output.peers["wiki-01-prod"])}"
  }
}

run "none_enrolled" {
  command = plan

  variables {
    names = ["wiki-01-prod", "wiki-02-prod"]
  }

  # What NetBird answers for a name nobody has: null, not an empty list.
  override_data {
    target = data.netbird_peers.named
    values = { ids = null }
  }

  assert {
    condition     = length(output.peers) == 0 && jsonencode(output.missing) == jsonencode(["wiki-01-prod", "wiki-02-prod"])
    error_message = "a name without a peer is missing, not an error: ${jsonencode(output.missing)}"
  }
}

run "two_peers_of_one_name" {
  command = plan

  variables {
    names = ["wiki-01-prod"]
  }

  override_data {
    target = data.netbird_peers.named
    values = { ids = ["peer-old", "peer-new"] }
  }

  expect_failures = [output.peers]
}

run "nobody" {
  command = plan

  variables {
    names = []
  }

  assert {
    condition     = length(output.peers) == 0 && length(output.missing) == 0
    error_message = "no names, no peers"
  }
}
