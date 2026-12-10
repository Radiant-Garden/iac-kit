# Plans the example root with mocked providers: the peers looked up, and the
# same records written to both servers. Nothing is asked of NetBird or
# PowerDNS. The mock answers "one peer" for every name, so every instance
# counts as enrolled.

mock_provider "netbird" {
  mock_data "netbird_peers" {
    defaults = { ids = ["peer-1"] }
  }
  mock_data "netbird_peer" {
    defaults = { dns_label = "peer.peers.example.net", ip = "100.64.0.10" }
  }
}

mock_provider "powerdns" {
  alias = "resolver_01"
}

mock_provider "powerdns" {
  alias = "resolver_02"
}

variables {
  netbird_token     = "not-a-token"
  powerdns_api_keys = { "resolver-01-prod" = "not-a-key", "resolver-02-prod" = "not-a-key" }
}

run "plan" {
  command = plan

  assert {
    condition     = length(output.waiting.incomplete) == 0 && length(output.waiting.pending) == 0
    error_message = "every peer enrolled: nothing waits"
  }
}
