# tofu test for the dns-netbird-zone module. The provider is mocked: nothing
# is asked of NetBird. A helper (tests/list) gives the list of the dns module
# for the examples; the peers are given directly, some enrolled, some not.

mock_provider "netbird" {}

run "list" {
  # apply, not plan: only an applied run hands its outputs to the runs after it.
  command = apply

  module {
    source = "./tests/list"
  }
}

variables {
  zone                = "svc.example.org"
  distribution_groups = ["group-staff"]
  # Enrolled: the wiki's first prod instance and its dev instance.
  peers = {
    "wiki-01-prod" = { dns_label = "wiki-01-prod.peers.example.net" }
    "wiki-01-dev"  = { dns_label = "wiki-01-dev-1.peers.example.net" }
  }
}

run "example" {
  command = plan

  variables {
    dns = { zones = run.list.zones, records = run.list.records }
  }

  assert {
    condition     = netbird_dns_zone.this.domain == "svc.example.org" && netbird_dns_zone.this.name == "svc.example.org" && netbird_dns_zone.this.enable_search_domain == false && jsonencode(netbird_dns_zone.this.distribution_groups) == jsonencode(["group-staff"])
    error_message = "the zone is the services domain, resolved by the groups given"
  }
  assert {
    condition = jsonencode(keys(netbird_dns_record.this)) == jsonencode([
      "docs/CNAME", "files/CNAME", "nas/A", "nas/AAAA", "printer/A", "scanner/A", "wiki-01-dev/CNAME", "wiki-01-prod/CNAME", "wiki-dev/CNAME", "wiki/CNAME",
    ])
    error_message = "what has a value is written; an instance without a peer, and what points at it, is not: ${jsonencode(keys(netbird_dns_record.this))}"
  }
  assert {
    condition     = netbird_dns_record.this["wiki-01-prod/CNAME"].name == "wiki-01-prod.svc.example.org" && netbird_dns_record.this["wiki-01-prod/CNAME"].content == "wiki-01-prod.peers.example.net"
    error_message = "an instance name points at its peer's name in the peer domain"
  }
  assert {
    condition     = netbird_dns_record.this["wiki-01-dev/CNAME"].content == "wiki-01-dev-1.peers.example.net"
    error_message = "the peer's name is taken as NetBird gives it, not made from the instance name"
  }
  assert {
    condition     = netbird_dns_record.this["wiki/CNAME"].content == "wiki-01-prod.svc.example.org" && netbird_dns_record.this["docs/CNAME"].content == "wiki.svc.example.org"
    error_message = "an alias points at its instance, and a CNAME of the file at the name it states"
  }
  assert {
    condition     = netbird_dns_record.this["printer/A"].content == "192.0.2.50" && netbird_dns_record.this["nas/AAAA"].content == "2001:db8::60" && netbird_dns_record.this["scanner/A"].type == "A"
    error_message = "a routed device and the file's own records are written with their addresses"
  }
  assert {
    condition     = alltrue([for r in netbird_dns_record.this : r.ttl == 300])
    error_message = "the default TTL where the list states none"
  }
  assert {
    condition = jsonencode(output.pending) == jsonencode([
      "metrics-01-prod.svc.example.org", "resolver-01-prod.svc.example.org", "resolver-02-prod.svc.example.org", "resolver.svc.example.org",
      "tracker-01-staging.svc.example.org", "tracker-staging.svc.example.org", "wiki-02-prod.svc.example.org", "wiki-next.svc.example.org",
    ])
    error_message = "what is not published yet is listed, aliases of such instances included: ${jsonencode(output.pending)}"
  }
}

run "nobody_enrolled" {
  command = plan

  variables {
    dns   = { zones = run.list.zones, records = run.list.records }
    peers = {}
  }

  assert {
    condition     = jsonencode(keys(netbird_dns_record.this)) == jsonencode(["files/CNAME", "nas/A", "nas/AAAA", "printer/A", "scanner/A"])
    error_message = "without any peer only what needs none is written; a CNAME at an alias of an unpublished instance goes too: ${jsonencode(keys(netbird_dns_record.this))}"
  }
  assert {
    condition     = contains(output.pending, "docs.svc.example.org") && contains(output.pending, "wiki.svc.example.org")
    error_message = "what points at a name that is not written is pending as well: ${jsonencode(output.pending)}"
  }
}

# CNAME chains of every length, through the real program (tests/chain): the
# program says which instance each name ends at, and the driver leaves out
# what ends at an instance without a peer. The old driver followed three
# steps; five, and one from another zone, are left out too.
run "chain_list" {
  command = apply

  module {
    source = "./tests/chain"
  }
}

run "chain" {
  command = plan

  variables {
    dns   = { zones = run.chain_list.zones, records = run.chain_list.records }
    peers = { "wiki-02-prod" = { dns_label = "wiki-02-prod.peers.example.net" } }
  }

  assert {
    condition     = jsonencode(keys(netbird_dns_record.this)) == jsonencode(["outside/CNAME", "ready/CNAME", "wiki-02-prod/CNAME", "wiki-next/CNAME"])
    error_message = "only what ends at an enrolled peer, or at no instance, is written: ${jsonencode(keys(netbird_dns_record.this))}"
  }
  assert {
    condition = jsonencode(output.pending) == jsonencode([
      "five.svc.example.org", "four.svc.example.org", "three.svc.example.org", "two.svc.example.org", "wiki-01-prod.svc.example.org", "wiki.svc.example.org",
    ])
    error_message = "two, three and five steps from an instance without a peer are pending: ${jsonencode(output.pending)}"
  }
}

run "chain_other_zone" {
  command = plan

  variables {
    zone  = "lab.example.org"
    dns   = { zones = run.chain_list.zones, records = run.chain_list.records }
    peers = { "wiki-02-prod" = { dns_label = "wiki-02-prod.peers.example.net" } }
  }

  assert {
    condition     = length(netbird_dns_record.this) == 0 && jsonencode(output.pending) == jsonencode(["far.lab.example.org"])
    error_message = "a CNAME from another zone at a name that ends at an instance without a peer is pending: ${jsonencode(output.pending)}"
  }
}

run "chain_enrolled" {
  command = plan

  variables {
    zone = "lab.example.org"
    dns  = { zones = run.chain_list.zones, records = run.chain_list.records }
    peers = {
      "wiki-01-prod" = { dns_label = "wiki-01-prod.peers.example.net" }
      "wiki-02-prod" = { dns_label = "wiki-02-prod.peers.example.net" }
    }
  }

  assert {
    condition     = netbird_dns_record.this["far/CNAME"].content == "five.svc.example.org" && length(output.pending) == 0
    error_message = "once the peer has enrolled, the far end of the chain is written as it is stated"
  }
}

run "zone_not_internal" {
  command = plan

  variables {
    zone = "example.org"
    dns  = { zones = run.list.zones, records = run.list.records }
  }

  expect_failures = [output.records]
}

run "peer_domain_inside_the_zone" {
  command = plan

  variables {
    dns   = { zones = run.list.zones, records = run.list.records }
    peers = { "wiki-01-prod" = { dns_label = "wiki-01-prod.svc.example.org" } }
  }

  expect_failures = [output.records]
}

run "two_values" {
  command = plan

  variables {
    dns = {
      zones = { public = {}, internal = { "svc.example.org" = { provider = "netbird-zone", catalog = true } } }
      records = {
        "internal/svc.example.org/both/A" = {
          horizon = "internal", zone = "svc.example.org", name = "both", fqdn = "both.svc.example.org", type = "A"
          values  = ["192.0.2.71", "192.0.2.72"], to = null, ttl = null, source = "records", detail = "", note = null, protect = false
        }
      }
    }
  }

  expect_failures = [output.records]
}
