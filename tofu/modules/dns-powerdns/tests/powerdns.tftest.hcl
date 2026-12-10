# tofu test for the dns-powerdns module. The provider is mocked: nothing is
# asked of PowerDNS (ci/check-powerdns.sh asks a real one). A helper
# (tests/list) gives the list of the dns module and the catalog's guests for
# the examples: resolver-01-prod and resolver-02-prod are guests (192.0.2.11,
# .12), the other instances run on shared hosts.

mock_provider "powerdns" {}

run "list" {
  # apply, not plan: only an applied run hands its outputs to the runs after it.
  command = apply

  module {
    source = "./tests/list"
  }
}

variables {
  zone        = "svc.example.org"
  nameservers = ["resolver-01-prod.svc.example.org.", "resolver-02-prod.svc.example.org."]
  # Enrolled: a guest (resolver-01-prod) and a shared host (wiki-01-prod).
  # Not enrolled: a guest (resolver-02-prod) and the other shared hosts.
  peers = {
    "resolver-01-prod" = { ip = "100.64.0.21" }
    "wiki-01-prod"     = { ip = "100.64.0.11" }
  }
}

run "example" {
  command = plan

  variables {
    dns    = { zones = run.list.zones, records = run.list.records }
    guests = run.list.guests
  }

  assert {
    condition     = powerdns_zone.this.name == "svc.example.org." && powerdns_zone.this.kind == "Native"
    error_message = "the zone is the services domain, with the final dot"
  }
  assert {
    condition = jsonencode(keys(powerdns_record.this)) == jsonencode([
      "docs/CNAME", "files/CNAME", "nas/A", "nas/AAAA", "printer/A", "resolver-01-prod/LUA", "resolver-02-prod/A", "resolver/CNAME", "scanner/A", "wiki-01-prod/A", "wiki/CNAME",
    ])
    error_message = "every name that can be written, an instance name with the type it gets here: ${jsonencode(keys(powerdns_record.this))}"
  }
  assert {
    condition     = jsonencode(powerdns_record.this["resolver-01-prod/LUA"].records) == jsonencode(["A \";if netmask({'100.64.0.0/10'}) then return '100.64.0.21' end return '192.0.2.11'\""])
    error_message = "a guest whose peer has enrolled: the NetBird address inside the range, the LAN address outside: ${jsonencode(powerdns_record.this["resolver-01-prod/LUA"].records)}"
  }
  assert {
    condition     = jsonencode(powerdns_record.this["resolver-02-prod/A"].records) == jsonencode(["192.0.2.12"]) && jsonencode(powerdns_record.this["wiki-01-prod/A"].records) == jsonencode(["100.64.0.11"])
    error_message = "a guest not enrolled yet gets its LAN address; a shared host its NetBird address"
  }
  assert {
    condition     = jsonencode(powerdns_record.this["wiki/CNAME"].records) == jsonencode(["wiki-01-prod.svc.example.org."]) && powerdns_record.this["wiki/CNAME"].name == "wiki.svc.example.org."
    error_message = "an alias is a CNAME to its instance, full names with the final dot"
  }
  assert {
    condition     = powerdns_record.this["scanner/A"].ttl == 300 && powerdns_record.this["resolver-01-prod/LUA"].zone == "svc.example.org."
    error_message = "the module's ttl where the list states none; the record in the zone"
  }
  assert {
    condition     = jsonencode(output.incomplete) == jsonencode(["resolver-02-prod.svc.example.org"])
    error_message = "a guest without a peer is written, and listed: ${jsonencode(output.incomplete)}"
  }
  assert {
    condition = jsonencode(output.pending) == jsonencode([
      "metrics-01-prod.svc.example.org", "tracker-01-staging.svc.example.org", "tracker-staging.svc.example.org",
      "wiki-01-dev.svc.example.org", "wiki-02-prod.svc.example.org", "wiki-dev.svc.example.org", "wiki-next.svc.example.org",
    ])
    error_message = "a shared host without a peer is not written, nor what ends at it: ${jsonencode(output.pending)}"
  }
}

# The peer of a guest enrols: its record becomes a Lua record.
run "all_enrolled" {
  command = plan

  variables {
    dns    = { zones = run.list.zones, records = run.list.records }
    guests = run.list.guests
    peers = {
      "resolver-01-prod" = { ip = "100.64.0.21" }
      "resolver-02-prod" = { ip = "100.64.0.22" }
    }
    netbird_range = "100.64.0.0/16"
  }

  assert {
    condition     = contains(keys(powerdns_record.this), "resolver-02-prod/LUA") && !contains(keys(powerdns_record.this), "resolver-02-prod/A") && length(output.incomplete) == 0
    error_message = "both guests are Lua records"
  }
  assert {
    condition     = strcontains(one(powerdns_record.this["resolver-02-prod/LUA"].records), "netmask({'100.64.0.0/16'})")
    error_message = "the range given is the one in the Lua text"
  }
}

# Without guests (a catalog of shared hosts only), every name is an A record
# of its peer.
run "no_guests" {
  command = plan

  variables {
    dns = { zones = run.list.zones, records = run.list.records }
  }

  assert {
    condition     = contains(keys(powerdns_record.this), "resolver-01-prod/A") && jsonencode(powerdns_record.this["resolver-01-prod/A"].records) == jsonencode(["100.64.0.21"])
    error_message = "no guest, so the NetBird address for everyone"
  }
}

run "not_an_address" {
  command = plan

  variables {
    dns    = { zones = run.list.zones, records = run.list.records }
    guests = run.list.guests
    peers  = { "resolver-01-prod" = { ip = "100.64.0.21' end return os.execute('x') --" } }
  }

  expect_failures = [output.records]
}

run "zone_not_in_list" {
  command = plan

  variables {
    zone = "lab.example.org"
    dns  = { zones = run.list.zones, records = run.list.records }
  }

  expect_failures = [output.records]
}

run "range_form" {
  command = plan

  variables {
    dns           = { zones = run.list.zones, records = run.list.records }
    netbird_range = "100.64.0.0/10'"
  }

  expect_failures = [var.netbird_range]
}

run "nameserver_form" {
  command = plan

  variables {
    dns         = { zones = run.list.zones, records = run.list.records }
    nameservers = ["resolver-01-prod.svc.example.org"]
  }

  expect_failures = [var.nameservers]
}
