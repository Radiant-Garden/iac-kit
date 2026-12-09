# tofu test for the dns-hetzner module, run from tofu/modules/dns-hetzner.
#
# The provider is mocked: nothing is asked of Hetzner. A helper (tests/list) runs the
# catalog and dns modules on the examples, as a real root would, and this
# module plans one zone from their list. What is checked is what would be written.

mock_provider "hcloud" {}

run "list" {
  # apply, not plan: only an applied run hands its outputs to the runs after
  # it. The helper has no resources, so nothing is created.
  command = apply

  module {
    source = "./tests/list"
  }
}

run "public_domain" {
  command = plan

  variables {
    zone = "example.org"
    dns  = { zones = run.list.zones, records = run.list.records }
  }

  assert {
    condition = jsonencode(keys(hcloud_zone_rrset.this)) == jsonencode([
      "@/A", "@/AAAA", "@/CAA", "@/MX", "@/TXT", "_dmarc/TXT", "_sip._tcp/SRV",
      "autodiscover/CNAME", "selector1._domainkey/CNAME", "vpn/A", "www/A", "www/AAAA",
    ])
    error_message = "one record set per name and type of the zone, and none of another zone: ${jsonencode(keys(hcloud_zone_rrset.this))}"
  }
  assert {
    condition     = hcloud_zone_rrset.this["www/A"].zone == "example.org" && hcloud_zone_rrset.this["www/A"].name == "www" && hcloud_zone_rrset.this["www/A"].type == "A"
    error_message = "zone, name and type come from the list"
  }
  assert {
    condition     = toset([for r in hcloud_zone_rrset.this["www/A"].records : r.value]) == toset(["203.0.113.5"])
    error_message = "an address the root supplies is written as it is"
  }
  assert {
    condition     = toset([for r in hcloud_zone_rrset.this["@/AAAA"].records : r.value]) == toset(["2001:db8::5"])
    error_message = "the apex has the address's AAAA"
  }
  assert {
    condition     = toset([for r in hcloud_zone_rrset.this["@/TXT"].records : r.value]) == toset(["\"v=spf1 include:spf.example.net -all\"", "\"site-verification=4f1c2a\""])
    error_message = "TXT values are quoted, one record per value: ${jsonencode(hcloud_zone_rrset.this["@/TXT"].records)}"
  }
  assert {
    condition     = jsonencode([for k, r in hcloud_zone_rrset.this : k if r.change_protection]) == jsonencode(["@/A", "@/AAAA", "@/CAA", "@/MX", "@/TXT"])
    error_message = "change protection is on where the file says protect, and stated as off everywhere else: ${jsonencode({ for k, r in hcloud_zone_rrset.this : k => r.change_protection })}"
  }
  assert {
    condition     = toset([for r in hcloud_zone_rrset.this["vpn/A"].records : r.comment]) == toset(["VPN gateway in the office, asked for by the network team"])
    error_message = "the file's note is the comment of the record: ${jsonencode(hcloud_zone_rrset.this["vpn/A"].records)}"
  }
  assert {
    condition     = alltrue([for r in hcloud_zone_rrset.this["www/A"].records : r.comment == null]) && length(hcloud_zone_rrset.this["www/A"].labels) == 0
    error_message = "without a note there is no comment, and without labels none are set"
  }
  assert {
    condition     = hcloud_zone_rrset.this["@/TXT"].ttl == 3600 && hcloud_zone_rrset.this["www/A"].ttl == null
    error_message = "a stated TTL is written, and none where the zone's default applies"
  }
  assert {
    condition     = toset([for r in hcloud_zone_rrset.this["autodiscover/CNAME"].records : r.value]) == toset(["autodiscover.example.net."])
    error_message = "a CNAME target gets its final dot"
  }
  assert {
    condition     = toset([for r in hcloud_zone_rrset.this["@/MX"].records : r.value]) == toset(["0 example-org.mail.example.net."])
    error_message = "the host of an MX gets its final dot"
  }
  assert {
    condition     = toset([for r in hcloud_zone_rrset.this["_sip._tcp/SRV"].records : r.value]) == toset(["10 5 5060 sip.example.net."])
    error_message = "a value under other is written as it stands"
  }
  assert {
    condition     = toset([for r in hcloud_zone_rrset.this["@/CAA"].records : r.value]) == toset(["0 issue \"ca.example.net\""])
    error_message = "a CAA value is written as it stands, its own quotes included"
  }
  assert {
    condition     = output.import_ids["_dmarc/TXT"] == "example.org/_dmarc/TXT" && output.import_ids["@/MX"] == "example.org/@/MX"
    error_message = "import ids are <zone>/<name>/<type>: ${jsonencode(output.import_ids)}"
  }
}

run "labels" {
  command = plan

  variables {
    zone   = "example.org"
    dns    = { zones = run.list.zones, records = run.list.records }
    labels = { managed-by = "iac-kit" }
  }

  assert {
    condition     = alltrue([for r in hcloud_zone_rrset.this : r.labels["managed-by"] == "iac-kit"])
    error_message = "every record set of the call carries the labels"
  }
}

run "services_domain" {
  command = plan

  variables {
    zone = "svc.example.org"
    dns  = { zones = run.list.zones, records = run.list.records }
  }

  assert {
    condition     = length(hcloud_zone_rrset.this) == 12 && alltrue([for k in keys(hcloud_zone_rrset.this) : startswith(k, "_acme-challenge.") && endswith(k, "/CNAME")])
    error_message = "the public zone of the services domain holds the challenge names and no internal name: ${jsonencode(keys(hcloud_zone_rrset.this))}"
  }
  assert {
    condition     = toset([for r in hcloud_zone_rrset.this["_acme-challenge.wiki/CNAME"].records : r.value]) == toset(["wiki-svc-example-org.acme.example.com."])
    error_message = "a challenge name points at the catalog's target, with the final dot"
  }
}

run "challenge_zone" {
  command = plan

  variables {
    zone = "acme.example.com"
    dns  = { zones = run.list.zones, records = run.list.records }
  }

  assert {
    condition     = jsonencode(keys(hcloud_zone_rrset.this)) == jsonencode(["*._domainkey/TXT", "@/MX", "@/TXT", "_dmarc/TXT"])
    error_message = "mail: none gives four record sets: ${jsonencode(keys(hcloud_zone_rrset.this))}"
  }
  assert {
    condition     = toset([for r in hcloud_zone_rrset.this["@/MX"].records : r.value]) == toset(["0 ."])
    error_message = "the null MX keeps its single dot"
  }
  assert {
    condition     = toset([for r in hcloud_zone_rrset.this["_dmarc/TXT"].records : r.value]) == toset(["\"v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s\""])
    error_message = "the DMARC record is quoted"
  }
  assert {
    condition     = toset([for r in hcloud_zone_rrset.this["*._domainkey/TXT"].records : r.value]) == toset(["\"v=DKIM1; p=\""]) && hcloud_zone_rrset.this["*._domainkey/TXT"].name == "*._domainkey"
    error_message = "the empty DKIM key stands under every selector"
  }
}

# A TXT value longer than 255 characters goes in pieces, and quotes and
# backslashes inside a value are escaped.
run "txt_long_and_quoted" {
  command = plan

  variables {
    zone = "example.org"
    dns = {
      zones = { public = { "example.org" = { mail = null } }, internal = {} }
      records = {
        "public/example.org/key._domainkey/TXT" = {
          horizon = "public", zone = "example.org", name = "key._domainkey", fqdn = "key._domainkey.example.org", type = "TXT"
          values  = [join("", [for i in range(300) : "a"])], to = null, ttl = null, source = "records", detail = ""
        }
        "public/example.org/note/TXT" = {
          horizon = "public", zone = "example.org", name = "note", fqdn = "note.example.org", type = "TXT"
          values  = ["say \"hi\" \\ bye"], to = null, ttl = null, source = "records", detail = ""
        }
      }
    }
  }

  assert {
    condition     = toset([for r in hcloud_zone_rrset.this["key._domainkey/TXT"].records : r.value]) == toset(["\"${join("", [for i in range(255) : "a"])}\" \"${join("", [for i in range(45) : "a"])}\""])
    error_message = "a long TXT value is split into quoted pieces of 255 characters: ${jsonencode(hcloud_zone_rrset.this["key._domainkey/TXT"].records)}"
  }
  assert {
    condition     = toset([for r in hcloud_zone_rrset.this["note/TXT"].records : r.value]) == toset(["\"say \\\"hi\\\" \\\\ bye\""])
    error_message = "quotes and backslashes are escaped: ${jsonencode(hcloud_zone_rrset.this["note/TXT"].records)}"
  }
}

run "zone_not_declared" {
  command = plan

  variables {
    zone = "example.net"
    dns  = { zones = run.list.zones, records = run.list.records }
  }

  expect_failures = [output.records]
}

# The same list without the root's addresses: the records that point at one
# have no value, and nothing may be written for them. After every run that
# reads run.list: tofu test keeps one state per module source.
run "list_without_addresses" {
  command = apply

  module {
    source = "./tests/list"
  }

  variables {
    with_addresses = false
  }
}

run "value_not_known" {
  command = plan

  variables {
    zone = "example.org"
    dns  = { zones = run.list_without_addresses.zones, records = run.list_without_addresses.records }
  }

  expect_failures = [output.records]
}
