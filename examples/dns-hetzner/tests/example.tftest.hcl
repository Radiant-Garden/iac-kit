# Plans the example root with a mocked provider: three calls and two provider
# configurations. Nothing is asked of Hetzner.

mock_provider "hcloud" {}

mock_provider "hcloud" {
  alias = "acme"
}

variables {
  hcloud_token      = "not-a-token"
  hcloud_acme_token = "not-a-token"
  web               = { ipv4 = "203.0.113.5", ipv6 = "2001:db8::5" }
}

run "plan" {
  command = plan

  assert {
    condition     = length(module.dns_public.import_ids) == 12 && length(module.dns_services.import_ids) == 12 && length(module.dns_challenge.import_ids) == 3
    error_message = "each call writes its own zone: ${jsonencode([keys(module.dns_public.import_ids), keys(module.dns_services.import_ids), keys(module.dns_challenge.import_ids)])}"
  }
  assert {
    condition     = hcloud_zone.challenge.name == "acme.example.com"
    error_message = "the challenge zone is named by the catalog"
  }
}
