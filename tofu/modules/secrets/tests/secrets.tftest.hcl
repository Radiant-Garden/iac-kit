# tofu test for the secrets module, run from tofu/modules/secrets.
#
# "valid" compares every output with examples/secrets/expected.json for the
# example register and inventory.json. jsonencode() on both sides compares
# values and ignores list/tuple and map/object type differences.
#
# Every register in examples/secrets/invalid/ has a run below that expects the
# output named in its "# expect-output:" header to fail the plan, against
# invalid/inventory.json. ci/check-secrets.sh checks the message and that this
# list is complete. The last runs change the inventory instead of the
# register.

run "valid" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/secrets/register.yml"))
    inventory = jsondecode(file("../../../examples/secrets/inventory.json"))
  }

  assert {
    condition     = jsonencode(output.people) == jsonencode(jsondecode(file("../../../examples/secrets/expected.json")).people)
    error_message = "output.people differs from expected.json: ${jsonencode(output.people)}"
  }
  assert {
    condition     = jsonencode(output.issuers) == jsonencode(jsondecode(file("../../../examples/secrets/expected.json")).issuers)
    error_message = "output.issuers differs from expected.json: ${jsonencode(output.issuers)}"
  }
  assert {
    condition     = jsonencode(output.credentials) == jsonencode(jsondecode(file("../../../examples/secrets/expected.json")).credentials)
    error_message = "output.credentials differs from expected.json: ${jsonencode(output.credentials)}"
  }
}

run "invalid_account_kind" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/account-kind.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.issuers]
}
run "invalid_account_unknown" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/account-unknown.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.credentials]
}
run "invalid_checked_stale" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/checked-stale.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.credentials]
}
run "invalid_date_format" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/date-format.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.credentials]
}
run "invalid_date_impossible" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/date-impossible.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.credentials]
}
run "invalid_expires_missing" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/expires-missing.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.credentials]
}
run "invalid_expires_twice" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/expires-twice.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.credentials]
}
run "invalid_incomplete" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/incomplete.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.credentials]
}
run "invalid_issuer_expires" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/issuer-expires.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.issuers]
}
run "invalid_issuer_unknown" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/issuer-unknown.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.credentials]
}
run "invalid_key_not_registered" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/key-not-registered.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.credentials]
}
run "invalid_key_not_stored" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/key-not-stored.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.credentials]
}
run "invalid_key_shared" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/key-shared.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.credentials]
}
run "invalid_keys_repeat" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/keys-repeat.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.credentials]
}
run "invalid_label_duplicate" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/label-duplicate.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.credentials]
}
run "invalid_missing_key" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/missing-key.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.people]
}
run "invalid_no_accounts" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/no-accounts.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.credentials]
}
run "invalid_not_map" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/not-map.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.people]
}
run "invalid_person_duplicate" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/person-duplicate.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.people]
}
run "invalid_person_missing" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/person-missing.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.issuers]
}
run "invalid_person_on_service" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/person-on-service.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.issuers]
}
run "invalid_person_unknown" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/person-unknown.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.issuers]
}
run "invalid_renew_placeholder_no_accounts" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/renew-placeholder-no-accounts.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.issuers]
}
run "invalid_renew_placeholder" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/renew-placeholder.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.issuers]
}
run "invalid_schema_version" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/schema-version.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.people]
}
run "invalid_unknown_key" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/unknown-key.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.people]
}
run "invalid_unused" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/unused.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.issuers]
}

run "invalid_accounts_empty" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/accounts-empty.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.issuers]
}
run "invalid_text_number" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/text-number.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.people]
}
run "invalid_text_empty" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/text-empty.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.people]
}
# A key stored in two places: "one secret, one file".
run "inventory_two_locations" {
  command = plan

  variables {
    register = yamldecode(file("../../../examples/secrets/invalid/checked-stale.yml"))
    inventory = [
      { key = "API_TOKEN", location = "secrets/app.enc.env" },
      { key = "API_TOKEN", location = "secrets/other.enc.env" },
      { key = "DB_PASSWORD", location = "secrets/app.enc.env" },
    ]
  }

  expect_failures = [output.credentials]
}

# Without a date of the last change (a shallow clone, a store that has none)
# `checked` can't be stale: the same register passes.
run "inventory_without_dates" {
  command = plan

  variables {
    register = yamldecode(file("../../../examples/secrets/invalid/checked-stale.yml"))
    inventory = [
      { key = "API_TOKEN", location = "secrets/app.enc.env" },
      { key = "DB_PASSWORD", location = "secrets/app.enc.env" },
    ]
  }

  assert {
    condition     = output.credentials["API_TOKEN"].changed == null
    error_message = "changed should be null without dates"
  }
}

# Credentials kept elsewhere (var.also) join the output in the same shape,
# and the rules that span both hold for them.
run "also" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/secrets/register.yml"))
    inventory = jsondecode(file("../../../examples/secrets/inventory.json"))
    also      = jsondecode(file("../../../examples/secrets/also.json"))
  }

  assert {
    condition     = length(output.credentials) == 9
    error_message = "the two credentials kept elsewhere should join the seven of the register"
  }
  assert {
    condition = jsonencode(output.credentials["netbird_sync_rotating"]) == jsonencode({
      issuer    = "netbird"
      account   = "sync"
      kind      = "service"
      person    = null
      label     = "rotating"
      scope     = "read-only"
      expires   = "2027-03-01"
      checked   = null
      keys      = []
      url       = "https://netbird.example.com"
      renew     = "rotates itself: tofu apply"
      stored    = [{ key = "netbird_sync_rotating", location = "tofu state: netbird_token.sync", changed = null, update = null }]
      changed   = null
      automatic = false
    })
    error_message = "netbird_sync_rotating differs: ${jsonencode(output.credentials["netbird_sync_rotating"])}"
  }
  assert {
    condition     = output.credentials["netbird_setup_key"].account == null && output.credentials["netbird_setup_key"].expires == "2026-12-20" && output.credentials["netbird_setup_key"].automatic
    error_message = "netbird_setup_key differs: ${jsonencode(output.credentials["netbird_setup_key"])}"
  }
}

run "also_issuer_unknown" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/secrets/register.yml"))
    inventory = jsondecode(file("../../../examples/secrets/inventory.json"))
    also      = { wiki_sso = { issuer = "directory", expires = "2027-03-01" } }
  }

  expect_failures = [output.credentials]
}

run "also_name_taken" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/secrets/register.yml"))
    inventory = jsondecode(file("../../../examples/secrets/inventory.json"))
    also      = { backup_s3_secret_key = { issuer = "netbird", expires = "2027-03-01" } }
  }

  expect_failures = [output.credentials]
}

run "also_label_duplicate" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/secrets/register.yml"))
    inventory = jsondecode(file("../../../examples/secrets/inventory.json"))
    also      = { sync_again = { issuer = "netbird", account = "sync", label = "sync-2026", expires = "2027-03-01" } }
  }

  expect_failures = [output.credentials]
}

run "also_expires_no_date" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/secrets/register.yml"))
    inventory = jsondecode(file("../../../examples/secrets/inventory.json"))
    also      = { netbird_setup_key = { issuer = "netbird", expires = "next year" } }
  }

  expect_failures = [output.credentials]
}

# An issuer or an account that only a credential kept elsewhere uses is used.
run "also_uses_issuer" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/unused.yml"))
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
    also      = { made_by_tofu = { issuer = "netbird", account = "sync", label = "tofu", expires = "never" } }
  }
}

run "also_unknown_key" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/secrets/register.yml"))
    inventory = jsondecode(file("../../../examples/secrets/inventory.json"))
    also      = { netbird_setup_key = { issuer = "netbird", expires = "2027-03-01", lable = "hosts" } }
  }

  expect_failures = [output.people]
}

run "also_automatic_no_boolean" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/secrets/register.yml"))
    inventory = jsondecode(file("../../../examples/secrets/inventory.json"))
    also      = { netbird_setup_key = { issuer = "netbird", expires = "2027-03-01", automatic = "yes" } }
  }

  expect_failures = [output.credentials]
}

# A timestamp is cut back to its date; anything else that is no date is not.
run "also_expires_no_timestamp" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/secrets/register.yml"))
    inventory = jsondecode(file("../../../examples/secrets/inventory.json"))
    also      = { netbird_setup_key = { issuer = "netbird", expires = "2027-03-01Tgarbage" } }
  }

  expect_failures = [output.credentials]
}

# Entries of the wrong shape fail a rule, not the plan, and with the rules
# off every output still evaluates: lookups need that.
run "wrong_shapes" {
  command = plan

  variables {
    register = {
      schema      = 1
      people      = "alex"
      issuers     = { self = "expires never", cloud = { accounts = { production = { kind = "service" } } } }
      credentials = { API_TOKEN = null, DB_PASSWORD = { issuer = "cloud", keys = "DB_PASSWORD" } }
    }
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
    also      = { broken = "soon", gaps = {} }
  }

  expect_failures = [output.people, output.issuers, output.credentials]
}

run "wrong_shapes_without_the_rules" {
  command = plan

  variables {
    enforce = false
    register = {
      schema      = 1
      people      = "alex"
      issuers     = { self = "expires never", cloud = { accounts = { production = { kind = "service" } } } }
      credentials = { API_TOKEN = null, DB_PASSWORD = { issuer = "cloud", keys = "DB_PASSWORD" } }
    }
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
    also      = { broken = "soon", gaps = {} }
  }

  assert {
    condition     = length(output.credentials) == 4
    error_message = "credentials: ${jsonencode(output.credentials)}"
  }
}

# A label or a scope that happens to be a date stays one; braces that are no
# placeholder are text.
run "dates_and_braces_as_text" {
  command = plan

  variables {
    register  = yamldecode("{schema: 1, issuers: {cloud: {renew: \"awk '{print $1}' $${HOME}/x {{ path }} {} {label}\", accounts: {production: {kind: service}}}, self: {expires: never}}, credentials: {API_TOKEN: {issuer: cloud, account: production, label: 2026-06-01, scope: 2026-07-01, expires: 2027-06-01, checked: 2026-06-01}, DB_PASSWORD: {issuer: self}}}")
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  assert {
    condition     = output.credentials["API_TOKEN"].label == "2026-06-01" && output.credentials["API_TOKEN"].scope == "2026-07-01"
    error_message = "label and scope: ${jsonencode(output.credentials["API_TOKEN"])}"
  }
  assert {
    condition     = output.credentials["API_TOKEN"].renew == "awk '{print $1}' $${HOME}/x {{ path }} {} 2026-06-01"
    error_message = "renew: ${output.credentials["API_TOKEN"].renew}"
  }
}

# The inventory comes from a module; a `changed` that is no date would switch
# off the rule that compares it, so it fails here.
run "inventory_changed_no_date" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/invalid/checked-stale.yml"))
    inventory = [{ key = "API_TOKEN", location = "secrets/app.enc.env", changed = "2026-06-01T09:00:00Z" }]
  }

  expect_failures = [var.inventory]
}

# A register without issuers (or with the key misspelt) fails the rule that
# says so, and with the rules off the lookups still evaluate.
run "no_issuers" {
  command = plan

  variables {
    register  = { schema = 1, people = ["alex"], isuers = {} }
    inventory = []
  }

  expect_failures = [output.people]
}

run "no_issuers_without_the_rules" {
  command = plan

  variables {
    enforce   = false
    register  = { schema = 1, people = ["alex"] }
    inventory = []
  }

  assert {
    condition     = length(output.credentials) == 0 && length(output.issuers) == 0
    error_message = "outputs: ${jsonencode(output.credentials)} ${jsonencode(output.issuers)}"
  }
}

# One fault each, so each of these rules has a run that only it fails.
run "issuer_no_map" {
  command = plan

  variables {
    register  = yamldecode("{schema: 1, issuers: {self: expires never}, credentials: {API_TOKEN: {issuer: self, expires: never}, DB_PASSWORD: {issuer: self, expires: never}}}")
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.people]
}

run "people_no_list" {
  command = plan

  variables {
    register  = yamldecode("{schema: 1, people: {alex: true}, issuers: {self: {expires: never}}, credentials: {API_TOKEN: {issuer: self}, DB_PASSWORD: {issuer: self}}}")
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.people]
}

run "text_of_two_lines" {
  command = plan

  variables {
    register  = yamldecode("{schema: 1, issuers: {self: {expires: never}}, credentials: {API_TOKEN: {issuer: self, scope: \"one\\ntwo\"}, DB_PASSWORD: {issuer: self}}}")
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.people]
}

# ...but a block scalar ends in a line end and is one line all the same, and
# a value YAML reads as infinity is reported, not a crash.
run "text_as_a_block_scalar" {
  command = plan

  variables {
    register  = yamldecode("schema: 1\nissuers:\n  self:\n    expires: never\ncredentials:\n  API_TOKEN:\n    issuer: self\n    scope: >\n      one line\n  DB_PASSWORD:\n    issuer: self\n")
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  assert {
    condition     = output.credentials["API_TOKEN"].scope == "one line"
    error_message = "scope: ${jsonencode(output.credentials["API_TOKEN"].scope)}"
  }
}

run "text_infinity" {
  command = plan

  variables {
    register  = yamldecode("{schema: 1, issuers: {self: {expires: never}}, credentials: {API_TOKEN: {issuer: self, scope: .inf}, DB_PASSWORD: {issuer: self}}}")
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.people]
}

run "keys_empty" {
  command = plan

  variables {
    register  = yamldecode("{schema: 1, issuers: {self: {expires: never}}, credentials: {API_TOKEN: {issuer: self}, DB_PASSWORD: {issuer: self}, NOTHING: {issuer: self, keys: []}}}")
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.credentials]
}

run "keys_no_list" {
  command = plan

  variables {
    register  = yamldecode("{schema: 1, issuers: {self: {expires: never}}, credentials: {API_TOKEN: {issuer: self, keys: API_TOKEN}, DB_PASSWORD: {issuer: self}}}")
    inventory = jsondecode(file("../../../examples/secrets/invalid/inventory.json"))
  }

  expect_failures = [output.credentials]
}

# An expiry that is empty or no text is no expiry.
run "also_expires_empty" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/secrets/register.yml"))
    inventory = jsondecode(file("../../../examples/secrets/inventory.json"))
    also      = { netbird_setup_key = { issuer = "netbird", expires = "" } }
  }

  expect_failures = [output.people]
}

run "also_expires_a_list" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/secrets/register.yml"))
    inventory = jsondecode(file("../../../examples/secrets/inventory.json"))
    also      = { netbird_setup_key = { issuer = "netbird", expires = ["2027-03-01"] } }
  }

  expect_failures = [output.people]
}

run "also_no_map" {
  command = plan

  variables {
    register  = yamldecode(file("../../../examples/secrets/secrets/register.yml"))
    inventory = jsondecode(file("../../../examples/secrets/inventory.json"))
    also      = { netbird_setup_key = "2027-03-01" }
  }

  expect_failures = [output.people]
}
