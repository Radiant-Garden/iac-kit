# tofu test for the secrets-sops module, run from tofu/modules/secrets-sops.
#
# "example" reads the example's real SOPS files (examples/secrets, written by
# its generate.sh) and compares the keys with inventory.json. The other runs
# pass small contents inline: the module looks at structure only, so the
# "encrypted" values need not be real.

variables {
  config = {
    creation_rules = [
      { path_regex = "secrets/.*\\.enc\\.env$", age = "age1aaa, age1bbb" },
      { path_regex = "vars/.*\\.sops\\.yaml$", key_groups = [{ age = ["age1aaa"] }] },
    ]
  }
  paths  = ["README.md", "secrets/app.enc.env", "vars/all.sops.yaml"]
  marked = ["secrets/app.enc.env", "vars/all.sops.yaml"]
  contents = {
    "secrets/app.enc.env" = "API_TOKEN=ENC[x]\nsops_age__list_0__map_recipient=age1bbb\nsops_age__list_1__map_recipient=age1aaa\nsops_mac=ENC[y]\n"
    "vars/all.sops.yaml"  = "db_password: ENC[x]\nnested:\n    a: ENC[y]\nsops:\n    age:\n        - recipient: age1aaa\n    mac: ENC[z]\n"
  }
}

run "example" {
  command = plan

  variables {
    config = yamldecode(file("../../../examples/secrets/.sops.yaml"))
    paths  = ["main.tf", "secrets/register.yml", "secrets/controller.enc.env", "group_vars/all.sops.yaml"]
    marked = []
    contents = {
      "secrets/controller.enc.env" = file("../../../examples/secrets/secrets/controller.enc.env")
      "group_vars/all.sops.yaml"   = file("../../../examples/secrets/group_vars/all.sops.yaml")
    }
    changed = {
      "secrets/controller.enc.env" = { SYNC_NETBIRD_TOKEN = "2026-06-01", TF_VAR_cloud_token = "2026-06-01", TF_VAR_dns_token = "2026-06-01" }
      "group_vars/all.sops.yaml" = {
        backup_repo_password = "2026-06-01", backup_s3_access_key = "2026-06-01", backup_s3_secret_key = "2026-06-01",
        registry_pull_token  = "2026-06-01", registry_user = "2026-06-01", site_licence_key = "2026-06-01"
      }
    }
  }

  assert {
    condition     = output.candidates == tolist(["group_vars/all.sops.yaml", "secrets/controller.enc.env"])
    error_message = "candidates: ${jsonencode(output.candidates)}"
  }
  assert {
    condition = jsonencode(sort([for e in output.inventory : jsonencode(e)])) == jsonencode(sort([
      for e in jsondecode(file("../../../examples/secrets/inventory.json")) :
      jsonencode({ changed = e.changed, key = e.key, location = e.location, update = e.update })
    ]))
    error_message = "inventory differs from inventory.json: ${jsonencode(output.inventory)}"
  }
  assert {
    condition     = length(output.files["secrets/controller.enc.env"].recipients) == 2
    error_message = "the example files have two recipients"
  }
}

run "inline" {
  command = plan

  assert {
    condition     = output.candidates == tolist(["secrets/app.enc.env", "vars/all.sops.yaml"])
    error_message = "candidates: ${jsonencode(output.candidates)}"
  }
  assert {
    condition     = output.files["vars/all.sops.yaml"].keys == tolist(["db_password", "nested"])
    error_message = "a nested structure is one key: ${jsonencode(output.files)}"
  }
  assert {
    condition     = output.files["secrets/app.enc.env"].recipients == tolist(["age1aaa", "age1bbb"])
    error_message = "recipients are sorted: ${jsonencode(output.files)}"
  }
  assert {
    condition     = output.inventory[0].changed == null
    error_message = "no dates given, so changed is null"
  }
}

run "not_encrypted" {
  command = plan

  variables {
    paths    = ["secrets/app.enc.env", "secrets/new.enc.env", "vars/all.sops.yaml"]
    contents = { "secrets/new.enc.env" = "NEW_TOKEN=plain\n" }
  }

  expect_failures = [output.files]
}

run "no_rule" {
  command = plan

  variables {
    paths    = ["other.yaml"]
    marked   = ["other.yaml"]
    contents = { "other.yaml" = "db_password: ENC[x]\nsops:\n    age:\n        - recipient: age1aaa\n    mac: ENC[z]\n" }
  }

  expect_failures = [output.files]
}

run "recipients_differ" {
  command = plan

  variables {
    paths    = ["secrets/app.enc.env"]
    marked   = []
    contents = { "secrets/app.enc.env" = "API_TOKEN=ENC[x]\nsops_age__list_0__map_recipient=age1aaa\nsops_mac=ENC[y]\n" }
  }

  expect_failures = [output.files]
}

run "plain_value" {
  command = plan

  variables {
    paths    = ["secrets/app.enc.env"]
    marked   = []
    contents = { "secrets/app.enc.env" = "API_TOKEN=ENC[x]\nADDED_BY_HAND=plain\nsops_age__list_0__map_recipient=age1aaa\nsops_age__list_1__map_recipient=age1bbb\nsops_mac=ENC[y]\n" }
  }

  expect_failures = [output.files]
}

# With encrypted_regex SOPS leaves the other values plain on purpose.
run "partial_encryption_is_fine" {
  command = plan

  variables {
    paths    = ["vars/all.sops.yaml"]
    marked   = []
    contents = { "vars/all.sops.yaml" = "db_password: ENC[x]\ndb_host: db.example.org\nsops:\n    age:\n        - recipient: age1aaa\n    encrypted_regex: password\n    mac: ENC[z]\n" }
  }

  assert {
    condition     = output.files["vars/all.sops.yaml"].keys == tolist(["db_host", "db_password"])
    error_message = "keys: ${jsonencode(output.files)}"
  }
}

run "unsupported_format" {
  command = plan

  variables {
    paths    = ["secrets/app.enc.ini"]
    marked   = ["secrets/app.enc.ini"]
    contents = { "secrets/app.enc.ini" = "[sops]\nmac = ENC[x]\n" }
  }

  expect_failures = [output.files]
}

run "unreadable" {
  command = plan

  variables {
    paths    = ["vars/all.sops.yaml"]
    marked   = []
    contents = { "vars/all.sops.yaml" = "- a\n- b\n" }
  }

  expect_failures = [output.files]
}

# A rule without path_regex matches everything: it gives an encrypted file its
# recipients, but it does not make every file one that must be encrypted.
run "catch_all_rule" {
  command = plan

  variables {
    config   = { creation_rules = [{ age = "age1aaa" }] }
    paths    = ["README.md", "anything.yaml"]
    marked   = ["anything.yaml"]
    contents = { "anything.yaml" = "db_password: ENC[x]\nsops:\n    age:\n        - recipient: age1aaa\n    mac: ENC[z]\n" }
  }

  assert {
    condition     = output.candidates == tolist(["anything.yaml"])
    error_message = "candidates: ${jsonencode(output.candidates)}"
  }
}
