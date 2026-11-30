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
    paths = ["secrets/app.enc.env", "secrets/new.enc.env", "vars/all.sops.yaml"]
    contents = {
      "secrets/app.enc.env" = "API_TOKEN=ENC[x]\nsops_age__list_0__map_recipient=age1bbb\nsops_age__list_1__map_recipient=age1aaa\nsops_mac=ENC[y]\n"
      "vars/all.sops.yaml"  = "db_password: ENC[x]\nsops:\n    age:\n        - recipient: age1aaa\n    mac: ENC[z]\n"
      "secrets/new.enc.env" = "NEW_TOKEN=plain\n"
    }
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

# With encrypted_regex SOPS leaves the other values plain on purpose. They are
# no secrets, so they are not in the inventory.
run "partial_encryption_is_fine" {
  command = plan

  variables {
    paths    = ["vars/all.sops.yaml"]
    marked   = []
    contents = { "vars/all.sops.yaml" = "db_password: ENC[x]\ndb_host: db.example.org\nsops:\n    age:\n        - recipient: age1aaa\n    encrypted_regex: password\n    mac: ENC[z]\n" }
  }

  assert {
    condition     = output.files["vars/all.sops.yaml"].keys == tolist(["db_password"]) && output.files["vars/all.sops.yaml"].plain == tolist(["db_host"])
    error_message = "keys: ${jsonencode(output.files)}"
  }
  assert {
    condition     = [for e in output.inventory : e.key] == ["db_password"]
    error_message = "inventory: ${jsonencode(output.inventory)}"
  }
}

# ...but a key the setting names must be encrypted.
run "plain_value_under_encrypted_regex" {
  command = plan

  variables {
    paths    = ["vars/all.sops.yaml"]
    marked   = []
    contents = { "vars/all.sops.yaml" = "db_password: hunter2\napi_password: ENC[x]\nsops:\n    age:\n        - recipient: age1aaa\n    encrypted_regex: password\n    mac: ENC[z]\n" }
  }

  expect_failures = [output.files]
}

run "plain_value_nested" {
  command = plan

  variables {
    paths    = ["vars/all.sops.yaml"]
    marked   = []
    contents = { "vars/all.sops.yaml" = "db:\n    user: ENC[x]\n    port: 5432\nsops:\n    age:\n        - recipient: age1aaa\n    mac: ENC[z]\n" }
  }

  expect_failures = [output.files]
}

# The second value of a key is a value too.
run "plain_value_in_a_repeated_key" {
  command = plan

  variables {
    paths    = ["secrets/app.enc.env"]
    marked   = []
    contents = { "secrets/app.enc.env" = "API_TOKEN=ENC[x]\nAPI_TOKEN=plain\nsops_age__list_0__map_recipient=age1aaa\nsops_age__list_1__map_recipient=age1bbb\nsops_mac=ENC[y]\n" }
  }

  expect_failures = [output.files]
}

# What SOPS itself leaves plain is fine: an empty value, a key with the
# unencrypted suffix (no secret, so not in the inventory), and a nested key
# with that suffix.
run "plain_on_purpose" {
  command = plan

  variables {
    paths  = ["secrets/app.enc.env", "vars/all.sops.yaml"]
    marked = []
    contents = {
      "secrets/app.enc.env" = "API_TOKEN=ENC[x]\nEMPTY=\nHOST_unencrypted=db.example.org\nsops_age__list_0__map_recipient=age1aaa\nsops_age__list_1__map_recipient=age1bbb\nsops_mac=ENC[y]\n"
      "vars/all.sops.yaml"  = "db_password: ENC[x]\nempty: \"\"\nnothing: null\ndb:\n    user: ENC[y]\n    host_unencrypted: db.example.org\nsops:\n    age:\n        - recipient: age1aaa\n    mac: ENC[z]\n"
    }
  }

  assert {
    condition     = output.files["secrets/app.enc.env"].keys == tolist(["API_TOKEN", "EMPTY"]) && output.files["secrets/app.enc.env"].plain == tolist(["HOST_unencrypted"])
    error_message = "dotenv: ${jsonencode(output.files)}"
  }
  assert {
    condition     = output.files["vars/all.sops.yaml"].keys == tolist(["db", "db_password", "empty", "nothing"])
    error_message = "yaml: ${jsonencode(output.files)}"
  }
}

# Which values a comment marks can't be seen, so nothing is called plain.
run "encrypted_by_comment" {
  command = plan

  variables {
    paths    = ["vars/all.sops.yaml"]
    marked   = []
    contents = { "vars/all.sops.yaml" = "db_password: ENC[x]\ndb_host: db.example.org\nsops:\n    age:\n        - recipient: age1aaa\n    encrypted_comment_regex: secret\n    mac: ENC[z]\n" }
  }

  assert {
    condition     = output.files["vars/all.sops.yaml"].keys == tolist(["db_host", "db_password"])
    error_message = "keys: ${jsonencode(output.files)}"
  }
}

# A dotenv file as SOPS reads it: the key is everything before the first `=`,
# and Windows line ends are no part of a value.
run "dotenv_keys" {
  command = plan

  variables {
    paths    = ["secrets/app.enc.env"]
    marked   = []
    contents = { "secrets/app.enc.env" = "# a comment=not a key\r\nexport EXPORTED=ENC[x]\r\n1NUM=ENC[x]\r\nWITH SPACE=ENC[x]\r\nlower.case-key=ENC[a=b]\r\nsops_age__list_0__map_recipient=age1aaa\r\nsops_age__list_1__map_recipient=age1bbb\r\nsops_mac=ENC[y]\r\n" }
  }

  assert {
    condition     = output.files["secrets/app.enc.env"].keys == tolist(["1NUM", "WITH SPACE", "export EXPORTED", "lower.case-key"])
    error_message = "keys: ${jsonencode(output.files)}"
  }
}

run "json_file" {
  command = plan

  variables {
    config   = { creation_rules = [{ path_regex = "\\.enc\\.json$", age = ["age1aaa", "age1bbb"] }] }
    paths    = ["app.enc.json"]
    marked   = []
    contents = { "app.enc.json" = "{\n\t\"token\": \"ENC[x]\",\n\t\"sops\": {\"age\": [{\"recipient\": \"age1bbb\"}, {\"recipient\": \"age1aaa\"}], \"mac\": \"ENC[z]\"}\n}\n" }
  }

  assert {
    condition     = output.files["app.enc.json"].keys == tolist(["token"]) && output.files["app.enc.json"].recipients == tolist(["age1aaa", "age1bbb"])
    error_message = "files: ${jsonencode(output.files)}"
  }
}

# Several key groups: the recipients are in the groups, in the rule and in
# the file, and a rule's own `age` next to key groups is ignored, as SOPS does.
run "key_groups" {
  command = plan

  variables {
    config = {
      creation_rules = [
        { path_regex = "\\.enc\\.env$", age = "age1ignored", key_groups = [{ age = ["age1aaa"] }, { age = ["age1bbb", "age1ccc"] }] },
        { path_regex = "\\.sops\\.yaml$", key_groups = [{ age = ["age1aaa"] }, { age = ["age1bbb"] }] },
      ]
    }
    paths  = ["secrets/app.enc.env", "vars/all.sops.yaml"]
    marked = []
    contents = {
      "secrets/app.enc.env" = "API_TOKEN=ENC[x]\nsops_key_groups__list_0__map_age__list_0__map_recipient=age1aaa\nsops_key_groups__list_1__map_age__list_0__map_recipient=age1bbb\nsops_key_groups__list_1__map_age__list_1__map_recipient=age1ccc\nsops_mac=ENC[y]\n"
      "vars/all.sops.yaml"  = "db_password: ENC[x]\nsops:\n    key_groups:\n        - age:\n            - recipient: age1aaa\n        - age:\n            - recipient: age1bbb\n    mac: ENC[z]\n"
    }
  }

  assert {
    condition     = output.files["secrets/app.enc.env"].recipients == tolist(["age1aaa", "age1bbb", "age1ccc"]) && output.files["vars/all.sops.yaml"].recipients == tolist(["age1aaa", "age1bbb"])
    error_message = "files: ${jsonencode(output.files)}"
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

# .sops.yaml is never a file that must be encrypted, and an empty path_regex
# is none, as in SOPS.
run "rules_that_would_cover_everything" {
  command = plan

  variables {
    config   = { creation_rules = [{ path_regex = "\\.ya?ml$", age = "age1aaa" }, { path_regex = "", age = "age1bbb" }] }
    paths    = [".sops.yaml", "README.md", "vars/all.sops.yaml"]
    marked   = []
    contents = { "vars/all.sops.yaml" = "db_password: ENC[x]\nsops:\n    age:\n        - recipient: age1aaa\n    mac: ENC[z]\n" }
  }

  assert {
    condition     = output.candidates == tolist(["vars/all.sops.yaml"])
    error_message = "candidates: ${jsonencode(output.candidates)}"
  }
}

run "config_path_regex_no_regex" {
  command = plan

  variables {
    config   = { creation_rules = [{ path_regex = "(?!public)", age = "age1aaa" }] }
    paths    = ["README.md"]
    marked   = []
    contents = {}
  }

  expect_failures = [output.files]
}

run "config_rules_no_list" {
  command = plan

  variables {
    config   = { creation_rules = { first = { age = "age1aaa" } } }
    paths    = ["README.md"]
    marked   = []
    contents = {}
  }

  expect_failures = [output.files]
}

# A .sops.yaml or a file with gaps where values belong fails a rule, not the
# plan: with the rules off, the outputs still evaluate.
run "gaps_without_the_rules" {
  command = plan

  variables {
    enforce = false
    config  = { creation_rules = [{ path_regex = "\\.sops\\.yaml$", age = null, key_groups = null }, { path_regex = "(?!public)" }] }
    paths   = ["a.sops.yaml", "b.sops.yaml", "c.sops.yaml", "d.sops.yaml"]
    marked  = ["e.ini"]
    contents = {
      "a.sops.yaml" = "db_password: plain\nsops:\n    age: null\n    mac: ENC[z]\n"
      "b.sops.yaml" = "db_password: ENC[x]\nsops:\n    age: [age1aaa]\n    mac: ENC[z]\n"
      "c.sops.yaml" = "- a\n"
    }
  }

  assert {
    condition     = sort(keys(output.files)) == tolist(["a.sops.yaml", "b.sops.yaml"])
    error_message = "files: ${jsonencode(output.files)}"
  }
}

run "no_rules_at_all" {
  command = plan

  variables {
    enforce  = false
    config   = { creation_rules = null }
    paths    = ["README.md"]
    marked   = []
    contents = {}
  }

  assert {
    condition     = length(output.candidates) == 0
    error_message = "candidates: ${jsonencode(output.candidates)}"
  }
}

# A value JSON can't hold: the file is read, and the value is a plain number.
run "infinity" {
  command = plan

  variables {
    paths    = ["vars/all.sops.yaml"]
    marked   = []
    contents = { "vars/all.sops.yaml" = "db_password: ENC[x]\ntimeout_unencrypted: .inf\nsops:\n    age:\n        - recipient: age1aaa\n    mac: ENC[z]\n" }
  }

  assert {
    condition     = output.files["vars/all.sops.yaml"].keys == tolist(["db_password"])
    error_message = "files: ${jsonencode(output.files)}"
  }
}

# Under encrypted_regex the suffix exempts nothing: a plain value below a key
# the expression names is plain, whatever its own key is called.
run "plain_value_nested_under_encrypted_regex" {
  command = plan

  variables {
    paths    = ["vars/all.sops.yaml"]
    marked   = []
    contents = { "vars/all.sops.yaml" = "data:\n    thing_unencrypted: plain\n    other: ENC[x]\nsops:\n    age:\n        - recipient: age1aaa\n    encrypted_regex: ^data$\n    mac: ENC[z]\n" }
  }

  expect_failures = [output.files]
}

run "plain_boolean_under_encrypted_suffix" {
  command = plan

  variables {
    paths    = ["vars/all.sops.yaml"]
    marked   = []
    contents = { "vars/all.sops.yaml" = "db_secret: true\nhost: db.example.org\nsops:\n    age:\n        - recipient: age1aaa\n    encrypted_suffix: _secret\n    mac: ENC[z]\n" }
  }

  expect_failures = [output.files]
}

run "plain_value_outside_unencrypted_regex" {
  command = plan

  variables {
    paths    = ["vars/all.sops.yaml"]
    marked   = []
    contents = { "vars/all.sops.yaml" = "host: db.example.org\ndb_password: hunter2\nsops:\n    age:\n        - recipient: age1aaa\n    unencrypted_regex: ^host$\n    mac: ENC[z]\n" }
  }

  expect_failures = [output.files]
}

# What the other settings leave plain is fine and no secret: a suffix of the
# file's own (also one that JSON writes differently), and a text that only
# quotes what an encrypted value looks like.
run "plain_on_purpose_by_other_settings" {
  command = plan

  variables {
    paths  = ["a.sops.yaml", "b.sops.yaml", "c.sops.yaml"]
    marked = []
    config = { creation_rules = [{ path_regex = "\\.sops\\.yaml$", age = "age1aaa" }] }
    contents = {
      "a.sops.yaml" = "db_secret: ENC[x]\nhost: db.example.org\nsops:\n    age:\n        - recipient: age1aaa\n    encrypted_suffix: _secret\n    mac: ENC[z]\n"
      "b.sops.yaml" = "db_password: ENC[x]\ndb:\n    user: ENC[y]\n    \"host_<p>\": db.example.org\nsops:\n    age:\n        - recipient: age1aaa\n    unencrypted_suffix: _<p>\n    mac: ENC[z]\n"
      "c.sops.yaml" = "db_password: ENC[x]\nnote_unencrypted: 'a value looks like \"ENC[AES256_GCM,...]\"'\nsops:\n    age:\n        - recipient: age1aaa\n    mac: ENC[z]\n"
    }
  }

  assert {
    condition     = output.files["a.sops.yaml"].keys == tolist(["db_secret"]) && output.files["b.sops.yaml"].keys == tolist(["db", "db_password"]) && output.files["c.sops.yaml"].keys == tolist(["db_password"])
    error_message = "files: ${jsonencode(output.files)}"
  }
}

# Key groups without an age recipient: the rule's own age is still ignored.
run "key_groups_without_age" {
  command = plan

  variables {
    config   = { creation_rules = [{ path_regex = "\\.sops\\.yaml$", age = "age1stray", key_groups = [{ pgp = ["ABCDEF"] }] }] }
    paths    = ["vars/all.sops.yaml"]
    marked   = []
    contents = { "vars/all.sops.yaml" = "db_password: ENC[x]\nsops:\n    pgp:\n        - fp: ABCDEF\n    mac: ENC[z]\n" }
  }

  assert {
    condition     = length(output.files["vars/all.sops.yaml"].recipients) == 0
    error_message = "files: ${jsonencode(output.files)}"
  }
}

run "config_rule_no_map" {
  command = plan

  variables {
    config   = { creation_rules = ["secrets/.*"] }
    paths    = ["README.md"]
    marked   = []
    contents = {}
  }

  expect_failures = [output.files]
}

run "config_path_regex_no_text" {
  command = plan

  variables {
    config   = { creation_rules = [{ path_regex = ["secrets/.*"], age = "age1aaa" }] }
    paths    = ["README.md"]
    marked   = []
    contents = {}
  }

  expect_failures = [output.files]
}
