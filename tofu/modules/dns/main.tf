# The kit's program checks the records file against the catalog and derives
# the one list of every record; this module starts it and binds what only
# OpenTofu knows. Every rule on the file is in the program (internal/records),
# not here.
#
# The program comes from this module's own checkout of the kit (bin/kit
# builds it on first use), so the tag that pins this module pins the program.
# It reads the file and nothing else: no network, no environment. For a
# broken file the program answers a verdict, not a failure, and checked/
# turns it into "Invalid value for variable" with the kit's message, every
# broken rule on a line of its own. "External Program Execution Failed" is
# left for a fault of the program itself.

data "external" "dns" {
  program = ["${path.module}/../../../bin/kit", "tofu", "dns"]
  query = {
    file = abspath(var.file)
    # As the root wrote it: what messages name.
    shown = var.file
    # The catalog's model as the program gave it; a fixture's outputs are
    # handed on as they are.
    catalog = try(var.catalog.model.json, jsonencode({
      site          = var.catalog.site
      service_names = var.catalog.service_names
      acme_names    = var.catalog.acme_names
    }))
    form = try(var.catalog.model.form, "1")
  }
}

# A root's test may stand in for the program with a fixture of only model;
# that is a valid file.
locals {
  verdict = {
    ok     = try(data.external.dns.result.ok, "true") == "true"
    errors = try(data.external.dns.result.errors, "")
    model  = data.external.dns.result.model
  }
}

module "checked" {
  source  = "./checked"
  records = local.verdict
}

locals {
  model = jsondecode(module.checked.model)

  # ── Addresses from the root ────────────────────────────────────────────────
  # The program reads files only, so it never knows an address the file marks
  # `tofu`: those can be unknown until apply. They are bound here.

  families = ["a", "aaaa"]

  addresses = {
    for n, a in local.model.addresses : n => {
      a    = contains(a.tofu, "a") ? (var.addresses == null ? null : try(var.addresses[n].a, null)) : a.a
      aaaa = contains(a.tofu, "aaaa") ? (var.addresses == null ? null : try(var.addresses[n].aaaa, null)) : a.aaaa
      tofu = a.tofu
    }
  }

  # A record that points at an address marked tofu carries the root's value.
  from_root = {
    for k, r in local.model.records : k => r.to != null && contains(try(local.model.addresses[r.to].tofu, []), lower(r.type))
  }
  records = {
    for k, r in local.model.records : k => merge(r, {
      values = local.from_root[k] ? local.addresses[r.to][lower(r.type)] : r.values
    })
  }

  # What the root gives must be what the file asks for, no more and no less.
  tofu_marked = flatten([for n in sort(keys(local.model.addresses)) : [for f in local.model.addresses[n].tofu : "${n}.${f}"]])
  root_given = var.addresses == null ? [] : flatten([
    for n in sort(keys(var.addresses)) : [for f in local.families : "${n}.${f}" if var.addresses[n][f] != null]
  ])
  rule_root_addresses = var.addresses == null ? [] : concat(
    [for k in local.tofu_marked : "missing ${k}" if !contains(local.root_given, k)],
    [for k in local.root_given : "not marked tofu: ${k}" if !contains(local.tofu_marked, k)],
  )

  # <prefix>:: is the network, not a host in it. What a cloud provider calls
  # the IPv6 address of a server is often just that, and a name pointing
  # there answers nothing. The program checks the addresses written in the
  # file; this checks the ones the root gives.
  rule_network_addresses = flatten([
    for k in sort(keys(local.records)) : [
      for v in local.records[k].values : "${k}: ${v}" if endswith(v, "::")
    ] if local.from_root[k] && local.records[k].type == "AAAA" && local.records[k].values != null
  ])
}
