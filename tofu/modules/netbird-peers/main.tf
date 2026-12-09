# Who is enrolled. A peer exists only after a client has enrolled, and only
# NetBird knows its id, its name in the peer domain and its address. Nothing
# here is derived from the name asked for: NetBird adds a suffix to a name
# that exists twice.
#
# Data sources only, so any root can call this without owning anything.

data "netbird_peers" "named" {
  for_each = var.names
  name     = each.key
}

locals {
  # ids is null, not empty, when there is no peer of that name.
  counts = { for n in var.names : n => try(length(data.netbird_peers.named[n].ids), 0) }
  found  = toset([for n in var.names : n if local.counts[n] == 1])

  # A second peer of the same name is what a re-enrolment leaves behind when
  # the old peer is not removed. Which of the two is meant cannot be told.
  rule_ambiguous = sort([for n in var.names : "${n} (${local.counts[n]})" if local.counts[n] > 1])
}

data "netbird_peer" "this" {
  for_each = local.found
  id       = data.netbird_peers.named[each.key].ids[0]
}
