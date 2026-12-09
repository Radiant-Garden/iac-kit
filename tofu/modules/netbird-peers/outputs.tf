output "peers" {
  description = "The peers that exist, by the name asked for: { id, dns_label (its name in the peer domain), ip (its NetBird address) }."
  value = {
    for n in local.found : n => {
      id        = data.netbird_peer.this[n].id
      dns_label = data.netbird_peer.this[n].dns_label
      ip        = data.netbird_peer.this[n].ip
    }
  }

  precondition {
    condition     = length(local.rule_ambiguous) == 0
    error_message = "NetBird peers: more than one peer has this name; remove the stale one: ${join(", ", local.rule_ambiguous)}."
  }
}

output "missing" {
  description = "The names no peer has yet: not enrolled so far. Sorted."
  value       = sort([for n in var.names : n if local.counts[n] == 0])
}
