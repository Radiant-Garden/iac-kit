# netbird-peers

Who is enrolled in NetBird. Data sources only: it creates nothing, so any
root can call it.

```hcl
module "peers" {
  source = "git::https://github.com/Radiant-Garden/iac-kit.git//tofu/modules/netbird-peers?ref=v0.8.1"
  names = toset(concat(
    keys(module.catalog.instances),
    flatten([for n in values(module.catalog.routed.networks) : n.routers]),
  ))
}
```

A peer exists only after a client has enrolled, and only NetBird knows its
id, its name in the peer domain and its address. Three things need that: the
group of an app ([`netbird`](../netbird/README.md)), an instance's name in
an internal zone ([`dns-netbird-zone`](../dns-netbird-zone/README.md)), and
any DNS driver that writes NetBird addresses. One lookup serves all.

| Output | |
|---|---|
| `peers` | by the name asked for: `{ id, dns_label, ip }`. `dns_label` is the peer's full name in the peer domain (`<peer>.<peer domain>`), `ip` its NetBird address without a prefix length. Only names that have a peer |
| `missing` | the names no peer has yet, sorted |

- **Nothing is derived from the name asked for.** NetBird adds a suffix to a
  name that exists twice; the name in the peer domain is what NetBird says.
- **A name without a peer is not an error.** It is listed in `missing`, and
  what depends on it waits for the first apply after the peer enrols.
- **A name that two peers have fails the plan.** That is what a re-enrolment
  leaves behind when the old peer is not removed, and which of the two is
  meant cannot be told.
