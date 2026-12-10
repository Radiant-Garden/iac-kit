# netbird

Turns the catalog's access into NetBird: groups, policies, and the networks
that reach what cannot run a client itself.

```hcl
module "netbird" {
  source  = "git::https://github.com/Radiant-Garden/iac-kit.git//tofu/modules/netbird?ref=v0.8.0"
  catalog = module.catalog
  peers   = module.peers.peers          # from netbird-peers
}
```

A full root: [`examples/netbird/main.tf`](../../../examples/netbird/main.tf).

## What it builds

| From the catalog | In NetBird |
|---|---|
| an app | a group `app-<app>` with the peers of its instances |
| a role of a thing | a group `<thing>-<role>`, empty |
| a general group | looked up by name; created, empty, when named in `create_groups` |
| a policy (thing, role, protocol) | a policy with one rule: from the role's group and the general groups the role names, to the thing, for the role's ports, one direction |
| a network under `routed` | a network, and a router for each of its routing peers that has enrolled. With several, NetBird routes through one and switches to another when it fails |
| a routed resource | a network resource (a device as `<address>/32`, a network as its range) in a group `res-<name>` of its own |

## Who decides what is in a group

| Group | Members |
|---|---|
| `app-<app>` | this module: the peers of the app's instances. A peer somebody adds by hand is removed by the next apply |
| `<thing>-<role>` | whoever grants the role: a person in the console, a request system. This module creates the group and never looks at its members |
| a general group | never this module, also not when it created the group |

So OpenTofu owns the groups of machines and the rules between groups, and
never who of the people is in a group.

## Inputs and outputs

| Input | |
|---|---|
| `catalog` | the catalog module's outputs: `module.catalog` |
| `peers` | the `peers` output of `netbird-peers`, asked for every instance and routing peer |
| `create_groups` | general groups to create instead of looking them up. Only ones the catalog declares `local`. Default none |
| `setup_key` | `{ name }`, and optionally `type`, `expiry_seconds`, `usage_limit`, `ephemeral`; null for none. The default is a reusable key without limits |

| Output | |
|---|---|
| `groups` | every group the catalog names, by name: its id |
| `policies` | by `<thing>/<role>/<protocol>`: its id |
| `pending` | `instances` and `routers` that have not enrolled yet |
| `setup_key` | the key, sensitive. It is in the state, never in a file; a play reads it with `tofu output` |

## What is not there yet when it is first applied

A peer exists only after its client has enrolled, and the client needs the
setup key this module makes. So a new instance takes two applies: the first
makes its group and policies, the play then starts the client, and the second
puts the peer into the group. `pending` says what is waiting.

## What has been tried against NetBird

With provider 0.0.11, against NetBird's cloud, with a catalog made for it:

- Everything is created, and the plan right after is empty: nothing drifts,
  neither the order of peers in a group nor what NetBird fills in by itself.
- Every policy names its own role's group, then the general groups the role
  names, and the thing as its destination.
- A role that opens everything becomes a policy with the protocol `all` and
  no ports.
- A device is kept as `<address>/32`, a network as its range, each in its
  `res-` group; a policy takes that group as its destination.
- A network is created before any of its routing peers has enrolled.
- A peer somebody adds to a role's group stays; one added to an app's group
  is removed by the next apply.
- A setup key is created and read back from the output.

And in use: a repository that built its groups and policies itself took this
module over. Its app groups moved without a change, a group per role was
added, and each policy was updated in place to its new name and one more
source; the plan after the apply was empty, and access was the same before
and after, for a device in the general group and for one outside it.

A routed network is in use too, with a routing peer that has enrolled: the
network, its router, a range and its policy were created, and the plan after
was empty. From a peer in a group the role names, hosts in the range are
reached on every protocol; a machine in no such group has no path to the
range.

Two routing peers on one network were tried as well. NetBird uses one of them
and keeps the other ready: when the first stopped, a client was on the second
within ten seconds, and connections through the network went on. When the
first came back, the client stayed where it was; it does not switch back by
itself. Adding and removing the second router each planned as that one
change.

## Limits

- The NetBird provider is before 1.0 (`0.0.11`). Pin it exactly in the root
  and raise it on purpose.
- A role's group is empty until somebody fills it. Until then only the
  general groups a role names reach the thing.
