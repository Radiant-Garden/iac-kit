# netbird

Turns the catalog's access into NetBird: groups, policies, and the networks
that reach what cannot run a client itself.

```hcl
module "netbird" {
  source  = "git::https://github.com/Radiant-Garden/iac-kit.git//tofu/modules/netbird?ref=<tag>"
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
| a network under `routed` | a network, and a router for each of its routing peers that has enrolled |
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

## Limits

- Tested with a mocked provider only; nothing here has been applied against
  NetBird yet. The tests can tell the kinds of groups apart (an app's, a
  role's, a resource's, a general one), not one role's group from another's.
  How the provider takes a policy that opens every protocol, and so has no
  ports, is not tried either.
- The NetBird provider is before 1.0 (`0.0.11`). Pin it exactly in the root
  and raise it on purpose.
- Routed networks are built as the provider's schema describes them; how
  NetBird writes back a device's address (`<address>/32`) is not known yet.
- A role's group is empty until somebody fills it. Until then only the
  general groups a role names reach the thing.
