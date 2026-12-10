# platform-proxmox-lxc

Makes the catalog's guests on a Proxmox VE cluster: one unprivileged Debian
container per instance whose `guest.platform` is `proxmox-lxc`. One call per
cluster.

```hcl
module "guests" {
  source  = "git::https://github.com/Radiant-Garden/iac-kit.git//tofu/modules/platform-proxmox-lxc?ref=v0.8.2"
  catalog = module.catalog

  network = {
    bridge    = "vmbr0"
    prefix    = 24
    gateway   = "192.0.2.1"
    resolvers = ["192.0.2.2"]             # at creation only
  }
  template = "debian-13-standard_13.6-1_amd64.tar.zst"
  storage  = "local-lvm"                  # where a guest without guest.storage lies
  pool     = "iac"                        # optional
  ssh_keys = [file("keys/ansible.pub")]   # root, at creation only
  tags     = ["ansible", "iac"]           # besides the app's name
}
```

A full root: [`examples/proxmox-lxc/main.tf`](../../../examples/proxmox-lxc/main.tf).
The provider block is the root's: endpoint and token from the environment
(`PROXMOX_VE_ENDPOINT`, `PROXMOX_VE_API_TOKEN`), never in a file.

## What it makes

What a guest is made with comes from the catalog; how a container is made on
this cluster comes from the module's variables. The LAN, the template, the pool
and the default storage are true of one cluster only, so they are not in the
catalog.

| In the container | From |
|---|---|
| node, VMID, address | `guest.node`, `guest.vm_id`, `guest.ip`, with `network.prefix` and `network.gateway` |
| cores, memory, disk size | the app's `size` |
| the datastore of the disk | `guest.storage`, else `storage` |
| start order after a node reboots | the app's `start_order`, none when not stated |
| hostname | the instance's name |
| search domain, resolvers | `site.domains.services`, `network.resolvers` (none: the node's) |
| description | the app and its description, the FQDN, the aliases, `note` |
| tags | `tags` and the app's name, sorted, each once |
| root's SSH keys | `ssh_keys` |
| fixed | unprivileged, nesting on (systemd in Debian 13 needs it), Debian, started, started on boot, `eth0` on `network.bridge`, swap `swap` (512 MiB) |

## What a change does

| Change | Effect |
|---|---|
| cores, description, tags, start order, a larger disk | in place, the guest keeps running |
| memory, swap, hostname, address, gateway, bridge | in place, **the provider reboots the guest** |
| resolvers, search domain | nothing: set at creation only (below) |
| template, root's SSH keys | nothing: set at creation only |
| storage, pool, node, a smaller disk | a rebuild, **which the guard refuses** |

Two consequences:

- **Resolvers and search domain are set at creation and then left alone.**
  Otherwise the day the resolvers change, one apply would reboot every guest,
  the resolvers among them. After creation `resolv.conf` is Ansible's, like the
  SSH keys. Proxmox writes `resolv.conf` again at each start of a container
  unless `/etc/.pve-ignore.resolv.conf` exists; the role that takes the file
  over creates it.
- **The default storage cannot change for guests that rely on it.** It would
  rebuild them, and the guard refuses without naming the field. Before
  `storage` changes, each guest without `guest.storage` states the old one.

## What it refuses

Each with a message of its own, before anything is changed:

- a node the cluster does not have;
- a datastore the guest's node does not have, or that the token cannot see;
- an address outside `network`;
- a VMID that a container of another name has;
- a guest that sits on another node than the catalog says (moving it would
  rebuild it: migrate it in Proxmox, or correct `guest.node`).

The template is looked up on every node that has a guest; a missing one fails
the plan. So removing an old template breaks every plan until `template`
names a new one.

Not seen: a datastore the token can see but may not use (the apply fails with
403; the ACL below is missing), and whether an address is free on the LAN. The
module sees the cluster's containers, not the network: an address from the
DHCP range or of a machine elsewhere is not noticed.

## Guards

- **`prevent_destroy`**: no plan deletes or rebuilds a guest. It is a literal
  in the module; no variable switches it off.
- **Ignored after creation**: the passed-in devices (`/dev/net/tun`, by hand),
  the template, root's SSH keys, resolvers and search domain.

### Taking a guest away on purpose

`removed` cannot name one instance of a resource the module still declares, so
the guest is first moved out of the module, to an address in the root that has
no resource block, and forgotten there. In the root, with the guest's name:

```hcl
moved {
  from = module.guests.proxmox_virtual_environment_container.this["wiki-01-prod"]
  to   = proxmox_virtual_environment_container.forgotten_wiki_01_prod
}

removed {
  from = proxmox_virtual_environment_container.forgotten_wiki_01_prod
  lifecycle {
    destroy = false
  }
}
```

The instance leaves the catalog in the same commit; while the catalog has
it, the module declares it and the `moved` block is refused. The apply says
"1 forgotten"; the next plan is empty with both blocks left in. Then delete
the container in Proxmox by hand.

### A creation that fails half-way

A guest that did not start or ran into a timeout is marked for a rebuild, which
the guard refuses. Either `tofu untaint 'module.guests.proxmox_virtual_environment_container.this["<name>"]'`
and apply again, or forget it as above and delete it by hand.

### Taking over a container made by hand

It has to be unprivileged and in the pool first (root moves it there), or the
plan rebuilds it; a privileged container cannot be taken over. Then an
`import` block in the root:

```hcl
import {
  to = module.guests.proxmox_virtual_environment_container.this["wiki-01-prod"]
  id = "pve-01/201"
}
```

Compare the plan with what the container has before the apply.

## Rights

A user of its own that has nothing but the ACLs below, and a token without
privilege separation, so that a new token needs no ACL again. As `root@pam`,
once:

```sh
pveum pool add iac --comment "Managed by OpenTofu"
pveum role add Provisioner --privs "VM.Allocate,VM.Audit,VM.Config.CPU,VM.Config.Memory,VM.Config.Disk,VM.Config.Network,VM.Config.Options,VM.PowerMgmt,Datastore.AllocateSpace,Datastore.Audit,Pool.Audit,SDN.Use"
pveum user add tofu@pve --comment "OpenTofu: guests in pool iac"
pveum acl modify /pool/iac --users tofu@pve --roles Provisioner
pveum acl modify /sdn/zones/localnetwork/vmbr0 --users tofu@pve --roles Provisioner
pveum acl modify /storage/local-lvm --users tofu@pve --roles Provisioner   # every datastore a catalog names
pveum acl modify / --users tofu@pve --roles PVEAuditor
pveum user token add tofu@pve tofu --privsep 0
```

The token goes into the environment as
`PROXMOX_VE_API_TOKEN=tofu@pve!tofu=<secret>`. A datastore a catalog names
later needs its ACL before the apply.

If Proxmox answers 403 for `VM.Config.Options` when a guest is created, it
checks the option on `/vms/<vmid>` before the guest is in the pool. Then, before
the apply, once per VMID: `pveum acl modify /vms/<vmid> --users tofu@pve --roles Provisioner`.
Never on `/vms` as a whole.

## Left to people

- The user, its role and the token (above).
- The template on every node: `pveam update`, then `pveam download local <template>`.
- `/dev/net/tun` in a guest that runs NetBird, as root:
  `pvesh set /nodes/<node>/lxc/<vmid>/config --dev0 /dev/net/tun`, then restart
  it. The role `netbird` stops with a clear message while the device is missing.
- That an address is free on the LAN.

## Inputs

| Input | |
|---|---|
| `catalog` | `module.catalog`: reads `site`, `apps`, `instances` and `guests` |
| `network` | `{ bridge, prefix, gateway, resolvers }`; `resolvers` optional, set at creation only |
| `template` | the template's file name, in `template_datastore` on every node with a guest |
| `template_datastore` | default `local` |
| `storage` | the datastore of a guest without `guest.storage` |
| `pool` | default `null`: none |
| `ssh_keys` | root's public keys, at creation only; at least one |
| `tags` | besides the app's name; default none |
| `swap` | MiB, default 512 |
| `note` | the description's last line; default `Managed by OpenTofu` |

No outputs: node, VMID and address are in the catalog's `guests`.

## Requirements

OpenTofu ≥ 1.11, the provider `bpg/proxmox` ≥ 0.121.0 (the root's lock file
pins it), Proxmox VE 9. Tests: `tofu test` here plans with a mocked provider;
nothing is applied, because under `prevent_destroy` a test could not clean up.
