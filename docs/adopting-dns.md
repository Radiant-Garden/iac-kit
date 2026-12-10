# Taking a repository's DNS into code

The path from zones that grew by hand to zones that are stated in a file,
written by OpenTofu and watched. The READMEs of
[`dns`](../tofu/modules/dns/README.md) and
[`dns-hetzner`](../tofu/modules/dns-hetzner/README.md) describe the parts;
this is the order they go in, and what each step tends to trip over.

Nothing changes in a zone before step 5, and step 5 changes nothing a name
answers. Each step ends in something you can check.

## 1. List the zones

```sh
kit dns listing hetzner --token-env MAIN example.org --token-env ACME acme.example.com > listing.json
```

- One token per Hetzner project; a zone is found only with its project's
  token. A read-only token is enough.
- Keep the listing out of git.

## 2. Write the records file from the listing

```sh
kit dns init listing.json > dns/records.yml
kit dns check
kit dns audit listing.json        # 0 differences
```

`init` states every record as its zone holds it. It leaves out what the file
must not state: NS and SOA of each zone, what an ACME client writes, and the
names the catalog derives.

Then, by hand:

- **Addresses of your own servers.** Declare each under `addresses` as
  `tofu` and point at it with `to:`; the root supplies the value in the next
  step. `init` marks the lines, and lists at the top which addresses several
  names share: each of those is one named address.

Done when `audit` reports 0 differences. Records that point at a `tofu`
address are compared by name and type for now.

## 3. Check the file on every plan

Call the `dns` module in the root, with `records`, `catalog` and
`addresses`, and add an output with the addresses it was given, for the
audit. From now on a broken rule fails the plan. Nothing is written yet.

```sh
tofu output -json dns_addresses > addresses.json
kit dns --addresses addresses.json audit listing.json     # 0 differences
```

- **Trap: the IPv6 address.** What a provider calls the IPv6 address of a
  primary IP can be the network (`<prefix>::`), which answers nothing. Give
  the address the server answers on. The module refuses an `aaaa` ending in
  `::`, and this audit shows a zone that still holds one.
- **Trap: stated twice until step 5.** A record the root already writes with
  a resource of its own now stands there and in the file. Change both, or
  wait with the change until the takeover is done.

Done when `audit` reports 0 differences with `--addresses` too. A difference
here is a record whose value in the zone is not what the root would write: a
fault to fix after step 5.

## 4. Look at what the rules do not catch

```sh
kit dns lint
kit dns probe --connect
```

`lint` warns about a weak SPF, mail without DMARC, a misspelled report
address, a name pointed at that has no record, a private address in a public
zone. `probe` finds names that point at something that is gone or that
answers as somebody else: a takeover risk, and the best reason to delete a
record.

- **Delete now, repair later.** What should go (a name that points at
  something gone, a leftover of a former provider) is deleted now, in the
  zone and the file together: the driver never touches what the file does
  not state, so nobody else will. What should stay with another value (a
  misspelled address, a wrong record) is easier after step 5: then it is an
  edit of the file, and the plan shows it.
- **Do not fold either into the takeover.** Its plan is easy to review only
  while it changes nothing.
- **Trap: `mail: none` bounces mail.** Before a zone is set to it, find out
  whether a mailbox or a forward still lives there. A person knows; DNS does
  not.
- **Trap: ACME tokens.** TXT records at `_acme-challenge` names come and go.
  They are not stated, and `audit` lists them and leaves them alone. One that
  no challenge name of the catalog points at was left behind; delete it by
  hand.

## 5. Let OpenTofu write the zones

One `dns-hetzner` call per zone. Then:

```sh
tofu show -json | kit dns takeover --state - listing.json
```

prints a `moved` block for every record set the state manages today and one
`import` block for what is in a zone and the file but not in the state.
Paste them into a file of their own, plan, apply, and remove that file.

- **Trap: in the zone but never in the state.** Records made by hand need
  `import`, not `moved`. `takeover` tells them apart; a listing has to be
  given for that.
- **Trap: the state holds secrets.** Pipe `tofu show -json` in, as above, so
  that it is never a file.
- **Trap: labels, comments and protection set by hand** show as updates in
  place. They are removed unless the file states them.
- **Trap: a long TXT value** (a DKIM key) that the zone holds in other pieces
  than every 255 characters shows as an update in place to the same text.
- **Order:** a call whose names point into a zone the same root creates
  takes `depends_on` on that zone.

Done when the plan shows moves and imports and nothing to add, change or
destroy, the plan after the apply is empty, and `audit` still reports 0
differences.

## 6. Say why, and guard what matters

- `note:` on a record whose reason you know. The question it answers is the
  one that takes longest later.
- `labels` on each call, so that the console shows what is managed here.
- `protect: true` on the few records whose loss stops mail or a website.
  **Trap:** a protected record refuses every change, also of its note. Drop
  `protect` in the same edit to change one; to remove one, drop it, apply,
  then remove.

These show as updates in place, with no value changed.

**From here on, nobody changes a managed record in the console.** The next
apply puts back what the file says. The labels say so where people look.

## 7. Keep watch

A plan cannot see a record somebody makes by hand, so the audit has to run
without anyone thinking of it. [`examples/ci/dns-audit.yml`](../examples/ci/dns-audit.yml)
is a scheduled job to copy: it lists the zones with read-only tokens, fails on
a difference, and prints what `lint` and `probe` say.
