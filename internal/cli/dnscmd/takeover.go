package dnscmd

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/Radiant-Garden/iac-kit/internal/cli"
	"github.com/Radiant-Garden/iac-kit/internal/compare"
)

type moved struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type takeoverZone struct {
	Zone    string   `json:"zone"`
	Call    string   `json:"call"`
	Listed  bool     `json:"listed"`
	Moved   []moved  `json:"moved"`
	Done    []string `json:"done"`
	Import  []string `json:"import"`
	Create  []string `json:"create"`
	Destroy []string `json:"destroy"`
}

type takeoverResult struct {
	Zones     []takeoverZone `json:"zones"`
	Unmatched []string       `json:"unmatched"`
}

type rrset struct{ address, zone, name, typ string }

var (
	writingRe  = regexp.MustCompile(`^((module\.[^.]+\.)*module\.[^.]+)\.hcloud_zone_rrset\.this\[`)
	notLabelRe = regexp.MustCompile(`[^a-z0-9]`)
)

// takeover writes the moved blocks and the import list for taking zones over
// with dns-hetzner, from what the state manages today and what the zones hold.
func (r *run) takeover() error {
	state := ""
	calls := map[string]string{}
	var listings []string
	args := r.o.Rest
	for len(args) > 0 {
		a := args[0]
		switch {
		case a == "--state" || a == "--call":
			if len(args) < 2 {
				return cli.Fail(2, "dns: %s needs a value", a)
			}
			if a == "--state" {
				state = args[1]
			} else {
				z, c, ok := strings.Cut(args[1], "=")
				if !ok {
					return cli.Fail(2, "dns takeover: --call takes <zone>=<module call>")
				}
				calls[z] = c
			}
			args = args[2:]
		case strings.HasPrefix(a, "-"):
			return cli.Fail(2, "dns takeover: unknown option %s", a)
		default:
			listings = append(listings, a)
			args = args[1:]
		}
	}
	if state == "" {
		return cli.Fail(2, "dns takeover: needs --state <file|-> (the output of tofu show -json)")
	}
	var data []byte
	if state == "-" {
		data, _ = io.ReadAll(os.Stdin)
	} else {
		if !isFile(state) {
			return cli.Fail(2, "dns takeover: %s not found", state)
		}
		data, _ = os.ReadFile(state)
	}
	sv, err := parseJSON(data)
	if err != nil {
		return cli.Fail(2, "dns takeover: the state is not JSON (use tofu show -json)")
	}
	// Only the record sets are kept; everything else in a state stays where it is.
	var sets []rrset
	sv.walk(func(v *value) {
		if v.kind != 'o' || v.get("type") == nil || v.get("type").kind != 's' || v.get("type").str != "hcloud_zone_rrset" {
			return
		}
		if m := v.get("mode"); m == nil || m.kind != 's' || m.str != "managed" {
			return
		}
		addr, vals := v.get("address"), v.get("values")
		if addr == nil || vals == nil || vals.kind != 'o' {
			return
		}
		sets = append(sets, rrset{address: addr.text(), zone: vals.get("zone").textOr(), name: vals.get("name").textOr(), typ: vals.get("type").textOr()})
	})
	listing := &value{kind: 'o'}
	if len(listings) > 0 {
		if listing, err = readListings("takeover", listings, false); err != nil {
			return err
		}
	}

	res := takeoverResult{Zones: []takeoverZone{}, Unmatched: []string{}}
	for _, zone := range cli.Sorted(r.m.Zones.Public) {
		var writing []string
		for _, s := range sets {
			if s.zone == zone {
				if m := writingRe.FindStringSubmatch(s.address); m != nil {
					writing = append(writing, m[1])
				}
			}
		}
		writing = uniqueSorted(writing)
		call := "module.dns_" + notLabelRe.ReplaceAllString(zone, "_")
		if c, ok := calls[zone]; ok {
			call = "module." + c
		} else if len(writing) == 1 {
			call = writing[0]
		}
		inside := call + ".hcloud_zone_rrset.this["
		// The file's record sets against the state's, by name and type: one
		// in the state at another address is moved, one only in the file is
		// imported where the zone holds it and created where it does not,
		// one only in the state is destroyed.
		var want []string
		wanted := map[string]bool{}
		for _, rec := range sortedRecs(r.m) {
			if rec.Horizon == "public" && rec.Zone == zone {
				k := rec.Name + "/" + rec.TypeText()
				want = append(want, k)
				wanted[k] = true
			}
		}
		have := map[string]string{}
		var haveOrder []string
		for _, s := range sets {
			if s.zone == zone {
				k := s.name + "/" + s.typ
				if _, ok := have[k]; !ok {
					haveOrder = append(haveOrder, k)
				}
				have[k] = s.address
			}
		}
		held := listing.get("public").get(zone)
		var inZone []string
		for _, s := range listedSets(held) {
			inZone = append(inZone, s.name+"/"+s.typ)
		}
		byKey := compare.ByKey(compare.Sets(wanted, have, func(_ bool, address string) (compare.State, string) {
			if strings.HasPrefix(address, inside) {
				return compare.Same, ""
			}
			return compare.Different, "managed at another address"
		}))
		tz := takeoverZone{Zone: zone, Call: call, Listed: held != nil && !held.isNull(),
			Moved: []moved{}, Done: []string{}, Import: []string{}, Create: []string{}, Destroy: []string{}}
		for _, k := range want {
			switch byKey[k].State {
			case compare.Different:
				tz.Moved = append(tz.Moved, moved{From: have[k], To: inside + jsonString(k) + "]"})
			case compare.Same:
				tz.Done = append(tz.Done, k)
			case compare.OnlyDeclared:
				if slices.Contains(inZone, k) {
					tz.Import = append(tz.Import, k)
				} else {
					tz.Create = append(tz.Create, k)
				}
			}
		}
		for _, k := range haveOrder {
			if byKey[k].State == compare.OnlyObserved {
				tz.Destroy = append(tz.Destroy, have[k])
			}
		}
		res.Zones = append(res.Zones, tz)
	}
	for _, s := range sets {
		if _, ok := r.m.Zones.Public[s.zone]; !ok {
			res.Unmatched = append(res.Unmatched, s.address)
		}
	}
	if r.o.JSON {
		cli.PrintJSON(res)
		return nil
	}
	w := cli.Stdout
	for _, z := range res.Zones {
		head := "# " + z.Zone + ": " + z.Call
		if !z.Listed {
			head += "  (no listing given: what is in the zone and not in the state cannot be told from what is new)"
		}
		fmt.Fprintln(w, head)
		for _, m := range z.Moved {
			fmt.Fprintf(w, "moved {\n  from = %s\n  to   = %s\n}\n", m.From, m.To)
		}
		if len(z.Import) > 0 {
			fmt.Fprintf(w, "import {\n  for_each = toset(%s)\n  to       = %s.hcloud_zone_rrset.this[each.key]\n  id       = %s.import_ids[each.key]\n}\n", jsonList(z.Import), z.Call, z.Call)
		}
		if len(z.Done) > 0 {
			fmt.Fprintf(w, "# already in the call: %d record set(s)\n", len(z.Done))
		}
		if len(z.Create) > 0 {
			where := "not in the state"
			if z.Listed {
				where = "not in the zone"
			}
			fmt.Fprintf(w, "# in the file and %s: the apply creates %s\n", where, strings.Join(z.Create, ", "))
		}
		if len(z.Destroy) > 0 {
			fmt.Fprintf(w, "# in the state and not in the file: OpenTofu destroys these unless the file states them: %s\n", strings.Join(z.Destroy, ", "))
		}
		fmt.Fprintln(w)
	}
	if len(res.Unmatched) > 0 {
		fmt.Fprintf(w, "# record sets in the state whose zone is no public zone of the file (or is given by id, not by name): %s\n", strings.Join(res.Unmatched, ", "))
	}
	return nil
}

func jsonString(s string) string {
	data, _ := cli.Marshal(s)
	return string(data)
}

func jsonList(l []string) string {
	data, _ := cli.Marshal(l)
	return string(data)
}
