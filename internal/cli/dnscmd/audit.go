package dnscmd

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Radiant-Garden/iac-kit/internal/cli"
	"github.com/Radiant-Garden/iac-kit/internal/compare"
	"github.com/Radiant-Garden/iac-kit/internal/records"
)

// auditRow is one record set compared: the same, only in code, only in the
// zone, different, or not compared and why.
type auditRow struct {
	Zone  string `json:"zone"`
	Name  string `json:"name"`
	Type  string `json:"type"`
	State string `json:"state"`
	Note  string `json:"note"`
}

func (r *run) audit() error {
	if len(r.o.Rest) == 0 {
		return cli.Fail(2, "dns audit: needs at least one listing")
	}
	l, err := readListings("audit", r.o.Rest, true)
	if err != nil {
		return err
	}
	result := auditCompare(r.m, l)
	findings := 0
	for _, a := range result {
		if !slices.Contains([]string{"ok", "no listing", "acme token"}, a.State) {
			findings++
		}
	}
	if r.o.JSON {
		cli.PrintJSON(cli.NonNil(result))
	} else {
		cell := func(s string) string {
			if s == "" {
				return "-"
			}
			return s
		}
		var rows [][]string
		ok, byName, noListing, tokens, stray := 0, 0, 0, 0, 0
		for _, a := range result {
			switch a.State {
			case "ok":
				ok++
				if strings.HasPrefix(a.Note, "value not compared") {
					byName++
				}
				continue
			case "no listing":
				noListing++
			case "acme token":
				tokens++
				if strings.HasPrefix(a.Note, "no challenge") {
					stray++
				}
			}
			rows = append(rows, []string{a.Zone, cell(a.Name), cell(a.Type), a.State, cell(a.Note)})
		}
		table("ZONE\tNAME\tTYPE\tSTATE\tNOTE", rows)
		line := fmt.Sprintf("audit: %d records match", ok)
		if byName > 0 {
			line += fmt.Sprintf(" (%d by name and type only)", byName)
		}
		line += fmt.Sprintf(", %d differences, %d zones without a listing", findings, noListing)
		if tokens > 0 {
			line += fmt.Sprintf(", %d ACME tokens left alone", tokens)
			if stray > 0 {
				line += fmt.Sprintf(" (%d not at a challenge target)", stray)
			}
		}
		fmt.Fprintln(cli.Stdout, line)
	}
	if findings > 0 {
		return &cli.ExitError{Code: 1}
	}
	return nil
}

func auditCompare(m *records.Model, l *value) []auditRow {
	recs := sortedRecs(m)
	// Where an ACME client writes its tokens: the targets of the challenge names.
	var targets []string
	for _, rec := range recs {
		if rec.Source == "catalog" && strings.HasPrefix(rec.Name, "_acme-challenge.") && rec.Values != nil {
			targets = append(targets, (*rec.Values)[0])
		}
	}
	var inCode []string
	for _, rec := range recs {
		inCode = append(inCode, rec.Horizon+"/"+rec.Zone)
	}
	for _, z := range cli.Sorted(m.Zones.Public) {
		inCode = append(inCode, "public/"+z)
	}
	for _, z := range cli.Sorted(m.Zones.Internal) {
		inCode = append(inCode, "internal/"+z)
	}
	inCode = uniqueSorted(inCode)
	var listedZones []string
	for i, h := range l.keys {
		for _, z := range l.vals[i].keys {
			listedZones = append(listedZones, h+"/"+z)
		}
	}
	// Zones first, by name: those of the listing in its order, then those of
	// the code, sorted.
	zones := compare.ByKey(compare.Keys(inCode, listedZones))
	out := []auditRow{}
	for _, z := range listedZones {
		if zones[z].State == compare.OnlyObserved {
			out = append(out, auditRow{Zone: z, State: "zone not in code"})
		}
	}
	for _, z := range inCode {
		if zones[z].State == compare.OnlyDeclared {
			out = append(out, auditRow{Zone: z, State: "no listing", Note: "not compared"})
		}
	}
	// Then, in each zone both sides know, its record sets by name and type.
	for _, z := range listedZones {
		if zones[z].State != compare.Same {
			continue
		}
		h, zone, _ := strings.Cut(z, "/")
		code := map[string]records.Record{}
		peers := map[string]bool{}
		for _, rec := range recs {
			if rec.Horizon == h && rec.Zone == zone {
				code[rec.Name+"/"+rec.TypeText()] = rec
				if rec.Type == nil {
					peers[rec.Name] = true
				}
			}
		}
		// The zone itself owns NS and SOA at its apex. An instance name has
		// no type in the list: the record its driver wrote there (a CNAME to
		// the peer, an address record, a Lua record) stands for it, the
		// first of these types the zone has at the name.
		real := map[string]listed{}
		for _, s := range listedSets(l.get(h).get(zone)) {
			if s.name == "@" && (s.typ == "NS" || s.typ == "SOA") {
				continue
			}
			k := s.name + "/" + s.typ
			if peers[s.name] && slices.Contains(peerTypes, s.typ) {
				if _, taken := real[s.name+"/peer"]; !taken {
					k = s.name + "/peer"
				}
			}
			real[k] = s
		}
		for _, e := range compare.Sets(code, real, recordSets) {
			c, rl := e.Declared, e.Observed
			row := auditRow{Zone: z}
			switch {
			case e.State == compare.OnlyObserved, e.State != compare.OnlyDeclared && c.Type == nil:
				row.Name, row.Type = rl.name, rl.typ
			default:
				row.Name, row.Type = c.Name, c.TypeText()
			}
			fqdn := rl.name + "." + zone
			if rl.name == "@" {
				fqdn = zone
			}
			switch e.State {
			case compare.OnlyDeclared:
				row.State, row.Note = "not in the zone", "stated in "+c.Source
			case compare.OnlyObserved:
				// A TXT record only in the zone may be an ACME client's token.
				switch {
				case rl.typ == "TXT" && slices.Contains(targets, fqdn):
					row.State, row.Note = "acme token", "at a challenge target of the catalog; an ACME client writes and removes it"
				case rl.typ == "TXT" && acmeName.MatchString(rl.name):
					row.State, row.Note = "acme token", "no challenge name of the catalog points here: left behind, or of a client the catalog does not know"
				default:
					row.State, row.Note = "not in code", strings.Join(rl.values, " | ")
				}
			case compare.NotCompared:
				row.State, row.Note = "ok", "value not compared: "+e.Why
			case compare.Different:
				row.State, row.Note = "differs", e.Why
			default:
				row.State = "ok"
			}
			out = append(out, row)
		}
	}
	return out
}

// recordSets compares a record set of the list with the one of the same name
// and type in a zone: its values, then its ttl. A value the list does not
// know (an instance's peer, an address OpenTofu supplies) is compared by name
// and type only.
func recordSets(c records.Record, rl listed) (compare.State, string) {
	switch {
	case c.Values == nil:
		what := c.Detail
		if c.To != nil {
			what = "address " + *c.To + " from Tofu"
		}
		return compare.NotCompared, what
	case !compare.SameRecordValues(c.TypeText(), *c.Values, rl.values):
		return compare.Different, fmt.Sprintf("code: %s  zone: %s", strings.Join(*c.Values, " | "), strings.Join(rl.values, " | "))
	case !sameTTL(c.TTL, rl.ttl):
		return compare.Different, fmt.Sprintf("ttl in code: %s  in the zone: %s", ttlText(c.TTL), listedTTL(rl.ttl))
	}
	return compare.Same, ""
}

var acmeName = regexp.MustCompile(`^_acme-challenge(\.|$)`)

// peerTypes are what a driver writes at an instance name, in the order audit
// takes them: NetBird a CNAME to the peer, PowerDNS a Lua record or, before
// the peer has enrolled, an address record.
var peerTypes = []string{"CNAME", "LUA", "A", "AAAA"}

func sameTTL(c *float64, l *value) bool {
	if l.isNull() {
		return c == nil
	}
	if c == nil || l.kind != 'n' {
		return false
	}
	f, err := l.num.Float64()
	return err == nil && f == *c
}

func ttlText(f *float64) string {
	if f == nil {
		return "none"
	}
	return num(*f)
}

func listedTTL(l *value) string {
	if l.isNull() || (l.kind == 'b' && !l.b) {
		return "none"
	}
	return l.text()
}

func sortedRecs(m *records.Model) []records.Record {
	var out []records.Record
	for _, k := range cli.Sorted(m.Records) {
		out = append(out, m.Records[k])
	}
	return out
}

func uniqueSorted(s []string) []string {
	c := slices.Clone(s)
	slices.Sort(c)
	return slices.Compact(c)
}
