package dnscmd

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Radiant-Garden/iac-kit/internal/cli"
	"github.com/Radiant-Garden/iac-kit/internal/records"
)

// lintRow is a warning (allowed by the rules, and still likely a mistake) or
// a hint (something to look at once). Never a failure; a person decides.
type lintRow struct {
	Level   string `json:"level"`
	Zone    string `json:"zone"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Warning string `json:"warning"`
}

var (
	spfAll    = regexp.MustCompile(`(?:^|\s)([-+?~]?)all\s*$`)
	mailtoRe  = regexp.MustCompile(`mailto:[^@,;\s]+@([^,;!\s]+)`)
	private6  = regexp.MustCompile(`^(f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]:|::1$)`)
	mailTxtRe = regexp.MustCompile(`^v=(spf1|dmarc1)`)
	underRe   = regexp.MustCompile(`(^|\.)_`)
)

// private4 is jq's test of an IPv4 address nobody outside can reach.
func private4(v string) bool {
	parts := strings.Split(v, ".")
	n := func(i int) int {
		if i >= len(parts) {
			return -1
		}
		x, err := strconv.ParseFloat(parts[i], 64)
		if err != nil {
			return -1
		}
		return int(x)
	}
	a, b := n(0), n(1)
	return a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || a == 127 || (a == 169 && b == 254) || (a == 100 && b >= 64 && b <= 127)
}

func isPrivate6(v string) bool { return private6.MatchString(strings.ToLower(v)) }

func host(v string) string { return strings.TrimSuffix(strings.ToLower(v), ".") }

// zoneOf is the longest zone of a horizon that n lies in, "" for none.
func zoneOf(zones []string, n string) string {
	best := ""
	for _, z := range zones {
		if (z == n || strings.HasSuffix(n, "."+z)) && len(z) >= len(best) {
			best = z
		}
	}
	return best
}

func (r *run) lint() error {
	result := lintRecords(r.m)
	if r.o.JSON {
		cli.PrintJSON(cli.NonNil(result))
		return nil
	}
	var rows [][]string
	warnings, hints := 0, 0
	for _, w := range result {
		rows = append(rows, []string{w.Zone, w.Name, w.Type, w.Level, w.Warning})
		if w.Level == "warning" {
			warnings++
		} else {
			hints++
		}
	}
	table("ZONE\tNAME\tTYPE\tLEVEL\tWHAT", rows)
	line := fmt.Sprintf("lint: %d warnings", warnings)
	if hints > 0 {
		line += fmt.Sprintf(", %d hints", hints)
	}
	fmt.Fprintln(cli.Stdout, line)
	return nil
}

func lintRecords(m *records.Model) []lintRow {
	all := sortedRecs(m)
	zones := map[string][]string{"public": cli.Sorted(m.Zones.Public), "internal": cli.Sorted(m.Zones.Internal)}
	// The record sets a full name has in one horizon; nil when the name lies
	// in none of its zones.
	setsOf := func(h, n string) []records.Record {
		if zoneOf(zones[h], n) == "" {
			return nil
		}
		out := []records.Record{}
		for _, rec := range all {
			if rec.Horizon == h && rec.FQDN == n {
				out = append(out, rec)
			}
		}
		return out
	}
	out := []lintRow{}
	for _, rec := range all {
		z := rec.Horizon + "/" + rec.Zone
		warn := func(w string) {
			out = append(out, lintRow{Level: "warning", Zone: z, Name: rec.Name, Type: rec.TypeText(), Warning: w})
		}
		vals := []string{}
		if rec.Values != nil {
			vals = *rec.Values
		}
		// SPF that refuses nobody.
		if rec.Horizon == "public" && rec.TypeIs("TXT") && rec.Values != nil {
			for _, v := range vals {
				lv := strings.ToLower(v)
				if !strings.HasPrefix(lv, "v=spf1") {
					continue
				}
				mm := spfAll.FindStringSubmatch(lv)
				switch {
				case mm == nil:
					warn("the SPF record has no all at its end, so it says nothing about other senders")
				case mm[1] == "?":
					warn("the SPF record ends in ?all: anyone may send as this domain")
				case mm[1] == "+" || mm[1] == "":
					warn("the SPF record ends in +all: anyone may send as this domain")
				case mm[1] == "~":
					warn("the SPF record ends in ~all: mail from others is marked, not refused")
				}
			}
		}
		// Mail without DMARC.
		if rec.Horizon == "public" && rec.TypeIs("MX") && rec.Name == "@" && rec.Values != nil && !slices.Equal(vals, []string{"0 ."}) {
			has := false
			for _, o := range all {
				has = has || (o.Horizon == "public" && o.Zone == rec.Zone && o.Name == "_dmarc" && o.TypeIs("TXT"))
			}
			if !has {
				warn("the zone takes mail but has no DMARC record")
			}
		}
		// DMARC reports to somewhere else.
		if rec.Horizon == "public" && rec.Name == "_dmarc" && rec.TypeIs("TXT") && rec.Values != nil {
			for _, v := range vals {
				var hosts []string
				for _, mm := range mailtoRe.FindAllStringSubmatch(v, -1) {
					hosts = append(hosts, host(mm[1]))
				}
				for _, hst := range uniqueSorted(hosts) {
					if setsOf("public", hst) == nil {
						warn(fmt.Sprintf("DMARC reports go to %s, which is no zone of this file: check the spelling (kit dns probe asks whether it exists)", hst))
					}
				}
			}
		}
		// A name of our own that is pointed at and has nothing (a challenge
		// name points at where an ACME client writes at run time).
		if rec.Source != "catalog" && rec.Values != nil && slices.Contains([]string{"CNAME", "MX", "SRV"}, rec.TypeText()) {
			for _, v := range vals {
				if v == "0 ." {
					continue
				}
				target := v
				if !rec.TypeIs("CNAME") {
					f := strings.Split(v, " ")
					target = f[len(f)-1]
				}
				target = host(target)
				sets := setsOf(rec.Horizon, target)
				if sets == nil {
					continue
				}
				if len(sets) == 0 {
					warn(fmt.Sprintf("points at %s, which has no record in this file", target))
				} else if !rec.TypeIs("CNAME") {
					addr := false
					for _, s := range sets {
						addr = addr || s.TypeIs("A") || s.TypeIs("AAAA")
					}
					if !addr {
						warn(fmt.Sprintf("points at %s, which has no address of its own", target))
					}
				}
			}
		}
		// Addresses nobody outside can reach.
		if rec.Horizon == "public" && rec.Values != nil {
			priv := false
			for _, v := range vals {
				priv = priv || (rec.TypeIs("A") && private4(v)) || (rec.TypeIs("AAAA") && isPrivate6(v))
			}
			if priv {
				warn("a private address in a public zone: " + strings.Join(vals, ", "))
			}
		}
		// A short TTL where a record is meant to stay as it is: the mail
		// records. Elsewhere a short TTL is a choice somebody made.
		if rec.TTL != nil && *rec.TTL < 300 {
			mail := rec.TypeIs("MX")
			if rec.TypeIs("TXT") && rec.Values != nil {
				for _, v := range vals {
					mail = mail || mailTxtRe.MatchString(strings.ToLower(v))
				}
			}
			if mail {
				warn(fmt.Sprintf("a TTL of %s seconds on a mail record", num(*rec.TTL)))
			}
		}
	}
	// A hint is weaker than a warning: something to look at once, with no
	// right answer the file could show.
	for _, zone := range zones["public"] {
		web, caa := false, false
		for _, rec := range all {
			if rec.Horizon != "public" || rec.Zone != zone {
				continue
			}
			if (rec.TypeIs("A") || rec.TypeIs("AAAA") || rec.TypeIs("CNAME")) && (rec.Name == "@" || rec.Name == "www" || strings.HasPrefix(rec.Name, "www.")) {
				web = true
			}
			if rec.Name == "@" && rec.TypeIs("CAA") {
				caa = true
			}
		}
		if web && !caa {
			out = append(out, lintRow{Level: "hint", Zone: "public/" + zone, Name: "@", Type: "CAA",
				Warning: `the zone has web names and no CAA record: any certificate authority may issue for it. State the ones in use, e.g. caa: [0 issue "<their domain>"]`})
		}
	}
	return out
}
