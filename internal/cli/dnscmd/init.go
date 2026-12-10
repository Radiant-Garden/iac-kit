package dnscmd

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/Radiant-Garden/iac-kit/internal/catalog"
	"github.com/Radiant-Garden/iac-kit/internal/cli"
)

var (
	bareRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)
	bareIPv4Re = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}$`)
	hostDot    = regexp.MustCompile(`([^ .])\.$`)
)

// y is a string the way a person would write it in YAML: bare where that is
// safe (a name, an IPv4 address), quoted everywhere else.
func y(s string) string {
	reserved := []string{"true", "false", "yes", "no", "on", "off", "null", "y", "n"}
	if (bareRe.MatchString(s) && !slices.Contains(reserved, strings.ToLower(s))) || bareIPv4Re.MatchString(s) {
		return s
	}
	return jsonString(s)
}

func oneOrMany(vs []string) string {
	if len(vs) == 1 {
		return y(vs[0])
	}
	parts := make([]string, len(vs))
	for i, v := range vs {
		parts[i] = y(v)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// keepHost drops the final dot of a host, as the records file writes it.
func keepHost(v string) string { return hostDot.ReplaceAllString(v, "$1") }

// init prints a first records file from listings of the zones: every record
// as its zone holds it, so audit reports no difference. It needs only the
// catalog: what the catalog derives is left out of the file it writes.
func (r *run) init() error {
	if len(r.o.Rest) == 0 {
		return cli.Fail(2, "dns init: needs at least one listing (kit dns listing hetzner makes one)")
	}
	l, err := readListings("init", r.o.Rest, true)
	if err != nil {
		return err
	}
	cres := catalog.Load(r.catalog)
	if !cres.OK() {
		return cli.Fail(2, "dns init: the catalog cannot be evaluated (kit catalog -f %s check says why)", r.catalog)
	}
	for _, line := range initLines(cres.Model, l) {
		fmt.Fprintln(cli.Stdout, line)
	}
	return nil
}

func initLines(cat *catalog.Model, l *value) []string {
	services := cli.Deref(cat.Site.Domains.Services, "")
	var challengeZone *string
	if cat.Site.Acme != nil {
		challengeZone = cat.Site.Acme.ChallengeZone
	}
	var challengeNames, labels []string
	for _, k := range cli.Sorted(cat.AcmeNames) {
		challengeNames = append(challengeNames, "_acme-challenge."+cat.AcmeNames[k].Name)
		labels = append(labels, cat.AcmeNames[k].Label)
	}
	pub := l.get("public")
	zoneSets := map[string][]listed{}
	var zoneNames []string
	if pub != nil {
		for i, z := range pub.keys {
			zoneSets[z] = listedSets(pub.vals[i])
			zoneNames = append(zoneNames, z)
		}
	}
	slices.Sort(zoneNames)
	kept := func(zone string, sets []listed) []listed {
		var out []listed
		for _, s := range sets {
			// the zone itself owns these
			if s.name == "@" && (s.typ == "NS" || s.typ == "SOA") {
				continue
			}
			// an ACME client writes and removes these
			if s.typ == "TXT" && (acmeName.MatchString(s.name) || (challengeZone != nil && zone == *challengeZone && slices.Contains(labels, s.name))) {
				continue
			}
			// the catalog derives these
			if zone == services && s.typ == "CNAME" && slices.Contains(challengeNames, s.name) {
				continue
			}
			out = append(out, s)
		}
		return out
	}
	only := func(sets []listed, name, typ, v string) bool {
		var m []listed
		for _, s := range sets {
			if s.name == name && s.typ == typ {
				m = append(m, s)
			}
		}
		return len(m) == 1 && slices.Equal(m[0].values, []string{v}) && m[0].ttl.isNull()
	}
	noMail := func(sets []listed) bool {
		return only(sets, "@", "MX", "0 .") && only(sets, "@", "TXT", "v=spf1 -all") &&
			only(sets, "_dmarc", "TXT", "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s") && only(sets, "*._domainkey", "TXT", "v=DKIM1; p=")
	}

	// An address that several names share is one fact: worth one name. The
	// IPv4 and the IPv6 address of one server sit on the same names, and are
	// one named address with both.
	type addrNames struct {
		value string
		names []string
	}
	byValue := map[string][]string{}
	for _, z := range zoneNames {
		for _, s := range zoneSets[z] {
			if s.typ != "A" && s.typ != "AAAA" {
				continue
			}
			fq := s.name + "." + z
			if s.name == "@" {
				fq = z
			}
			for _, v := range s.values {
				byValue[v] = append(byValue[v], fq)
			}
		}
	}
	var multi []addrNames
	for _, v := range cli.Sorted(byValue) {
		names := uniqueSorted(byValue[v])
		if len(names) > 1 {
			multi = append(multi, addrNames{v, names})
		}
	}
	sort.SliceStable(multi, func(i, j int) bool { return lessList(multi[i].names, multi[j].names) })
	var shared []string
	for i := 0; i < len(multi); {
		j := i
		for j < len(multi) && slices.Equal(multi[j].names, multi[i].names) {
			j++
		}
		var vals []string
		for _, a := range multi[i:j] {
			vals = append(vals, a.value)
		}
		sort.SliceStable(vals, func(a, b int) bool {
			return !strings.Contains(vals[a], ":") && strings.Contains(vals[b], ":")
		})
		shared = append(shared, "#     "+strings.Join(vals, " and ")+" on:")
		for _, w := range wrapped(multi[i].names, 66) {
			shared = append(shared, "#       "+w)
		}
		i = j
	}

	out := []string{
		"# A first records file, written by kit dns init from listings of the zones.",
		"# Every record stands here as its zone holds it, so kit dns audit reports no",
		"# difference against the same listings. Left out: NS and SOA of each zone,",
		"# what an ACME client writes, and the names the catalog derives.",
		"#",
		"# To do by hand, each as a change of its own:",
		"#   - An address of a server OpenTofu creates: declare it under `addresses`",
		"#     as tofu and point at it with `to:` (the lines marked \"address\").",
	}
	if len(shared) > 0 {
		out = append(out, "#     Addresses that several names share, each worth one named address:")
		out = append(out, shared...)
	}
	out = append(out,
		"#   - A `note:` where you know why a record exists; `protect: true` on the",
		"#     few records whose loss stops mail or a website.",
		"#   - kit dns lint and kit dns probe --connect say what is likely a mistake.",
		"schema: 1",
		"",
		"public:")
	for _, zone := range zoneNames {
		sets := kept(zone, zoneSets[zone])
		nm := noMail(sets)
		if nm {
			var rest []listed
			for _, s := range sets {
				mailRec := (s.name == "@" && (s.typ == "MX" || s.typ == "TXT")) || ((s.name == "_dmarc" || s.name == "*._domainkey") && s.typ == "TXT")
				if !mailRec {
					rest = append(rest, s)
				}
			}
			sets = rest
		}
		if len(sets) == 0 && !nm {
			out = append(out, "  "+y(zone)+": {}")
			continue
		}
		out = append(out, "  "+y(zone)+":")
		if nm {
			out = append(out, "    mail: none")
		}
		if len(sets) > 0 {
			out = append(out, "    records:")
		}
		sorted := slices.Clone(sets)
		sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].name < sorted[j].name })
		for i := 0; i < len(sorted); {
			j := i
			for j < len(sorted) && sorted[j].name == sorted[i].name {
				j++
			}
			g := sorted[i:j]
			out = append(out, "      "+y(g[0].name)+":")
			for _, s := range g {
				for _, f := range field(s) {
					out = append(out, "        "+f)
				}
			}
			var other, ttl []string
			for _, s := range g {
				if !slices.Contains([]string{"A", "AAAA", "CNAME", "TXT", "MX", "CAA"}, s.typ) {
					qs := make([]string, len(s.values))
					for k, v := range s.values {
						qs[k] = jsonString(v)
					}
					other = append(other, s.typ+": ["+strings.Join(qs, ", ")+"]")
				}
			}
			if len(other) > 0 {
				out = append(out, "        other: { "+strings.Join(other, ", ")+" }")
			}
			for _, s := range g {
				if !s.ttl.isNull() {
					ttl = append(ttl, strings.ToLower(s.typ)+": "+s.ttl.text())
				}
			}
			if len(ttl) > 0 {
				out = append(out, "        ttl: { "+strings.Join(ttl, ", ")+" }")
			}
			i = j
		}
	}
	return out
}

// field is the lines of one record set. txt, mx and caa are always lists,
// one value a line: a second value is then one more line.
func field(s listed) []string {
	switch s.typ {
	case "A":
		return []string{"a: " + oneOrMany(s.values) + "   # address"}
	case "AAAA":
		return []string{"aaaa: " + oneOrMany(s.values) + "   # address"}
	case "CNAME":
		v := ""
		if len(s.values) > 0 {
			v = s.values[0]
		}
		return []string{"cname: " + y(keepHost(v))}
	case "TXT", "MX", "CAA":
		out := []string{strings.ToLower(s.typ) + ":"}
		for _, v := range s.values {
			if s.typ == "MX" && v != "0 ." {
				v = keepHost(v)
			}
			out = append(out, "  - "+jsonString(v))
		}
		return out
	}
	return nil
}

// wrapped puts names in lines of at most width characters, a comma after
// each but the last.
func wrapped(names []string, width int) []string {
	lines := []string{""}
	for _, n := range names {
		last := len(lines) - 1
		switch {
		case lines[last] == "":
			lines[last] = n
		case len(lines[last])+2+len(n) < width:
			lines[last] += ", " + n
		default:
			lines[last] += ","
			lines = append(lines, n)
		}
	}
	return lines
}

func lessList(a, b []string) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}
