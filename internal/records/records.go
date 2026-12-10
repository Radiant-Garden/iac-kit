package records

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Radiant-Garden/iac-kit/internal/catalog"
	"github.com/Radiant-Garden/iac-kit/internal/rule"
	"github.com/Radiant-Garden/iac-kit/internal/source"
)

// SchemaFile is the records file's schema, carried in the program.
const SchemaFile = "dns.v1.schema.json"

const nullS = "<null>"

// Result of checking a records file.
type Result struct {
	Model    *Model
	Findings *rule.Set
}

// OK says whether no rule is broken.
func (r *Result) OK() bool { return len(r.Findings.Findings) == 0 }

// Load reads and checks a records file against a catalog's model. addresses
// is what a root gives for the addresses marked tofu; nil where only the
// file is read: those records then say what they point to instead of a value.
func Load(file string, cat *catalog.Model, addresses map[string]RootAddress) *Result {
	root, problems := source.Read(file)
	return check(file, root, problems, cat, addresses)
}

// Parse is Load with the file given in memory.
func Parse(file string, data []byte, cat *catalog.Model, addresses map[string]RootAddress) *Result {
	root, problems := source.Parse(file, data)
	return check(file, root, problems, cat, addresses)
}

func check(file string, root *source.Node, problems []source.Problem, cat *catalog.Model, addresses map[string]RootAddress) *Result {
	set := &rule.Set{Prefix: "DNS: ", Root: root, File: file}
	set.FromRead(problems)
	if root == nil {
		return &Result{Findings: set}
	}
	sch, err := source.LoadSchema(SchemaFile)
	if err != nil {
		panic(err)
	}
	c := &checker{root: root, set: set, sch: sch, cat: cat, addrs: addresses}
	m := c.derive()
	set.FromSchema(sch.Check(root))
	return &Result{Model: m, Findings: set}
}

type checker struct {
	root  *source.Node
	set   *rule.Set
	sch   *source.Schema
	cat   *catalog.Model
	addrs map[string]RootAddress
}

func p(segs ...string) source.Path { return source.Path(segs) }

func at(text string, path source.Path) rule.Item { return rule.At(text, path) }

func (c *checker) pattern(pointer string) *regexp.Regexp {
	s, ok := c.sch.Def(pointer).(string)
	if !ok {
		panic("no pattern in the schema at " + pointer)
	}
	return regexp.MustCompile(s)
}

func strp(s string) *string { return &s }

func lp(s []string) *[]string { return &s }

// values reads a single value or a list of them; nil when absent or null.
// A null in a list is "<null>".
func values(n *source.Node) []string {
	if n.IsNull() {
		return nil
	}
	if n.IsSeq() {
		out := []string{}
		for _, it := range n.Items {
			if s := it.Str(); s != nil {
				out = append(out, *s)
			} else {
				out = append(out, nullS)
			}
		}
		return out
	}
	if s := n.Str(); s != nil {
		return []string{*s}
	}
	return []string{nullS}
}

var ipv4Re = regexp.MustCompile(`^([0-9]{1,3}\.){3}[0-9]{1,3}$`)

func ipv4OK(v string) bool {
	if !ipv4Re.MatchString(v) {
		return false
	}
	_, _, err := net.ParseCIDR(v + "/32")
	return err == nil
}

func ipv6OK(v string) bool {
	if !strings.Contains(v, ":") {
		return false
	}
	_, _, err := net.ParseCIDR(v + "/128")
	return err == nil
}

// A set is one statement of a name and type: from the file, the catalog or
// `mail: none`.
type set struct {
	horizon, zone, name string
	path                source.Path // the record in the file; nil for catalog and mail
	typ, ttlKey         string
	values              *[]string
	to                  *string
	peer                *string // an instance name: the instance whose peer it points at
	source, detail      string
	node                *source.Node // the record, for its ttl, note and protect
}

func (s set) key() string  { return s.horizon + "/" + s.zone + "/" + s.name + "/" + s.typ }
func (s set) spot() string { return s.horizon + "/" + s.zone + "/" + s.name }
func (s set) pathText() string {
	return s.path.String()
}

type zoneRow struct {
	horizon, zone string
	path          source.Path
	node          *source.Node
}

type recordRow struct {
	horizon, zone, name string
	path                source.Path
	node                *source.Node
}

type addressRow struct {
	name, family string
	tofu         bool
	literal      []string
	path         source.Path
}

type cnameRow struct {
	r        recordRow
	given    string
	relative bool
	target   string
}

var horizons = []string{"public", "internal"}

func (c *checker) derive() *Model {
	S := c.set
	raw := c.root
	rawAddresses := raw.Get("addresses")
	rawZones := map[string]*source.Node{"public": raw.Get("public"), "internal": raw.Get("internal")}

	var services string
	if c.cat.Site.Domains.Services != nil {
		services = *c.cat.Site.Domains.Services
	}
	dnsOn := c.cat.Site.DNS != nil
	challengesOn := len(c.cat.AcmeNames) > 0

	addressNames := nonNil(rawAddresses.KeyNames())
	zoneNames := map[string][]string{}
	var zones []zoneRow
	for _, h := range horizons {
		zoneNames[h] = nonNil(rawZones[h].KeyNames())
		for _, z := range zoneNames[h] {
			zones = append(zones, zoneRow{h, z, p(h, z), rawZones[h].Get(z)})
		}
	}
	var recs []recordRow
	for _, z := range zones {
		rn := z.node.Get("records")
		for _, n := range rn.KeyNames() {
			recs = append(recs, recordRow{z.horizon, z.zone, n, z.path.Child("records").Child(n), rn.Get(n)})
		}
	}

	// ── Structure ───────────────────────────────────────────────────────────
	if v := raw.Get("schema"); v == nil || v.Kind != source.Int || v.Text != "1" {
		S.Fail(ruleSchemaVersion, p("schema"))
	}
	var notMaps []rule.Item
	for _, k := range []string{"addresses", "public", "internal"} {
		if v := raw.Get(k); !v.IsNull() && !v.IsMap() {
			notMaps = append(notMaps, at(k, p(k)))
		}
	}
	for _, n := range addressNames {
		if !rawAddresses.Get(n).IsMap() {
			notMaps = append(notMaps, at("addresses."+n, p("addresses", n)))
		}
	}
	for _, z := range zones {
		if !z.node.IsNull() && !z.node.IsMap() {
			notMaps = append(notMaps, at(z.path.String(), z.path))
		}
	}
	for _, z := range zones {
		if r := z.node.Get("records"); !r.IsNull() && !r.IsMap() {
			notMaps = append(notMaps, at(z.path.String()+".records", z.path.Child("records")))
		}
	}
	for _, r := range recs {
		if !r.node.IsNull() && !r.node.IsMap() {
			notMaps = append(notMaps, at(r.path.String(), r.path))
		}
	}

	zoneRe := c.pattern("/$defs/zone_name/pattern")
	nameRe := c.pattern("/$defs/record_name/pattern")
	var badNames []rule.Item
	for _, z := range zones {
		if !zoneRe.MatchString(z.zone) {
			badNames = append(badNames, at(z.path.String(), z.path))
		}
	}
	for _, r := range recs {
		if !nameRe.MatchString(r.name) {
			badNames = append(badNames, at(r.path.String(), r.path))
		}
	}

	mailOf := func(z zoneRow) *source.Node { return z.node.Get("mail") }
	mailNone := map[string]bool{}
	var badMail []rule.Item
	for _, z := range zones {
		m := mailOf(z)
		if z.horizon != "public" || m.IsNull() {
			continue
		}
		if m.Kind == source.String && m.Text == "none" {
			mailNone[z.zone] = true
			continue
		}
		badMail = append(badMail, at(z.path.String()+".mail = "+strOrNull(m), z.path.Child("mail")))
	}

	var internalNoDNS []rule.Item
	if !dnsOn {
		for _, z := range zoneNames["internal"] {
			internalNoDNS = append(internalNoDNS, at("internal."+z, p("internal", z)))
		}
	}
	var challengeZones []rule.Item
	if challengesOn {
		cands := []*string{c.cat.Site.Domains.Services}
		if c.cat.Site.Acme != nil {
			cands = append(cands, c.cat.Site.Acme.ChallengeZone)
		} else {
			cands = append(cands, nil)
		}
		for _, z := range cands {
			if z != nil && !slices.Contains(zoneNames["public"], *z) {
				challengeZones = append(challengeZones, at("public."+*z, p("public")))
			}
		}
	}

	// ── Addresses ───────────────────────────────────────────────────────────
	families := []string{"a", "aaaa"}
	var addrRows []addressRow
	for _, n := range addressNames {
		an := rawAddresses.Get(n)
		for _, f := range families {
			v := an.Get(f)
			if v.IsNull() {
				continue
			}
			row := addressRow{name: n, family: f, path: p("addresses", n, f)}
			row.tofu = v.Kind == source.String && v.Text == "tofu"
			if !row.tofu {
				row.literal = values(v)
			}
			addrRows = append(addrRows, row)
		}
	}
	addrValue := map[string]*[]string{}
	addrFamilies := map[string][]string{}
	for _, r := range addrRows {
		k := r.name + "/" + r.family
		if _, ok := addrValue[k]; ok {
			continue
		}
		addrFamilies[r.name] = append(addrFamilies[r.name], r.family)
		switch {
		case !r.tofu:
			addrValue[k] = lp(r.literal)
		case c.addrs == nil:
			addrValue[k] = nil
		default:
			addrValue[k] = rootValue(c.addrs, r.name, r.family)
		}
	}
	addresses := map[string]Address{}
	for _, n := range addressNames {
		a := Address{Tofu: []string{}}
		if slices.Contains(addrFamilies[n], "a") {
			a.A = addrValue[n+"/a"]
		}
		if slices.Contains(addrFamilies[n], "aaaa") {
			a.AAAA = addrValue[n+"/aaaa"]
		}
		for _, r := range addrRows {
			if r.name == n && r.tofu {
				a.Tofu = append(a.Tofu, r.family)
			}
		}
		addresses[n] = a
	}
	var emptyAddrs, badAddrValues []rule.Item
	for _, n := range addressNames {
		if rawAddresses.Get(n).IsMap() && len(addrFamilies[n]) == 0 {
			emptyAddrs = append(emptyAddrs, at(n, p("addresses", n)))
		}
	}
	for _, r := range addrRows {
		for i, v := range r.literal {
			ok := ipv4OK(v)
			if r.family == "aaaa" {
				ok = ipv6OK(v)
			}
			if !ok {
				badAddrValues = append(badAddrValues, at(fmt.Sprintf("addresses.%s.%s: %s", r.name, r.family, v), itemPath(r.path, rawAddresses.Get(r.name).Get(r.family), i)))
			}
		}
	}
	type use struct {
		name string
		by   recordRow
	}
	var uses []use
	for _, r := range recs {
		if t := r.node.Get("to"); !t.IsNull() {
			uses = append(uses, use{strOrNull(t), r})
		}
	}
	var undeclared, unused, rootRule []rule.Item
	for _, u := range uses {
		if !slices.Contains(addressNames, u.name) {
			undeclared = append(undeclared, at(u.by.path.String()+": "+u.name, u.by.path.Child("to")))
		}
	}
	for _, n := range addressNames {
		used := false
		for _, u := range uses {
			used = used || u.name == n
		}
		if !used {
			unused = append(unused, at(n, p("addresses", n)))
		}
	}
	if c.addrs != nil {
		var marked, given []string
		for _, r := range addrRows {
			if r.tofu {
				marked = append(marked, r.name+"."+r.family)
			}
		}
		for _, n := range sortedKeys(c.addrs) {
			if c.addrs[n].A != nil {
				given = append(given, n+".a")
			}
			if c.addrs[n].AAAA != nil {
				given = append(given, n+".aaaa")
			}
		}
		for _, k := range marked {
			if !slices.Contains(given, k) {
				rootRule = append(rootRule, at("missing "+k, p("addresses")))
			}
		}
		for _, k := range given {
			if !slices.Contains(marked, k) {
				rootRule = append(rootRule, at("not marked tofu: "+k, p("addresses")))
			}
		}
	}

	// ── Records from the file ───────────────────────────────────────────────
	listFields := []string{"a", "aaaa", "txt", "mx", "caa"}
	var cnames []cnameRow
	for _, r := range recs {
		cn := r.node.Get("cname")
		if cn.IsNull() {
			continue
		}
		given := strOrNull(cn)
		row := cnameRow{r: r, given: given, relative: !strings.Contains(given, ".")}
		if row.relative {
			row.target = given + "." + r.zone
		} else {
			row.target = strings.TrimSuffix(given, ".")
		}
		cnames = append(cnames, row)
	}
	mxKeepRe := regexp.MustCompile(` \.$`)
	var fileSets []set
	for _, r := range recs {
		for _, f := range listFields {
			v := values(r.node.Get(f))
			if v == nil {
				continue
			}
			if f == "mx" {
				for i, x := range v {
					if !mxKeepRe.MatchString(x) {
						v[i] = strings.TrimSuffix(x, ".")
					}
				}
			}
			fileSets = append(fileSets, set{horizon: r.horizon, zone: r.zone, name: r.name, path: r.path, typ: strings.ToUpper(f), ttlKey: f, values: lp(v), source: "records", node: r.node})
		}
	}
	for _, cn := range cnames {
		r := cn.r
		fileSets = append(fileSets, set{horizon: r.horizon, zone: r.zone, name: r.name, path: r.path, typ: "CNAME", ttlKey: "cname", values: lp([]string{cn.target}), source: "records", node: r.node})
	}
	for _, u := range uses {
		r := u.by
		for _, f := range addrFamilies[u.name] {
			fileSets = append(fileSets, set{horizon: r.horizon, zone: r.zone, name: r.name, path: r.path, typ: strings.ToUpper(f), ttlKey: f, values: addrValue[u.name+"/"+f], to: strp(u.name), source: "records", detail: "address " + u.name, node: r.node})
		}
	}
	otherTypes := func(r recordRow) []string { return nonNil(r.node.Get("other").KeyNames()) }
	for _, r := range recs {
		for _, t := range otherTypes(r) {
			fileSets = append(fileSets, set{horizon: r.horizon, zone: r.zone, name: r.name, path: r.path, typ: t, ttlKey: strings.ToLower(t), values: lp(values(r.node.Get("other").Get(t))), source: "records", node: r.node})
		}
	}

	var emptyRecs, badRecValues, badMX []rule.Item
	for _, r := range recs {
		has := false
		for _, s := range fileSets {
			has = has || slices.Equal(s.path, r.path)
		}
		if !has && r.node.Get("to").IsNull() {
			emptyRecs = append(emptyRecs, at(r.path.String(), r.path))
		}
	}
	mxRe := regexp.MustCompile(`^[0-9]{1,5} (\.|[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+)$`)
	for _, s := range fileSets {
		if (s.typ == "A" || s.typ == "AAAA") && s.to == nil {
			for _, v := range s.vals() {
				ok := ipv4OK(v)
				if s.typ == "AAAA" {
					ok = ipv6OK(v)
				}
				if !ok {
					badRecValues = append(badRecValues, at(fmt.Sprintf("%s.%s: %s", s.pathText(), s.ttlKey, v), s.path.Child(s.ttlKey)))
				}
			}
		}
		if s.typ == "MX" {
			for _, v := range s.vals() {
				if !mxRe.MatchString(v) {
					badMX = append(badMX, at(fmt.Sprintf("%s.mx: %s", s.pathText(), v), s.path.Child("mx")))
				}
			}
		}
	}

	var challengeZone *string
	if c.cat.Site.Acme != nil {
		challengeZone = c.cat.Site.Acme.ChallengeZone
	}
	var labels []string
	for _, a := range c.cat.AcmeNames {
		labels = append(labels, a.Label)
	}
	acmeRe := regexp.MustCompile(`^_acme-challenge(\.|$)`)
	var acmeOwned, txtASCII []rule.Item
	for _, s := range fileSets {
		if s.typ == "TXT" && s.source == "records" {
			for _, v := range s.vals() {
				if !printableASCII(v) {
					txtASCII = append(txtASCII, at(fmt.Sprintf("%s.txt: %q", s.pathText(), v), s.path.Child("txt")))
				}
			}
		}
		if s.typ == "TXT" && (acmeRe.MatchString(s.name) || (challengeZone != nil && s.zone == *challengeZone && slices.Contains(labels, s.name))) {
			acmeOwned = append(acmeOwned, at(s.pathText()+".txt", s.path.Child("txt")))
		}
	}

	firstClass := []string{"A", "AAAA", "CNAME", "TXT", "MX", "CAA"}
	typeRe := regexp.MustCompile(`^[A-Z][A-Z0-9]*$`)
	var badOther, badNotes, badTTLs []rule.Item
	for _, r := range recs {
		for _, t := range otherTypes(r) {
			if !typeRe.MatchString(t) || slices.Contains(firstClass, t) || ((t == "NS" || t == "SOA") && r.name == "@") {
				badOther = append(badOther, at(r.path.String()+".other."+t, r.path.Child("other").Child(t)))
			}
		}
	}
	noteRe := regexp.MustCompile(`^\S[^\n\r]{0,254}$`)
	for _, r := range recs {
		n := r.node.Get("note")
		if n.IsNull() {
			continue
		}
		if s := n.Str(); s == nil || !noteRe.MatchString(*s) {
			badNotes = append(badNotes, at(r.path.String(), r.path.Child("note")))
		}
	}
	for _, r := range recs {
		ttl := r.node.Get("ttl")
		for _, k := range nonNil(ttl.KeyNames()) {
			stated := false
			for _, s := range fileSets {
				stated = stated || (slices.Equal(s.path, r.path) && s.ttlKey == k)
			}
			v := ttl.Get(k)
			f, ok := v.Number()
			if !stated || !ok || f < 60 || f != float64(int64(f)) {
				// Say why where it is not plain: a type the record lacks, or a
				// number in quotes, which reads like the right value.
				why := ""
				switch {
				case !stated:
					why = " (the record has no " + strings.ToUpper(k) + ")"
				case !ok && v.Kind == source.String:
					why = " (\"" + v.Text + "\" is text: write the number without quotes)"
				}
				badTTLs = append(badTTLs, at(r.path.String()+".ttl."+k+why, r.path.Child("ttl").Child(k)))
			}
		}
	}

	// ── Records from the catalog and from `mail` ────────────────────────────
	var catalogSets []set
	if dnsOn {
		for _, fqdn := range sortedKeys(c.cat.ServiceNames) {
			sn := c.cat.ServiceNames[fqdn]
			s := set{horizon: "internal", zone: services, name: sn.Name, typ: sn.Type, source: "catalog"}
			if sn.Target != nil {
				s.values = lp([]string{*sn.Target})
			}
			switch {
			case sn.Resource != nil:
				s.detail = "routed device"
			case sn.Target == nil:
				s.detail = "peer " + deref(sn.Instance)
				s.peer = sn.Instance
			default:
				s.detail = "alias of " + deref(sn.Instance)
			}
			catalogSets = append(catalogSets, s)
		}
	}
	for _, fqdn := range sortedKeys(c.cat.AcmeNames) {
		an := c.cat.AcmeNames[fqdn]
		catalogSets = append(catalogSets, set{horizon: "public", zone: services, name: "_acme-challenge." + an.Name, typ: "CNAME", values: lp([]string{an.Target}), source: "catalog", detail: "challenge of " + an.Name})
	}
	var mailSets []set
	for _, z := range zones {
		if z.horizon != "public" || !mailNone[z.zone] {
			continue
		}
		mk := func(name, typ, v string) set {
			return set{horizon: "public", zone: z.zone, name: name, typ: typ, values: lp([]string{v}), source: "mail", detail: "no mail"}
		}
		mailSets = append(mailSets,
			mk("@", "MX", "0 ."),
			mk("@", "TXT", "v=spf1 -all"),
			mk("_dmarc", "TXT", "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s"),
			mk("*._domainkey", "TXT", "v=DKIM1; p="))
	}

	// ── The list ────────────────────────────────────────────────────────────
	all := append(append(append([]set{}, fileSets...), catalogSets...), mailSets...)
	groups := map[string][]set{}
	var order []string
	for _, s := range all {
		if _, ok := groups[s.key()]; !ok {
			order = append(order, s.key())
		}
		groups[s.key()] = append(groups[s.key()], s)
	}
	records := map[string]Record{}
	for _, k := range order {
		g := groups[k]
		r := Record{Horizon: g[0].horizon, Zone: g[0].zone, Name: g[0].name, Type: strp(g[0].typ)}
		r.FQDN = g[0].name + "." + g[0].zone
		if g[0].name == "@" {
			r.FQDN = g[0].zone
		}
		known := true
		vals := []string{}
		var sources, details []string
		for _, s := range g {
			if s.values == nil {
				known = false
			} else {
				vals = append(vals, *s.values...)
			}
			if s.to != nil && r.To == nil {
				r.To = s.to
			}
			if s.peer != nil && r.Peer == nil {
				r.Peer = s.peer
			}
			if !slices.Contains(sources, s.source) {
				sources = append(sources, s.source)
			}
			if s.detail != "" && !slices.Contains(details, s.detail) {
				details = append(details, s.detail)
			}
			if s.path != nil {
				if t := s.node.Get("ttl").Get(s.ttlKey); !t.IsNull() && r.TTL == nil {
					if f, ok := t.Number(); ok {
						r.TTL = &f
					}
				}
				if n := s.node.Get("note"); !n.IsNull() && r.Note == nil {
					r.Note = n.Str()
				}
				if b, ok := s.node.Get("protect").BoolVal(); ok && b {
					r.Protect = true
				}
			}
		}
		if known {
			r.Values = lp(vals)
		}
		r.Source = strings.Join(sources, "+")
		r.Detail = strings.Join(details, ", ")
		switch {
		case r.Peer != nil:
			r.Kind = "peer"
		case r.To != nil:
			r.Kind = "address"
		default:
			r.Kind = "stated"
		}
		if r.Kind == "peer" {
			// The rules above saw it as the CNAME the catalog derives; the
			// list leaves the type to the driver.
			r.Type = nil
			k = PeerKey(r.Horizon, r.Zone, r.Name)
		}
		records[k] = r
	}
	endsAt(records)

	// <prefix>:: is the network, not a host in it.
	var network []rule.Item
	for _, k := range sortedKeys(records) {
		r := records[k]
		if !r.TypeIs("AAAA") || r.Values == nil {
			continue
		}
		for _, v := range *r.Values {
			if strings.HasSuffix(v, "::") {
				network = append(network, at(k+": "+v, networkPath(groups[k])))
			}
		}
	}

	zonesOut := Zones{Public: map[string]PublicZone{}, Internal: map[string]InternalZone{}}
	for _, z := range zones {
		if z.horizon == "public" {
			var mail *string
			if m := mailOf(z); !m.IsNull() {
				mail = m.Str()
			}
			zonesOut.Public[z.zone] = PublicZone{Mail: mail}
		}
	}
	var internalZones []string
	if dnsOn {
		internalZones = append(internalZones, services)
	}
	internalZones = append(internalZones, zoneNames["internal"]...)
	for _, z := range internalZones {
		var prov *string
		if c.cat.Site.DNS != nil {
			prov = c.cat.Site.DNS.Provider
		}
		zonesOut.Internal[z] = InternalZone{Provider: prov, Catalog: z == services}
	}

	// One writer per name and type.
	var dupSets, cnameOther []rule.Item
	byKey, byKeyOrder := groupSets(fileSets, set.key)
	for _, k := range sortedCopy(byKeyOrder) {
		g := byKey[k]
		if len(g) < 2 {
			continue
		}
		var ds []string
		for _, s := range g {
			d := s.detail
			if d == "" {
				d = "stated"
			}
			ds = append(ds, d)
		}
		text := fmt.Sprintf("%s (%s)", k, strings.Join(ds, ", "))
		for _, s := range g {
			dupSets = append(dupSets, at(text, s.path))
		}
	}
	bySpot, bySpotOrder := groupSets(fileSets, set.spot)
	for _, k := range sortedCopy(bySpotOrder) {
		g := bySpot[k]
		var types []string
		for _, s := range g {
			types = append(types, s.typ)
		}
		if slices.Contains(types, "CNAME") && len(distinct(types)) > 1 {
			cnameOther = append(cnameOther, at(k, g[0].path))
		}
	}
	var catalogSpots []string
	for _, s := range all {
		if s.source == "catalog" {
			catalogSpots = append(catalogSpots, s.spot())
		}
	}
	var catalogNames, publicShadows, mailContra, cnameTargets, routedAddrs []rule.Item
	for _, s := range all {
		if s.source == "records" && slices.Contains(catalogSpots, s.spot()) {
			catalogNames = append(catalogNames, at(s.pathText(), s.path))
		}
	}
	var internalCatalogNames []string
	for _, s := range catalogSets {
		if s.horizon == "internal" {
			internalCatalogNames = append(internalCatalogNames, s.name)
		}
	}
	for _, s := range fileSets {
		if s.horizon == "public" && s.zone == services && slices.Contains(internalCatalogNames, s.name) {
			publicShadows = append(publicShadows, at(s.pathText(), s.path))
		}
	}
	for _, s := range fileSets {
		if s.horizon != "public" || !mailNone[s.zone] {
			continue
		}
		spf := false
		for _, v := range s.vals() {
			spf = spf || strings.HasPrefix(strings.ToLower(v), "v=spf1")
		}
		if (s.name == "@" && s.typ == "MX") || (s.name == "@" && s.typ == "TXT" && spf) ||
			(s.name == "_dmarc" && s.typ == "TXT") || (s.name == "*._domainkey" && s.typ == "TXT") {
			mailContra = append(mailContra, at(s.pathText()+"."+s.ttlKey, s.path.Child(s.ttlKey)))
		}
	}
	var spots []string
	for _, s := range all {
		spots = append(spots, s.spot())
	}
	for _, cn := range cnames {
		if cn.relative && !slices.Contains(spots, cn.r.horizon+"/"+cn.r.zone+"/"+cn.given) {
			cnameTargets = append(cnameTargets, at(cn.r.path.String()+": "+cn.given, cn.r.path.Child("cname")))
		}
	}
	var routed []string
	for _, s := range catalogSets {
		if s.detail == "routed device" && s.values != nil && len(*s.values) > 0 {
			routed = append(routed, (*s.values)[0])
		}
	}
	for _, s := range fileSets {
		if s.typ == "A" && s.to == nil {
			for _, v := range s.vals() {
				if slices.Contains(routed, v) {
					routedAddrs = append(routedAddrs, at(s.pathText()+": "+v, s.path.Child("a")))
				}
			}
		}
	}
	for _, r := range addrRows {
		if r.family == "a" {
			for _, v := range r.literal {
				if slices.Contains(routed, v) {
					routedAddrs = append(routedAddrs, at("addresses."+r.name+": "+v, r.path))
				}
			}
		}
	}

	// ── Report, in the order the module did ─────────────────────────────────
	S.Report(ruleNotMaps, notMaps...)
	S.Report(ruleBadNames, badNames...)
	S.Report(ruleUnsupportedMail, badMail...)
	S.Report(ruleInternalNoDNS, internalNoDNS...)
	S.Report(ruleChallengeZones, challengeZones...)
	S.Report(ruleEmptyAddresses, emptyAddrs...)
	S.Report(ruleBadAddressValues, badAddrValues...)
	S.Report(ruleUndeclared, undeclared...)
	S.Report(ruleUnused, unused...)
	S.Report(ruleRootAddresses, rootRule...)
	S.Report(ruleEmptyRecords, emptyRecs...)
	S.Report(ruleBadRecordValues, badRecValues...)
	S.Report(ruleBadMX, badMX...)
	S.Report(ruleAcmeOwned, acmeOwned...)
	S.Report(ruleTxtASCII, txtASCII...)
	S.Report(ruleNetworkAddresses, network...)
	S.Report(ruleBadOtherTypes, badOther...)
	S.Report(ruleBadNotes, badNotes...)
	S.Report(ruleBadTTLs, badTTLs...)
	S.Report(ruleDuplicateSets, dupSets...)
	S.Report(ruleCnameAndOther, cnameOther...)
	S.Report(ruleCatalogNames, catalogNames...)
	S.Report(rulePublicShadows, publicShadows...)
	S.Report(ruleMailContradiction, mailContra...)
	S.Report(ruleCnameTargets, cnameTargets...)
	S.Report(ruleRoutedAddresses, routedAddrs...)

	return &Model{Zones: zonesOut, Addresses: addresses, Records: records}
}

// rootValue is what the root gives for an address and family, or nil.
func rootValue(addrs map[string]RootAddress, name, family string) *[]string {
	a, ok := addrs[name]
	if !ok {
		return nil
	}
	v := a.A
	if family == "aaaa" {
		v = a.AAAA
	}
	if v == nil {
		return nil
	}
	return lp(append([]string{}, v...))
}

// networkPath is where an AAAA comes from: the record in the file, or the
// list of addresses for one the root gives.
func networkPath(g []set) source.Path {
	for _, s := range g {
		if s.path != nil {
			if s.to != nil {
				return p("addresses", *s.to, "aaaa")
			}
			return s.path.Child("aaaa")
		}
	}
	return nil
}

func itemPath(base source.Path, n *source.Node, i int) source.Path {
	if n.IsSeq() {
		return base.Child(strconv.Itoa(i))
	}
	return base
}

func groupSets(sets []set, key func(set) string) (map[string][]set, []string) {
	out := map[string][]set{}
	var order []string
	for _, s := range sets {
		k := key(s)
		if _, ok := out[k]; !ok {
			order = append(order, k)
		}
		out[k] = append(out[k], s)
	}
	return out, order
}

func strOrNull(n *source.Node) string {
	if s := n.Str(); s != nil {
		return *s
	}
	return nullS
}

func deref(s *string) string {
	if s == nil {
		return "null"
	}
	return *s
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func sortedCopy(s []string) []string {
	c := slices.Clone(s)
	slices.Sort(c)
	return c
}

func distinct(xs []string) []string {
	out := []string{}
	for _, x := range xs {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// vals are the values of a set; none where they are not known here.
func (s set) vals() []string {
	if s.values == nil {
		return nil
	}
	return *s.values
}

// printableASCII: every character from space to tilde.
func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// endsAt follows every name to the instance whose peer it finally depends
// on: an instance name ends at itself; a CNAME ends where the name it points
// at ends, if that name is in the list in the same horizon. Names are
// compared without a final dot and in lower case. A loop ends nowhere.
func endsAt(records map[string]Record) {
	cname := map[string]string{} // <horizon>/<fqdn> => key of its CNAME or instance name
	for k, r := range records {
		if r.Kind == "peer" || r.TypeIs("CNAME") {
			cname[r.Horizon+"/"+strings.ToLower(r.FQDN)] = k
		}
	}
	var follow func(k string, seen map[string]bool) *string
	follow = func(k string, seen map[string]bool) *string {
		if seen[k] {
			return nil
		}
		seen[k] = true
		r := records[k]
		if r.Kind == "peer" {
			return r.Peer
		}
		if !r.TypeIs("CNAME") || r.Values == nil || len(*r.Values) != 1 {
			return nil
		}
		target := strings.ToLower(strings.TrimSuffix((*r.Values)[0], "."))
		next, ok := cname[r.Horizon+"/"+target]
		if !ok {
			return nil
		}
		return follow(next, seen)
	}
	for _, k := range sortedKeys(records) {
		r := records[k]
		r.EndsAt = follow(k, map[string]bool{})
		records[k] = r
	}
}
