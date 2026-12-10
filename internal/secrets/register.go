package secrets

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Radiant-Garden/iac-kit/internal/rule"
	"github.com/Radiant-Garden/iac-kit/internal/source"
)

// SchemaFile is the register's schema, carried in the program.
const SchemaFile = "secrets.v1.schema.json"

const nullS = "<null>"

var (
	reTimestamp   = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2})T00:00:00Z$`)
	reDate        = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
	rePlaceholder = regexp.MustCompile(`\{([a-z]+)\}`)
	reLineBreak   = regexp.MustCompile(`[\t\r\n]`)
)

// Input is what the register is checked with.
type Input struct {
	// Root is the register, read; Set.Root must be the same tree.
	Root *source.Node
	// Inventory is what the store holds.
	Inventory []Entry
	// Also: credentials kept elsewhere, by name; nil for none.
	Also *source.Node
}

func p(segs ...string) source.Path { return source.Path(segs) }

func at(text string, path source.Path) rule.Item { return rule.At(text, path) }

func strp(s string) *string { return &s }

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// text is a scalar as text (tostring); nil for null, absent, a map or a list.
func text(n *source.Node) *string { return n.Str() }

// cutDate cuts a timestamp at midnight back to its date, as the module did for
// what yamldecode() made of an unquoted date.
func cutDate(s *string) *string {
	if s == nil {
		return nil
	}
	if m := reTimestamp.FindStringSubmatch(*s); m != nil {
		return strp(m[1])
	}
	return s
}

// ValidDate: YYYY-MM-DD and a day that exists.
func ValidDate(s string) bool {
	if !reDate.MatchString(s) {
		return false
	}
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

// items of a value as the module's splat `x[*]` read them: a list gives its
// items, null none, anything else itself.
func splat(n *source.Node) []*source.Node {
	switch {
	case n.IsNull():
		return nil
	case n.IsSeq():
		return n.Items
	}
	return []*source.Node{n}
}

func isText(n *source.Node) bool {
	return n != nil && n.Kind == source.String
}

type grouped struct {
	keys []string
	by   map[string][]string
}

func (g *grouped) add(k, v string) {
	if g.by == nil {
		g.by = map[string][]string{}
	}
	if _, ok := g.by[k]; !ok {
		g.keys = append(g.keys, k)
	}
	g.by[k] = append(g.by[k], v)
}

func (g *grouped) sorted() []string {
	k := slices.Clone(g.keys)
	slices.Sort(k)
	return k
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

type account struct {
	issuer, name string
	kind, person *string
}

type credential struct {
	name       string
	keysGiven  bool
	keysOK     bool
	keys       []string
	issuer     string
	account    *string
	label      *string
	scope      *string
	renewOwn   *string
	expiresOwn *string
	checked    *string
	known      bool
	hasAccts   bool
	issuerExp  *string
	path       source.Path
}

type alsoRow struct {
	name                                   string
	issuer                                 string
	account, label, scope, location, renew *string
	expires                                string
	automatic                              bool
	rawAutomatic                           *source.Node
}

// Check checks the register, `also` and the inventory, and derives the model
// (without Files). Every broken rule goes into set, whose Prefix should be
// "Secrets: ". The model is derived also when rules are broken: lookups answer
// from it while a register is incomplete.
func Check(in Input, set *rule.Set) *Model {
	raw := in.Root
	rawIssuers := raw.Get("issuers")
	rawCreds := raw.Get("credentials")
	also := in.Also

	issuerNames := nonNil(rawIssuers.KeyNames())
	credNames := nonNil(rawCreds.KeyNames())
	alsoNames := nonNil(also.KeyNames())
	accountNames := map[string][]string{}
	for _, i := range issuerNames {
		accountNames[i] = nonNil(rawIssuers.Get(i).Get("accounts").KeyNames())
	}

	// ── Structure ───────────────────────────────────────────────────────────
	if v := raw.Get("schema"); v == nil || v.Kind != source.Int || v.Text != "1" {
		set.Fail(ruleSchemaVersion, p("schema"))
	}
	var notMaps []rule.Item
	for _, k := range []string{"issuers", "credentials"} {
		if v := raw.Get(k); !v.IsNull() && !v.IsMap() {
			notMaps = append(notMaps, at(k, p(k)))
		}
	}
	for _, i := range issuerNames {
		if v := rawIssuers.Get(i); !v.IsNull() && !v.IsMap() {
			notMaps = append(notMaps, at("issuers."+i, p("issuers", i)))
		}
	}
	for _, i := range issuerNames {
		if v := rawIssuers.Get(i).Get("accounts"); !v.IsNull() && !v.IsMap() {
			notMaps = append(notMaps, at("issuers."+i+".accounts", p("issuers", i, "accounts")))
		}
	}
	for _, c := range credNames {
		if !rawCreds.Get(c).IsMap() {
			notMaps = append(notMaps, at("credentials."+c, p("credentials", c)))
		}
	}
	if also != nil && !also.IsMap() {
		notMaps = append(notMaps, at("also", p("also")))
	}
	for _, a := range alsoNames {
		if !also.Get(a).IsMap() {
			notMaps = append(notMaps, at("also."+a, p("also", a)))
		}
	}
	var emptyAccounts []rule.Item
	for _, i := range issuerNames {
		if v := rawIssuers.Get(i).Get("accounts"); v.IsMap() && len(accountNames[i]) == 0 {
			emptyAccounts = append(emptyAccounts, at("issuers."+i+".accounts", p("issuers", i, "accounts")))
		}
	}

	// ── People, issuers, accounts ───────────────────────────────────────────
	rawPeople := raw.Get("people")
	people := []string{}
	for _, n := range splat(rawPeople) {
		if s := text(n); s != nil {
			people = append(people, *s)
		} else {
			people = append(people, nullS)
		}
	}
	peopleIsList := rawPeople.IsNull() || rawPeople.IsSeq()

	// Names and one-line texts. A name with a line break or a tab would break
	// every table and the calendar; a number or a boolean was meant as text.
	// renew may have several lines.
	type textRow struct {
		label string
		node  *source.Node // nil: a name, which is always text
		name  string
		lines bool
		path  source.Path
	}
	var texts []textRow
	for i, n := range splat(rawPeople) {
		texts = append(texts, textRow{label: fmt.Sprintf("people[%d]", i), node: n, path: p("people", strconv.Itoa(i))})
	}
	quote := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	for _, i := range issuerNames {
		texts = append(texts, textRow{label: "issuers: " + quote(i), name: i, path: p("issuers", i)})
	}
	for _, i := range issuerNames {
		for _, a := range accountNames[i] {
			texts = append(texts, textRow{label: "issuers." + i + ".accounts: " + quote(a), name: a, path: p("issuers", i, "accounts", a)})
		}
	}
	for _, c := range credNames {
		texts = append(texts, textRow{label: "credentials: " + quote(c), name: c, path: p("credentials", c)})
	}
	for _, a := range alsoNames {
		texts = append(texts, textRow{label: "also: " + quote(a), name: a, path: p("also", a)})
	}
	for _, i := range issuerNames {
		for _, k := range []string{"url", "renew"} {
			if v := rawIssuers.Get(i).Get(k); !v.IsNull() {
				texts = append(texts, textRow{label: "issuers." + i + "." + k, node: v, lines: k == "renew", path: p("issuers", i, k)})
			}
		}
	}
	for _, c := range credNames {
		for _, k := range []string{"account", "label", "scope", "renew"} {
			if v := rawCreds.Get(c).Get(k); !v.IsNull() {
				texts = append(texts, textRow{label: "credentials." + c + "." + k, node: v, lines: k == "renew", path: p("credentials", c, k)})
			}
		}
	}
	for _, a := range alsoNames {
		for _, k := range []string{"issuer", "expires", "account", "label", "scope", "location", "renew"} {
			if v := also.Get(a).Get(k); !v.IsNull() {
				texts = append(texts, textRow{label: "also." + a + "." + k, node: v, lines: k == "renew", path: p("also", a, k)})
			}
		}
	}
	var badTexts []rule.Item
	if !peopleIsList {
		badTexts = append(badTexts, at("people (a list)", p("people")))
	}
	for _, t := range texts {
		s := t.name
		if t.node != nil {
			if !isText(t.node) {
				badTexts = append(badTexts, at(t.label, t.path))
				continue
			}
			s = t.node.Text
		}
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || (!t.lines && reLineBreak.MatchString(trimmed)) {
			badTexts = append(badTexts, at(t.label, t.path))
		}
	}
	var repeatedPeople []rule.Item
	for _, pe := range distinct(people) {
		n := 0
		for _, q := range people {
			if q == pe {
				n++
			}
		}
		if n > 1 {
			repeatedPeople = append(repeatedPeople, at(pe, p("people")))
		}
	}

	var accounts []account
	for _, i := range issuerNames {
		for _, a := range accountNames[i] {
			an := rawIssuers.Get(i).Get("accounts").Get(a)
			accounts = append(accounts, account{issuer: i, name: a, kind: text(an.Get("kind")), person: text(an.Get("person"))})
		}
	}
	issuers := map[string]Issuer{}
	for _, i := range issuerNames {
		in := rawIssuers.Get(i)
		is := Issuer{URL: text(in.Get("url")), Renew: text(in.Get("renew")), Expires: cutDate(text(in.Get("expires"))), Accounts: map[string]Account{}}
		for _, a := range accounts {
			if a.issuer == i {
				is.Accounts[a.name] = Account{Kind: a.kind, Person: a.person}
			}
		}
		issuers[i] = is
	}

	var badKinds []rule.Item
	for _, a := range accounts {
		if a.kind != nil && *a.kind != "user" && *a.kind != "service" {
			badKinds = append(badKinds, at(fmt.Sprintf("issuers.%s.accounts.%s.kind: %s", a.issuer, a.name, *a.kind), p("issuers", a.issuer, "accounts", a.name, "kind")))
		}
	}
	var persons []rule.Item
	for _, a := range accounts {
		if a.kind != nil && *a.kind == "user" && a.person == nil {
			persons = append(persons, at(a.issuer+"/"+a.name+" is a user account and needs a person", p("issuers", a.issuer, "accounts", a.name)))
		}
	}
	for _, a := range accounts {
		if a.kind != nil && *a.kind == "user" && a.person != nil && !slices.Contains(people, *a.person) {
			persons = append(persons, at(a.issuer+"/"+a.name+" names "+*a.person+", who is not in people", p("issuers", a.issuer, "accounts", a.name, "person")))
		}
	}
	for _, a := range accounts {
		if a.kind != nil && *a.kind == "service" && a.person != nil {
			persons = append(persons, at(a.issuer+"/"+a.name+" is a service account and must not name a person", p("issuers", a.issuer, "accounts", a.name, "person")))
		}
	}
	var issuerExpires []rule.Item
	for _, i := range issuerNames {
		if e := issuers[i].Expires; e != nil && *e != "never" {
			issuerExpires = append(issuerExpires, at("issuers."+i+".expires: "+*e, p("issuers", i, "expires")))
		}
	}

	// ── Credentials ─────────────────────────────────────────────────────────
	var creds []credential
	for _, c := range credNames {
		cn := rawCreds.Get(c)
		kn := cn.Get("keys")
		cr := credential{name: c, path: p("credentials", c), keysGiven: !kn.IsNull(), keysOK: kn.IsNull() || kn.IsSeq()}
		var keyList []string
		for _, k := range splat(kn) {
			if s := text(k); s != nil {
				keyList = append(keyList, *s)
			} else {
				keyList = append(keyList, nullS)
			}
		}
		if cr.keysGiven {
			cr.keys = nonNil(keyList)
		} else {
			cr.keys = []string{c}
		}
		cr.issuer = nullS
		if s := text(cn.Get("issuer")); s != nil {
			cr.issuer = *s
		}
		cr.account = text(cn.Get("account"))
		trimmed := func(s *string) *string {
			if s == nil {
				return nil
			}
			if m := reTimestamp.FindStringSubmatch(*s); m != nil {
				return strp(m[1])
			}
			return strp(strings.TrimSpace(*s))
		}
		cr.label = trimmed(text(cn.Get("label")))
		cr.scope = trimmed(text(cn.Get("scope")))
		cr.renewOwn = text(cn.Get("renew"))
		cr.expiresOwn = cutDate(text(cn.Get("expires")))
		cr.checked = cutDate(text(cn.Get("checked")))
		cr.known = slices.Contains(issuerNames, cr.issuer)
		cr.hasAccts = len(accountNames[cr.issuer]) > 0
		if is, ok := issuers[cr.issuer]; ok {
			cr.issuerExp = is.Expires
		}
		creds = append(creds, cr)
	}

	// {name} is the credential's name, {keys} its keys. {account} and {label}
	// only where the issuer has accounts.
	placeholders := func(i string) []string {
		if names, ok := accountNames[i]; ok {
			if len(names) > 0 {
				return []string{"account", "label", "name", "keys"}
			}
			return []string{"name", "keys"}
		}
		return []string{"name", "keys"}
	}
	found := func(s *string) []string {
		var out []string
		for _, m := range rePlaceholder.FindAllStringSubmatch(deref(s), -1) {
			out = append(out, m[1])
		}
		return distinct(out)
	}
	var badPlaceholders []rule.Item
	for _, i := range issuerNames {
		for _, ph := range found(issuers[i].Renew) {
			if !slices.Contains(placeholders(i), ph) {
				badPlaceholders = append(badPlaceholders, at("issuers."+i+".renew: {"+ph+"}", p("issuers", i, "renew")))
			}
		}
	}
	for _, c := range creds {
		for _, ph := range found(c.renewOwn) {
			if !slices.Contains(placeholders(c.issuer), ph) {
				badPlaceholders = append(badPlaceholders, at("credentials."+c.name+".renew: {"+ph+"}", c.path.Child("renew")))
			}
		}
	}

	// ── Credentials kept elsewhere ──────────────────────────────────────────
	// What OpenTofu makes and rotates is in no store; the root that makes it
	// describes it. A timestamp is cut back to its date.
	var alsoRows []alsoRow
	for _, name := range alsoNames {
		an := also.Get(name)
		r := alsoRow{name: name, issuer: nullS, account: text(an.Get("account")), label: text(an.Get("label")),
			scope: text(an.Get("scope")), location: text(an.Get("location")), renew: text(an.Get("renew"))}
		if s := text(an.Get("issuer")); s != nil {
			r.issuer = *s
		}
		if e := text(an.Get("expires")); e != nil {
			r.expires = *e
			if _, err := time.Parse(time.RFC3339, *e); err == nil {
				r.expires = (*e)[:10]
			}
		}
		if v := an.Get("automatic"); !v.IsNull() {
			r.rawAutomatic = v
			switch {
			case v.Kind == source.Bool:
				b, _ := v.BoolVal()
				r.automatic = b
			case v.Kind == source.String:
				r.automatic = v.Text == "true"
			}
		}
		alsoRows = append(alsoRows, r)
	}

	var unknownIssuers []rule.Item
	for _, c := range creds {
		if !c.known && c.issuer != nullS {
			unknownIssuers = append(unknownIssuers, at(c.name+": "+c.issuer, c.path.Child("issuer")))
		}
	}
	for _, a := range alsoRows {
		if !slices.Contains(issuerNames, a.issuer) && a.issuer != nullS {
			unknownIssuers = append(unknownIssuers, at(a.name+": "+a.issuer, p("also", a.name, "issuer")))
		}
	}
	var unknownAccounts, incomplete, noAccounts []rule.Item
	for _, c := range creds {
		if c.hasAccts && c.account != nil && !slices.Contains(accountNames[c.issuer], *c.account) {
			unknownAccounts = append(unknownAccounts, at(c.name+": "+c.issuer+"/"+*c.account, c.path.Child("account")))
		}
	}
	field := func(c credential, k string) *string {
		switch k {
		case "account":
			return c.account
		case "label":
			return c.label
		case "scope":
			return c.scope
		}
		return c.checked
	}
	for _, c := range creds {
		if !c.hasAccts {
			continue
		}
		var missing []string
		for _, k := range []string{"account", "label", "scope", "checked"} {
			if v := field(c, k); v == nil || *v == "" {
				missing = append(missing, k)
			}
		}
		if len(missing) > 0 {
			incomplete = append(incomplete, at(c.name+" ("+strings.Join(missing, ", ")+")", c.path))
		}
	}
	for _, c := range creds {
		if !c.known || c.hasAccts {
			continue
		}
		var given []string
		for _, k := range []string{"account", "label", "checked"} {
			if field(c, k) != nil {
				given = append(given, k)
			}
		}
		if len(given) > 0 {
			noAccounts = append(noAccounts, at(c.name+" ("+strings.Join(given, ", ")+")", c.path.Child(given[0])))
		}
	}

	// Across the register and the credentials kept elsewhere: the account and
	// the label are what a credential is found by at the issuer.
	type labelled struct {
		name, issuer   string
		account, label *string
		path           source.Path
	}
	var all []labelled
	for _, c := range creds {
		all = append(all, labelled{c.name, c.issuer, c.account, c.label, c.path})
	}
	for _, a := range alsoRows {
		all = append(all, labelled{a.name, a.issuer, a.account, a.label, p("also", a.name)})
	}
	var lg grouped
	paths := map[string][]source.Path{}
	for _, l := range all {
		if l.account != nil && l.label != nil {
			k := l.issuer + "/" + *l.account + ": " + *l.label
			lg.add(k, l.name)
			paths[k] = append(paths[k], l.path)
		}
	}
	var dupLabels []rule.Item
	for _, k := range lg.sorted() {
		if names := lg.by[k]; len(names) > 1 {
			t := k + " (" + strings.Join(names, ", ") + ")"
			for _, pa := range paths[k] {
				dupLabels = append(dupLabels, at(t, pa))
			}
		}
	}

	var expiresRule []rule.Item
	for _, c := range creds {
		if c.known && c.expiresOwn == nil && c.issuerExp == nil {
			expiresRule = append(expiresRule, at(c.name+" has none, and neither has issuer "+c.issuer, c.path))
		}
	}
	for _, c := range creds {
		if c.expiresOwn != nil && c.issuerExp != nil {
			expiresRule = append(expiresRule, at(c.name+" has one, and so has issuer "+c.issuer, c.path.Child("expires")))
		}
	}
	var badDates []rule.Item
	for _, c := range creds {
		if e := c.expiresOwn; e != nil && *e != "never" && !ValidDate(*e) {
			badDates = append(badDates, at("credentials."+c.name+".expires: "+*e, c.path.Child("expires")))
		}
	}
	for _, c := range creds {
		if e := c.checked; e != nil && *e != "" && !ValidDate(*e) {
			badDates = append(badDates, at("credentials."+c.name+".checked: "+*e, c.path.Child("checked")))
		}
	}
	for _, a := range alsoRows {
		if a.expires != "" && a.expires != "never" && !ValidDate(a.expires) {
			badDates = append(badDates, at("also."+a.name+".expires: "+a.expires, p("also", a.name, "expires")))
		}
	}

	var badKeys []rule.Item
	for _, c := range creds {
		bad := !c.keysOK || len(c.keys) == 0 || len(distinct(c.keys)) != len(c.keys) || slices.Contains(c.keys, nullS)
		for _, k := range c.keys {
			bad = bad || strings.TrimSpace(k) == "" || reLineBreak.MatchString(k)
		}
		if bad {
			pa := c.path
			if c.keysGiven {
				pa = c.path.Child("keys")
			}
			badKeys = append(badKeys, at(c.name, pa))
		}
	}
	var owners grouped
	for _, c := range creds {
		for _, k := range distinct(c.keys) {
			owners.add(k, c.name)
		}
	}
	var sharedKeys []rule.Item
	for _, k := range owners.sorted() {
		if names := owners.by[k]; len(names) > 1 {
			t := k + " (" + strings.Join(names, ", ") + ")"
			for _, n := range names {
				sharedKeys = append(sharedKeys, at(t, p("credentials", n)))
			}
		}
	}

	var unused []rule.Item
	for _, i := range issuerNames {
		used := false
		for _, l := range all {
			used = used || l.issuer == i
		}
		if !used {
			unused = append(unused, at("issuer "+i, p("issuers", i)))
		}
	}
	for _, a := range accounts {
		used := false
		for _, l := range all {
			used = used || (l.issuer == a.issuer && l.account != nil && *l.account == a.name)
		}
		if !used {
			unused = append(unused, at("account "+a.issuer+"/"+a.name, p("issuers", a.issuer, "accounts", a.name)))
		}
	}

	var alsoRule []rule.Item
	for _, a := range alsoRows {
		if slices.Contains(credNames, a.name) || owners.by[a.name] != nil {
			alsoRule = append(alsoRule, at(a.name+" has the name of a credential or a key in the register", p("also", a.name)))
		}
	}
	for _, a := range alsoRows {
		if a.rawAutomatic != nil && a.rawAutomatic.Kind != source.Bool {
			alsoRule = append(alsoRule, at(a.name+".automatic is true or false", p("also", a.name, "automatic")))
		}
	}

	// ── Register against inventory ──────────────────────────────────────────
	stored := map[string][]Entry{}
	var storedKeys []string
	for _, e := range in.Inventory {
		if _, ok := stored[e.Key]; !ok {
			storedKeys = append(storedKeys, e.Key)
		}
		stored[e.Key] = append(stored[e.Key], e)
	}
	slices.Sort(storedKeys)
	var manyLocations, notStored, notRegistered []rule.Item
	for _, k := range storedKeys {
		var locs []string
		for _, e := range stored[k] {
			locs = append(locs, e.Location)
		}
		locs = distinct(locs)
		slices.Sort(locs)
		if len(locs) > 1 {
			manyLocations = append(manyLocations, at(k+" ("+strings.Join(locs, ", ")+")", nil))
		}
	}
	for _, c := range creds {
		for _, k := range distinct(c.keys) {
			if _, ok := stored[k]; !ok && k != nullS && k != "" {
				notStored = append(notStored, at(c.name+": "+k, c.path))
			}
		}
	}
	for _, k := range storedKeys {
		if owners.by[k] == nil {
			notRegistered = append(notRegistered, at(k+" ("+stored[k][0].Location+")", nil))
		}
	}
	// The date the newest of a credential's values last changed.
	changed := map[string]*string{}
	for _, c := range creds {
		var newest *string
		for _, k := range c.keys {
			for _, e := range stored[k] {
				if e.Changed != nil && *e.Changed != "" && (newest == nil || *e.Changed > *newest) {
					newest = e.Changed
				}
			}
		}
		changed[c.name] = newest
	}
	var stale []rule.Item
	for _, c := range creds {
		ch := changed[c.name]
		if c.checked == nil || ch == nil {
			continue
		}
		ct, err1 := time.Parse("2006-01-02", *c.checked)
		cg, err2 := time.Parse("2006-01-02", *ch)
		if err1 == nil && err2 == nil && ct.Before(cg) {
			stale = append(stale, at(fmt.Sprintf("%s (changed %s, checked %s)", c.name, *ch, *c.checked), c.path.Child("checked")))
		}
	}

	// ── Report ──────────────────────────────────────────────────────────────
	set.Report(ruleNotMaps, notMaps...)
	set.Report(ruleBadTexts, badTexts...)
	set.Report(ruleRepeatedPeople, repeatedPeople...)
	set.Report(ruleBadKinds, badKinds...)
	set.Report(ruleEmptyAccounts, emptyAccounts...)
	set.Report(rulePersons, persons...)
	set.Report(ruleIssuerExpires, issuerExpires...)
	set.Report(rulePlaceholders, badPlaceholders...)
	set.Report(ruleUnused, unused...)
	set.Report(ruleUnknownIssuers, unknownIssuers...)
	set.Report(ruleAlso, alsoRule...)
	set.Report(ruleUnknownAccounts, unknownAccounts...)
	set.Report(ruleIncomplete, incomplete...)
	set.Report(ruleNoAccounts, noAccounts...)
	set.Report(ruleDuplicateLabels, dupLabels...)
	set.Report(ruleExpires, expiresRule...)
	set.Report(ruleBadDates, badDates...)
	set.Report(ruleBadKeys, badKeys...)
	set.Report(ruleSharedKeys, sharedKeys...)
	set.Report(ruleManyLocations, manyLocations...)
	set.Report(ruleNotStored, notStored...)
	set.Report(ruleNotRegistered, notRegistered...)
	set.Report(ruleStale, stale...)
	structure(set, raw, also)

	// ── The model ───────────────────────────────────────────────────────────
	// While rules are broken, a placeholder without a value shows as a gap
	// (<label?>) instead of vanishing.
	credentials := map[string]Credential{}
	lookupAccount := func(issuer string, acct *string) (kind, person *string) {
		if acct == nil {
			return nil, nil
		}
		if a, ok := issuers[issuer].Accounts[*acct]; ok {
			return a.Kind, a.Person
		}
		return nil, nil
	}
	url := func(issuer string) *string {
		if is, ok := issuers[issuer]; ok {
			return is.URL
		}
		return nil
	}
	for _, a := range alsoRows {
		kind, person := lookupAccount(a.issuer, a.account)
		cr := Credential{Issuer: a.issuer, Account: a.account, Kind: kind, Person: person, Label: a.label, Scope: a.scope,
			Expires: strp(a.expires), Keys: []string{}, URL: url(a.issuer), Renew: a.renew, Stored: []Stored{}, Automatic: a.automatic}
		if a.location != nil {
			cr.Stored = append(cr.Stored, Stored{Key: a.name, Location: *a.location})
		}
		credentials[a.name] = cr
	}
	for _, c := range creds {
		kind, person := lookupAccount(c.issuer, c.account)
		cr := Credential{Issuer: c.issuer, Account: c.account, Kind: kind, Person: person, Label: c.label, Scope: c.scope,
			Expires: c.expiresOwn, Checked: c.checked, Keys: c.keys, URL: url(c.issuer), Stored: []Stored{}, Changed: changed[c.name]}
		if cr.Expires == nil {
			cr.Expires = c.issuerExp
		}
		tmpl := c.renewOwn
		if tmpl == nil {
			if is, ok := issuers[c.issuer]; ok {
				tmpl = is.Renew
			}
		}
		if tmpl != nil {
			r := strings.ReplaceAll(*tmpl, "{account}", orGap(c.account, "<account?>"))
			r = strings.ReplaceAll(r, "{label}", orGap(c.label, "<label?>"))
			r = strings.ReplaceAll(r, "{name}", c.name)
			r = strings.ReplaceAll(r, "{keys}", strings.Join(c.keys, ", "))
			cr.Renew = &r
		}
		for _, k := range c.keys {
			for _, e := range stored[k] {
				cr.Stored = append(cr.Stored, Stored{Key: k, Location: e.Location, Changed: e.Changed, Update: e.Update})
			}
		}
		credentials[c.name] = cr
	}
	return &Model{People: people, Issuers: issuers, Credentials: credentials}
}

func orGap(s *string, gap string) string {
	if s == nil {
		return gap
	}
	return *s
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// structure reports what the schema rejects in the register, and unknown and
// missing keys of `also`, which has no schema of its own. A key missing at
// the top is named as the module named it: register.issuers.
func structure(set *rule.Set, raw, also *source.Node) {
	sch, err := source.LoadSchema(SchemaFile)
	if err != nil {
		panic(err) // the schema is part of the program; a test compiles it
	}
	problems := sch.Check(raw)
	for i, pr := range problems {
		if (pr.Rule == source.NetUnknown || pr.Rule == source.NetMissing) && len(pr.Path) == 1 {
			problems[i].Text = "register." + pr.Text
		}
	}
	allowed := []string{"issuer", "expires", "account", "label", "scope", "location", "renew", "automatic"}
	for _, name := range also.KeyNames() {
		an := also.Get(name)
		if !an.IsMap() {
			continue
		}
		for _, k := range an.Keys {
			if !slices.Contains(allowed, k.Text) {
				problems = append(problems, source.Problem{Rule: source.NetUnknown, Text: "also." + name + "." + k.Text, Path: p("also", name, k.Text)})
			}
		}
	}
	for _, name := range also.KeyNames() {
		an := also.Get(name)
		for _, k := range []string{"issuer", "expires"} {
			if an.Get(k).IsNull() {
				problems = append(problems, source.Problem{Rule: source.NetMissing, Text: "also." + name + "." + k, Path: p("also", name, k)})
			}
		}
	}
	set.FromSchema(problems)
}
