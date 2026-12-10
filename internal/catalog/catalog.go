package catalog

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Radiant-Garden/iac-kit/internal/rule"
	"github.com/Radiant-Garden/iac-kit/internal/source"
)

// SchemaFile is the catalog's schema, carried in the program.
const SchemaFile = "catalog.v1.schema.json"

// nullS stands for a null where a value is required, so that the rule that
// owns it can name it.
const nullS = "<null>"

// Result of checking a catalog: the model (also when rules are broken, as far
// as it can be derived) and the findings.
type Result struct {
	Model    *Model
	Findings *rule.Set
}

// OK says whether no rule is broken.
func (r *Result) OK() bool { return len(r.Findings.Findings) == 0 }

// Load reads and checks a catalog file.
func Load(file string) *Result {
	root, problems := source.Read(file)
	return check(file, root, problems)
}

// Parse checks a catalog given in memory; file is used in messages only.
func Parse(file string, data []byte) *Result {
	root, problems := source.Parse(file, data)
	return check(file, root, problems)
}

func check(file string, root *source.Node, problems []source.Problem) *Result {
	set := &rule.Set{Prefix: "Catalog: ", Root: root, File: file}
	if root == nil {
		set.FromRead(problems)
		return &Result{Findings: set}
	}
	set.FromRead(problems)
	sch, err := source.LoadSchema(SchemaFile)
	if err != nil {
		panic(err) // the schema is part of the program; a test compiles it
	}
	c := &checker{root: root, set: set, sch: sch}
	m := c.derive()
	set.FromSchema(sch.Check(root))
	return &Result{Model: m, Findings: set}
}

type checker struct {
	root *source.Node
	set  *rule.Set
	sch  *source.Schema
}

// p builds a path.
func p(segs ...string) source.Path { return source.Path(segs) }

func at(text string, path source.Path) rule.Item { return rule.At(text, path) }

// pattern reads a regular expression from the schema.
func (c *checker) pattern(pointer string) *regexp.Regexp {
	s, ok := c.sch.Def(pointer).(string)
	if !ok {
		panic("no pattern in the schema at " + pointer)
	}
	return regexp.MustCompile(s)
}

// enum reads a list of allowed values from the schema.
func (c *checker) enum(pointer string) []string {
	l, ok := c.sch.Def(pointer).([]any)
	if !ok {
		panic("no enum in the schema at " + pointer)
	}
	out := make([]string, 0, len(l))
	for _, v := range l {
		out = append(out, fmt.Sprint(v))
	}
	return out
}

// item of a list of strings: its text ("<null>" for a null or a value that is
// no text) and its path.
type item struct {
	text string
	null bool
	path source.Path
}

// strList reads a list of strings. A value that is no list gives nothing.
func strList(n *source.Node) []item {
	out := []item{}
	for _, it := range n.List() {
		s := it.Str()
		if s == nil {
			out = append(out, item{text: nullS, null: it.IsNull(), path: it.Path})
		} else {
			out = append(out, item{text: *s, path: it.Path})
		}
	}
	return out
}

func texts(items []item) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.text
	}
	return out
}

func strp(s string) *string { return &s }

func orNull(s *string) string {
	if s == nil {
		return nullS
	}
	return *s
}

// grouped collects values by key in the order they come, as OpenTofu's
// grouping `{ for x in xs : x.key => x... }` did; keys come out sorted.
type grouped[T any] struct {
	keys []string
	by   map[string][]T
}

func (g *grouped[T]) add(k string, v T) {
	if g.by == nil {
		g.by = map[string][]T{}
	}
	if _, ok := g.by[k]; !ok {
		g.keys = append(g.keys, k)
	}
	g.by[k] = append(g.by[k], v)
}

func (g *grouped[T]) sorted() []string {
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

func ipv4OK(re *regexp.Regexp, s string) bool {
	if !re.MatchString(s) {
		return false
	}
	_, _, err := net.ParseCIDR(s + "/32")
	return err == nil
}

// Rows the derivation works on.

type resourceRow struct {
	name, network string
	owner         source.Path
	description   string
	address, rng  *string
	node          *source.Node
}

type thingRow struct {
	kind, thing string
	owner       source.Path
	destination string
	access      *source.Node
	roles       []string
}

type roleRow struct {
	kind, thing string
	owner       source.Path
	destination string
	role        string
	path        source.Path
	group       string
	givenPorts  bool
	ports       []item
	groups      []item
	portsNode   *source.Node
	groupsNode  *source.Node
}

type instanceRow struct {
	name, app      string
	path           source.Path
	env            *string
	host           *string
	guest          *GuestFields
	guestNode      *source.Node
	upstream       *string
	networks       []item
	composeProject *string
}

type aliasRow struct {
	alias, app string
	instance   string
	path       source.Path
}

func (c *checker) derive() *Model {
	set := c.set
	raw := c.root
	rawSite := raw.Get("site")
	rawApps := raw.Get("apps")
	rawGroups := raw.Get("groups")
	rawRouted := raw.Get("routed")

	appNames := rawApps.KeyNames()
	if appNames == nil {
		appNames = []string{}
	}
	appNode := func(app string) *source.Node { return rawApps.Get(app) }
	instNames := map[string][]string{}
	aliasNames := map[string][]string{}
	for _, app := range appNames {
		instNames[app] = nonNil(appNode(app).Get("instances").KeyNames())
		aliasNames[app] = nonNil(appNode(app).Get("aliases").KeyNames())
	}

	// ── Things and their roles ──────────────────────────────────────────────
	networkNames := nonNil(rawRouted.KeyNames())
	netResNames := map[string][]string{}
	for _, n := range networkNames {
		netResNames[n] = nonNil(rawRouted.Get(n).Get("resources").KeyNames())
	}
	var resources []resourceRow
	for _, n := range networkNames {
		for _, r := range netResNames[n] {
			rn := rawRouted.Get(n).Get("resources").Get(r)
			resources = append(resources, resourceRow{
				name: r, network: n, owner: p("routed", n, "resources", r),
				description: rn.Get("description").StrOr(""),
				address:     rn.Get("address").Str(),
				rng:         rn.Get("range").Str(),
				node:        rn,
			})
		}
	}

	var things []thingRow
	for _, app := range appNames {
		acc := appNode(app).Get("access")
		things = append(things, thingRow{kind: "app", thing: app, owner: p("apps", app), destination: "app-" + app, access: acc, roles: nonNil(acc.KeyNames())})
	}
	for _, r := range resources {
		acc := r.node.Get("access")
		things = append(things, thingRow{kind: "resource", thing: r.name, owner: r.owner, destination: "res-" + r.name, access: acc, roles: nonNil(acc.KeyNames())})
	}

	var roles []roleRow
	for _, t := range things {
		for _, role := range t.roles {
			rn := t.access.Get(role)
			path := t.owner.Child("access").Child(role)
			roles = append(roles, roleRow{
				kind: t.kind, thing: t.thing, owner: t.owner, destination: t.destination, role: role,
				path: path, group: t.thing + "-" + role,
				givenPorts: !rn.Get("ports").IsNull(),
				ports:      strList(rn.Get("ports")),
				groups:     strList(rn.Get("groups")),
				portsNode:  rn.Get("ports"), groupsNode: rn.Get("groups"),
			})
		}
	}

	// ── Structure ───────────────────────────────────────────────────────────
	if v := raw.Get("schema"); v == nil || v.Kind != source.Int || v.Text != "1" {
		set.Fail(ruleSchemaVersion, p("schema"))
	}

	// Lists of strings whose entries must not be null.
	type rawList struct {
		path source.Path
		node *source.Node
	}
	lists := []rawList{
		{p("site", "environments"), rawSite.Get("environments")},
		{p("site", "allow_from"), rawSite.Get("allow_from")},
		{p("site", "dns", "distribution_groups"), rawSite.Get("dns").Get("distribution_groups")},
	}
	for _, app := range appNames {
		si := appNode(app).Get("sign_in")
		lists = append(lists,
			rawList{p("apps", app, "sign_in", "redirect_paths"), si.Get("redirect_paths")},
			rawList{p("apps", app, "sign_in", "id_token_claims"), si.Get("id_token_claims")})
		for _, i := range instNames[app] {
			lists = append(lists, rawList{p("apps", app, "instances", i, "networks"), appNode(app).Get("instances").Get(i).Get("networks")})
		}
	}
	for _, r := range roles {
		lists = append(lists, rawList{r.path.Child("ports"), r.portsNode}, rawList{r.path.Child("groups"), r.groupsNode})
	}
	for _, n := range networkNames {
		lists = append(lists, rawList{p("routed", n, "routers"), rawRouted.Get(n).Get("routers")})
	}
	var nullEntries []rule.Item
	for _, l := range lists {
		for _, it := range l.node.List() {
			if it.IsNull() {
				nullEntries = append(nullEntries, at(l.path.String(), l.path))
				break
			}
		}
	}

	// ── Site ────────────────────────────────────────────────────────────────
	domain := rawSite.Get("domains").Get("services").Str()
	environments := texts(strList(rawSite.Get("environments")))
	site := Site{Domains: Domains{Services: domain}, Environments: environments}
	if d := rawSite.Get("dns"); !d.IsNull() {
		site.DNS = &DNS{Provider: d.Get("provider").Str(), DistributionGroups: texts(strList(d.Get("distribution_groups")))}
	}
	if a := rawSite.Get("acme"); !a.IsNull() {
		site.Acme = &Acme{Provider: a.Get("provider").Str(), ChallengeZone: a.Get("challenge_zone").Str()}
	}
	site.AllowFrom = []string{"100.64.0.0/10"}
	if af := rawSite.Get("allow_from"); !af.IsNull() {
		site.AllowFrom = texts(strList(af))
	}
	if id := rawSite.Get("identity"); !id.IsNull() {
		site.Identity = &Identity{Provider: id.Get("provider").Str(), RoleNamespace: id.Get("role_namespace").Str()}
	}

	set.Report(ruleNullEntries, nullEntries...)
	if len(environments) == 0 {
		set.Fail(ruleEnvironments, p("site", "environments"))
	}
	envRe := c.pattern("/$defs/environment/pattern")
	var badEnvs []rule.Item
	for _, e := range strList(rawSite.Get("environments")) {
		if !envRe.MatchString(e.text) {
			badEnvs = append(badEnvs, at(e.text, e.path))
		}
	}
	set.Report(ruleEnvironmentNames, badEnvs...)

	supported := map[string][]string{
		"dns":      c.enum("/$defs/site/properties/dns/properties/provider/enum"),
		"acme":     c.enum("/$defs/site/properties/acme/properties/provider/enum"),
		"identity": c.enum("/$defs/site/properties/identity/properties/provider/enum"),
		"platform": c.enum("/$defs/guest/properties/platform/enum"),
	}
	var badProviders []rule.Item
	for _, k := range []string{"dns", "acme", "identity"} {
		var prov *string
		switch k {
		case "dns":
			if site.DNS == nil {
				continue
			}
			prov = site.DNS.Provider
		case "acme":
			if site.Acme == nil {
				continue
			}
			prov = site.Acme.Provider
		case "identity":
			if site.Identity == nil {
				continue
			}
			prov = site.Identity.Provider
		}
		if !slices.Contains(supported[k], orNull(prov)) {
			badProviders = append(badProviders, at(fmt.Sprintf("site.%s.provider = %s (supported: %s)", k, orNull(prov), strings.Join(supported[k], ", ")), p("site", k, "provider")))
		}
	}
	set.Report(ruleProviders, badProviders...)
	if site.Identity != nil && !c.pattern("/$defs/site/properties/identity/properties/role_namespace/pattern").MatchString(orNull(site.Identity.RoleNamespace)) {
		set.Fail(ruleRoleNamespace, p("site", "identity", "role_namespace"))
	}

	// A missing domain is reported by the schema; the placeholder only keeps
	// the names below from being empty.
	suffix := "invalid"
	if domain != nil {
		suffix = *domain
	}

	// ── Apps ────────────────────────────────────────────────────────────────
	portRe := c.pattern("/$defs/port/pattern")
	roleAccess := func(owner source.Path) map[string]Role {
		out := map[string]Role{}
		for _, r := range roles {
			if slices.Equal(r.owner, owner) {
				out[r.role] = Role{Ports: texts(r.ports), Groups: texts(r.groups), Group: r.group}
			}
		}
		return out
	}

	apps := map[string]App{}
	for _, app := range appNames {
		an := appNode(app)
		a := App{
			Description: an.Get("description").StrOr(""),
			Access:      roleAccess(p("apps", app)),
			Role:        an.Get("role").StrOr(app),
			Group:       "app-" + app,
			Instances:   instNames[app],
			Aliases:     map[string]string{},
		}
		if sz := an.Get("size"); !sz.IsNull() {
			a.Size = &Size{Cores: num(sz.Get("cores")), Memory: num(sz.Get("memory")), Disk: num(sz.Get("disk"))}
		}
		if si := an.Get("sign_in"); !si.IsNull() {
			s := &AppSignIn{
				RedirectPaths: texts(strList(si.Get("redirect_paths"))),
				Roles:         map[string]*string{},
				Local:         si.Get("local").Str(),
				IDTokenClaims: texts(strList(si.Get("id_token_claims"))),
			}
			for _, v := range si.Get("roles").KeyNames() {
				s.Roles[v] = si.Get("roles").Get(v).Str()
			}
			if b, ok := si.Get("refresh_tokens").BoolVal(); ok {
				s.RefreshTokens = b
			}
			a.SignIn = s
		}
		for _, al := range aliasNames[app] {
			a.Aliases[al] = orNull(an.Get("aliases").Get(al).Str())
		}
		apps[app] = a
	}

	appRe := c.pattern("/$defs/app_name/pattern")
	var badApps []rule.Item
	for _, app := range appNames {
		if !appRe.MatchString(app) {
			badApps = append(badApps, at(app, p("apps", app)))
		}
	}

	// ── Roles ───────────────────────────────────────────────────────────────
	var accessNotMaps, noRoles []rule.Item
	for _, t := range things {
		if !t.access.IsNull() && !t.access.IsMap() {
			accessNotMaps = append(accessNotMaps, at(t.owner.Child("access").String(), t.owner.Child("access")))
		}
		if t.access.IsMap() && len(t.roles) == 0 {
			noRoles = append(noRoles, at(t.thing, t.owner.Child("access")))
		}
	}
	roleRe := c.pattern("/$defs/role_name/pattern")
	var badRoles, emptyPorts, badPorts, allNotAlone, allOnApp, repeated []rule.Item
	for _, r := range roles {
		label := r.thing + ": " + r.role
		if !roleRe.MatchString(r.role) {
			badRoles = append(badRoles, at(label, r.path))
		}
		if r.givenPorts && len(r.ports) == 0 {
			emptyPorts = append(emptyPorts, at(label, r.path.Child("ports")))
		}
		ports := texts(r.ports)
		for _, pt := range r.ports {
			if pt.text == "all" || pt.text == nullS {
				continue
			}
			if !portRe.MatchString(pt.text) || portNumber(pt.text) > 65535 {
				badPorts = append(badPorts, at(label+": "+pt.text, pt.path))
			}
		}
		if slices.Contains(ports, "all") && len(ports) > 1 {
			allNotAlone = append(allNotAlone, at(label, r.path.Child("ports")))
		}
		if r.kind == "app" && slices.Contains(ports, "all") {
			allOnApp = append(allOnApp, at(label, r.path.Child("ports")))
		}
		if len(distinct(ports)) != len(ports) {
			repeated = append(repeated, at(label, r.path.Child("ports")))
		}
		if g := texts(r.groups); len(distinct(g)) != len(g) {
			repeated = append(repeated, at(label, r.path.Child("groups")))
		}
	}

	// ── Groups ──────────────────────────────────────────────────────────────
	groupNames := nonNil(rawGroups.KeyNames())
	general := map[string]string{}
	for _, g := range groupNames {
		general[g] = orNull(rawGroups.Get(g).Str())
	}
	groupsNotMap := !rawGroups.IsNull() && !rawGroups.IsMap()
	origins := c.enum("/properties/groups/additionalProperties/enum")
	var badOrigins []rule.Item
	for _, g := range groupNames {
		if !slices.Contains(origins, general[g]) {
			badOrigins = append(badOrigins, at(g+": "+general[g], p("groups", g)))
		}
	}
	type use struct {
		group string
		by    source.Path
		at    source.Path
	}
	var uses []use
	for _, r := range roles {
		for _, g := range r.groups {
			uses = append(uses, use{g.text, r.path.Child("groups"), g.path})
		}
	}
	if site.DNS != nil {
		for _, g := range strList(rawSite.Get("dns").Get("distribution_groups")) {
			uses = append(uses, use{g.text, p("site", "dns", "distribution_groups"), g.path})
		}
	}
	var undeclared, unused []rule.Item
	for _, u := range uses {
		if u.group != nullS && !slices.Contains(groupNames, u.group) {
			undeclared = append(undeclared, at(u.by.String()+": "+u.group, u.at))
		}
	}
	for _, g := range groupNames {
		used := false
		for _, u := range uses {
			if u.group == g {
				used = true
				break
			}
		}
		if !used {
			unused = append(unused, at(g, p("groups", g)))
		}
	}
	type nameRow struct {
		name, what string
		path       source.Path
	}
	var gnRows []nameRow
	addGN := func(r nameRow) {
		for _, x := range gnRows {
			if x.name == r.name && x.what == r.what {
				return
			}
		}
		gnRows = append(gnRows, r)
	}
	for _, g := range groupNames {
		addGN(nameRow{g, "general group", p("groups", g)})
	}
	for _, app := range appNames {
		addGN(nameRow{"app-" + app, "app " + app, p("apps", app)})
	}
	for _, r := range resources {
		addGN(nameRow{"res-" + r.name, "routed resource " + r.name, r.owner})
	}
	for _, r := range roles {
		addGN(nameRow{r.group, "role " + r.role + " of " + r.thing, r.path})
	}
	var gn grouped[nameRow]
	for _, r := range gnRows {
		gn.add(r.name, r)
	}
	var collisions []rule.Item
	for _, k := range gn.sorted() {
		g := gn.by[k]
		if len(g) > 1 {
			whats := make([]string, len(g))
			for i, x := range g {
				whats[i] = x.what
			}
			text := fmt.Sprintf("%s (%s)", k, strings.Join(whats, "; "))
			for _, x := range g {
				collisions = append(collisions, at(text, x.path))
			}
		}
	}
	roleGroups := map[string]RoleGroup{}
	for _, r := range roles {
		if _, ok := roleGroups[r.group]; !ok {
			roleGroups[r.group] = RoleGroup{Kind: r.kind, Thing: r.thing, Role: r.role}
		}
	}
	groups := Groups{General: general, Roles: roleGroups}

	// ── Routed things ───────────────────────────────────────────────────────
	labelRe := c.pattern("/$defs/dns_label_name/pattern")
	routers := map[string][]item{}
	for _, n := range networkNames {
		routers[n] = strList(rawRouted.Get(n).Get("routers"))
	}
	routed := Routed{Networks: map[string]Network{}, Resources: map[string]Resource{}}
	for _, n := range networkNames {
		routed.Networks[n] = Network{Routers: texts(routers[n]), Resources: netResNames[n]}
	}
	for _, r := range resources {
		if _, ok := routed.Resources[r.name]; ok {
			continue
		}
		res := Resource{Name: r.name, Network: r.network, Description: r.description, Address: r.address, Range: r.rng, Group: "res-" + r.name, Access: roleAccess(r.owner)}
		if r.address != nil {
			res.FQDN = strp(r.name + "." + suffix)
		}
		routed.Resources[r.name] = res
	}
	var routedNotMaps, routedNames, emptyRouted, repeatedRouters, addrXorRange, badAddrs, badRanges []rule.Item
	if !rawRouted.IsNull() && !rawRouted.IsMap() {
		routedNotMaps = append(routedNotMaps, at("routed", p("routed")))
	}
	for _, n := range networkNames {
		nn := rawRouted.Get(n)
		if !nn.IsNull() && !nn.IsMap() {
			routedNotMaps = append(routedNotMaps, at("routed."+n, p("routed", n)))
		}
		if rs := nn.Get("resources"); !rs.IsNull() && !rs.IsMap() {
			routedNotMaps = append(routedNotMaps, at("routed."+n+".resources", p("routed", n, "resources")))
		}
		for _, r := range netResNames[n] {
			if rn := nn.Get("resources").Get(r); !rn.IsNull() && !rn.IsMap() {
				routedNotMaps = append(routedNotMaps, at(p("routed", n, "resources", r).String(), p("routed", n, "resources", r)))
			}
		}
	}
	for _, n := range networkNames {
		if !labelRe.MatchString(n) {
			routedNames = append(routedNames, at("routed."+n, p("routed", n)))
		}
	}
	for _, n := range networkNames {
		for _, r := range routers[n] {
			if r.text != nullS && !labelRe.MatchString(r.text) {
				routedNames = append(routedNames, at("routed."+n+".routers: "+r.text, r.path))
			}
		}
	}
	for _, r := range resources {
		if !labelRe.MatchString(r.name) {
			routedNames = append(routedNames, at(r.owner.String(), r.owner))
		}
	}
	for _, n := range networkNames {
		if !rawRouted.Get(n).Get("routers").IsNull() && len(routers[n]) == 0 {
			emptyRouted = append(emptyRouted, at("routed."+n+".routers", p("routed", n, "routers")))
		}
	}
	for _, n := range networkNames {
		if rawRouted.Get(n).Get("resources").IsMap() && len(netResNames[n]) == 0 {
			emptyRouted = append(emptyRouted, at("routed."+n+".resources", p("routed", n, "resources")))
		}
	}
	for _, n := range networkNames {
		t := texts(routers[n])
		if len(distinct(t)) != len(t) {
			repeatedRouters = append(repeatedRouters, at(n, p("routed", n, "routers")))
		}
	}
	ipv4Re := c.pattern("/$defs/ipv4/pattern")
	cidrRe := c.pattern("/$defs/cidr/pattern")
	for _, r := range resources {
		if (r.address == nil) == (r.rng == nil) {
			addrXorRange = append(addrXorRange, at(r.name, r.owner))
		}
		if r.address != nil && !ipv4OK(ipv4Re, *r.address) {
			badAddrs = append(badAddrs, at(r.name+": "+*r.address, r.owner.Child("address")))
		}
		if r.rng != nil {
			ok := cidrRe.MatchString(*r.rng)
			if ok {
				_, ipn, err := net.ParseCIDR(*r.rng)
				ok = err == nil && ipn.String() == *r.rng
			}
			if !ok {
				badRanges = append(badRanges, at(r.name+": "+*r.rng, r.owner.Child("range")))
			}
		}
	}
	var dupRes grouped[resourceRow]
	for _, r := range resources {
		dupRes.add(r.name, r)
	}
	var dupResources []rule.Item
	for _, k := range dupRes.sorted() {
		if g := dupRes.by[k]; len(g) > 1 {
			nets := make([]string, len(g))
			for i, x := range g {
				nets[i] = x.network
			}
			text := fmt.Sprintf("%s (%s)", k, strings.Join(nets, ", "))
			for _, x := range g {
				dupResources = append(dupResources, at(text, x.owner))
			}
		}
	}

	// ── Instances ───────────────────────────────────────────────────────────
	var insts []instanceRow
	for _, app := range appNames {
		// Valid app and environment names contain no metacharacters; invalid
		// ones are reported by their own rules.
		re, reErr := regexp.Compile("^" + app + "-[0-9]{2}-(" + strings.Join(environments, "|") + ")$")
		for _, name := range instNames[app] {
			in := appNode(app).Get("instances").Get(name)
			row := instanceRow{name: name, app: app, path: p("apps", app, "instances", name)}
			if reErr == nil {
				if m := re.FindStringSubmatch(name); m != nil {
					row.env = strp(m[1])
				}
			}
			row.host = in.Get("host").Str()
			if g := in.Get("guest"); !g.IsNull() {
				row.guest = &GuestFields{Platform: g.Get("platform").Str(), Node: g.Get("node").Str(), VMID: num(g.Get("vm_id")), IP: g.Get("ip").Str()}
				row.guestNode = g
			}
			row.upstream = in.Get("upstream").Str()
			row.networks = strList(in.Get("networks"))
			row.composeProject = in.Get("compose_project").Str()
			insts = append(insts, row)
		}
	}
	instanceNames := make([]string, len(insts))
	for i, in := range insts {
		instanceNames[i] = in.name
	}
	var aliases []aliasRow
	for _, app := range appNames {
		for _, al := range aliasNames[app] {
			aliases = append(aliases, aliasRow{alias: al, app: app, instance: apps[app].Aliases[al], path: p("apps", app, "aliases", al)})
		}
	}

	var resTaken []rule.Item
	for _, r := range resources {
		taken := slices.Contains(appNames, r.name) || slices.Contains(instanceNames, r.name)
		for _, a := range aliases {
			taken = taken || a.alias == r.name
		}
		if taken {
			resTaken = append(resTaken, at(r.name, r.owner))
		}
	}
	var dupAddr grouped[resourceRow]
	for _, r := range resources {
		k := nullS
		if r.address != nil {
			k = *r.address
		} else if r.rng != nil {
			k = *r.rng
		}
		dupAddr.add(k, r)
	}
	var dupAddrs []rule.Item
	for _, k := range dupAddr.sorted() {
		if g := dupAddr.by[k]; len(g) > 1 && k != nullS {
			names := make([]string, len(g))
			for i, x := range g {
				names[i] = x.name
			}
			text := fmt.Sprintf("%s (%s)", k, strings.Join(names, ", "))
			for _, x := range g {
				dupAddrs = append(dupAddrs, at(text, x.owner))
			}
		}
	}

	instances := map[string]Instance{}
	instanceEnv := map[string]*string{}
	for _, i := range insts {
		if _, ok := instances[i.name]; ok {
			continue
		}
		var cp *string
		if i.host != nil {
			cp = i.composeProject
			if cp == nil {
				cp = strp(i.name)
			}
		}
		fqdn := i.name + "." + suffix
		in := Instance{
			Name: i.name, App: i.app, Env: i.env, Host: i.host, Guest: i.guest, Upstream: i.upstream,
			Networks: texts(i.networks), ComposeProject: cp, FQDN: fqdn,
			Aliases: []string{}, Hostnames: []string{fqdn},
		}
		for _, a := range aliases {
			if a.instance == i.name && a.app == i.app {
				in.Aliases = append(in.Aliases, a.alias)
				in.Hostnames = append(in.Hostnames, a.alias+"."+suffix)
			}
		}
		instances[i.name] = in
		instanceEnv[i.name] = i.env
	}

	var badInstNames, dupInsts, hostXorGuest, badUpstreams, noAcme, guestHost, badCompose, dupCompose []rule.Item
	for _, i := range insts {
		if i.env == nil {
			badInstNames = append(badInstNames, at(i.app+": "+i.name, i.path))
		}
	}
	var di grouped[instanceRow]
	for _, i := range insts {
		di.add(i.name, i)
	}
	for _, k := range di.sorted() {
		if g := di.by[k]; len(g) > 1 {
			apps := make([]string, len(g))
			for j, x := range g {
				apps[j] = x.app
			}
			text := fmt.Sprintf("%s (%s)", k, strings.Join(apps, ", "))
			for _, x := range g {
				dupInsts = append(dupInsts, at(text, x.path))
			}
		}
	}
	upRe := c.pattern("/$defs/upstream/pattern")
	composeRe := c.pattern("/$defs/instance/properties/compose_project/pattern")
	for _, i := range insts {
		if (i.host == nil || *i.host == "") == (i.guest == nil) {
			hostXorGuest = append(hostXorGuest, at(i.name, i.path))
		}
		if i.upstream != nil && !upstreamOK(upRe, *i.upstream) {
			badUpstreams = append(badUpstreams, at(i.name+": "+*i.upstream, i.path.Child("upstream")))
		}
		if site.Acme == nil && i.upstream != nil {
			noAcme = append(noAcme, at(i.name, i.path.Child("upstream")))
		}
		if i.guest != nil && (i.composeProject != nil || len(i.networks) > 0) {
			f := "networks"
			if i.composeProject != nil {
				f = "compose_project"
			}
			guestHost = append(guestHost, at(i.name, i.path.Child(f)))
		}
		if i.composeProject != nil && !composeRe.MatchString(*i.composeProject) {
			badCompose = append(badCompose, at(fmt.Sprintf("%s: %q", i.name, *i.composeProject), i.path.Child("compose_project")))
		}
	}
	var dc grouped[instanceRow]
	for _, i := range insts {
		in := instances[i.name]
		if i.host == nil {
			continue
		}
		cp := i.name
		if i.composeProject != nil {
			cp = *i.composeProject
		}
		_ = in
		dc.add(*i.host+"/"+cp, i)
	}
	for _, k := range dc.sorted() {
		if g := dc.by[k]; len(g) > 1 {
			names := make([]string, len(g))
			for j, x := range g {
				names[j] = x.name
			}
			text := fmt.Sprintf("%s (%s)", k, strings.Join(names, ", "))
			for _, x := range g {
				dupCompose = append(dupCompose, at(text, x.path))
			}
		}
	}
	var notMaps []rule.Item
	for _, app := range appNames {
		for _, k := range []string{"instances", "aliases"} {
			if v := appNode(app).Get(k); !v.IsNull() && !v.IsMap() {
				notMaps = append(notMaps, at(p("apps", app, k).String(), p("apps", app, k)))
			}
		}
	}

	// ── Aliases and names ───────────────────────────────────────────────────
	var badAliasNames, aliasTargets, aliasIsInst, dupAliases []rule.Item
	for _, a := range aliases {
		if !labelRe.MatchString(a.alias) {
			badAliasNames = append(badAliasNames, at(a.app+": "+a.alias, a.path))
		}
		if !slices.Contains(instNames[a.app], a.instance) {
			aliasTargets = append(aliasTargets, at(a.app+": "+a.alias+" -> "+a.instance, a.path))
		}
		if slices.Contains(instanceNames, a.alias) {
			aliasIsInst = append(aliasIsInst, at(a.app+": "+a.alias, a.path))
		}
	}
	var da grouped[aliasRow]
	for _, a := range aliases {
		da.add(a.alias, a)
	}
	for _, k := range da.sorted() {
		if g := da.by[k]; len(g) > 1 {
			apps := make([]string, len(g))
			for j, x := range g {
				apps[j] = x.app
			}
			text := fmt.Sprintf("%s (%s)", k, strings.Join(apps, ", "))
			for _, x := range g {
				dupAliases = append(dupAliases, at(text, x.path))
			}
		}
	}

	type svcRow struct {
		name     string
		instance string
		target   *string
		path     source.Path
	}
	var nameRows []svcRow
	for _, i := range insts {
		nameRows = append(nameRows, svcRow{i.name, i.name, nil, i.path})
	}
	for _, a := range aliases {
		nameRows = append(nameRows, svcRow{a.alias, a.instance, strp(a.instance + "." + suffix), a.path})
	}
	services := map[string]ServiceName{}
	for _, r := range nameRows {
		fqdn := r.name + "." + suffix
		if _, ok := services[fqdn]; !ok {
			services[fqdn] = ServiceName{Type: "CNAME", Name: r.name, Instance: strp(r.instance), Target: r.target}
		}
	}
	for _, r := range resources {
		if r.address == nil {
			continue
		}
		fqdn := r.name + "." + suffix
		if _, ok := services[fqdn]; !ok {
			services[fqdn] = ServiceName{Type: "A", Name: r.name, Resource: strp(r.name), Target: r.address}
		}
	}

	// The only formula for challenge names: Caddy's override domain and the
	// _acme-challenge CNAME both take `target` from here. A routed device asks
	// for no certificate.
	acmeNames := map[string]AcmeName{}
	if site.Acme != nil {
		for fqdn, s := range services {
			if s.Instance == nil {
				continue
			}
			label := strings.ReplaceAll(fqdn, ".", "-")
			acmeNames[fqdn] = AcmeName{Name: s.Name, Label: label, Target: label + "." + orNull(site.Acme.ChallengeZone)}
		}
	}
	var longLabels []rule.Item
	for _, r := range nameRows {
		fqdn := r.name + "." + suffix
		if len(strings.ReplaceAll(fqdn, ".", "-")) > 63 {
			longLabels = append(longLabels, at(fqdn, r.path))
		}
	}

	// ── Conventions ─────────────────────────────────────────────────────────
	rawAliasNames := raw.Get("conventions").Get("alias_names")
	patterns := map[string]string{}
	conventions := Conventions{}
	if !rawAliasNames.IsNull() {
		for _, k := range rawAliasNames.KeyNames() {
			if k != "description" {
				patterns[k] = orNull(rawAliasNames.Get(k).Str())
			}
		}
		conventions.AliasNames = &AliasNames{Description: rawAliasNames.Get("description").StrOr(""), Patterns: patterns}
	}
	var badConvKeys []rule.Item
	for _, k := range sortedKeys(patterns) {
		if k != "default" && !slices.Contains(environments, k) {
			badConvKeys = append(badConvKeys, at("conventions.alias_names."+k, p("conventions", "alias_names", k)))
		}
	}
	var aliasConv []rule.Item
	for _, a := range aliases {
		env := instanceEnv[a.instance]
		if env == nil {
			continue
		}
		pat, ok := patterns[*env]
		if !ok {
			pat, ok = patterns["default"]
		}
		if !ok {
			continue
		}
		expected := strings.ReplaceAll(strings.ReplaceAll(pat, "{app}", a.app), "{env}", *env)
		if a.alias != expected {
			aliasConv = append(aliasConv, at(fmt.Sprintf("%s (%s) should be %s", a.alias, a.instance, expected), a.path))
		}
	}

	// ── Policies ────────────────────────────────────────────────────────────
	// One policy per thing, role and protocol (an enforcer may allow only one
	// protocol per policy). The name carries the protocol, so adding one never
	// renames, and names no general group, so adding one does not either.
	policies := map[string]Policy{}
	for _, r := range roles {
		var protos []string
		for _, pt := range r.ports {
			if portRe.MatchString(pt.text) {
				protos = append(protos, strings.SplitN(pt.text, "/", 2)[0])
			}
		}
		if slices.Contains(texts(r.ports), "all") {
			protos = append(protos, "all")
		}
		for _, proto := range distinct(protos) {
			key := r.thing + "/" + r.role + "/" + proto
			if _, ok := policies[key]; ok {
				continue
			}
			pol := Policy{
				Name: fmt.Sprintf("%s to %s (%s)", r.group, r.destination, proto),
				Kind: r.kind, Thing: r.thing, Role: r.role,
				Sources:     append([]string{r.group}, texts(r.groups)...),
				Destination: r.destination, Protocol: proto, Ports: []string{},
			}
			for _, pt := range r.ports {
				if portRe.MatchString(pt.text) {
					parts := strings.SplitN(pt.text, "/", 2)
					if parts[0] == proto {
						pol.Ports = append(pol.Ports, parts[1])
					}
				}
			}
			policies[key] = pol
		}
	}

	// ── Guests ──────────────────────────────────────────────────────────────
	type guestRow struct {
		name, app, platform, vmIDs, ip string
		vmID                           *float64
		path                           source.Path
	}
	var guestRows []guestRow
	guests := map[string]Guest{}
	for _, i := range insts {
		if i.guest == nil {
			continue
		}
		vmIDs := nullS
		if v := i.guestNode.Get("vm_id"); v != nil && i.guest.VMID != nil {
			vmIDs = formatNumber(*i.guest.VMID)
		}
		guestRows = append(guestRows, guestRow{name: i.name, app: i.app, platform: orNull(i.guest.Platform), vmID: i.guest.VMID, vmIDs: vmIDs, ip: orNull(i.guest.IP), path: i.path.Child("guest")})
		if _, ok := guests[i.name]; !ok {
			guests[i.name] = Guest{App: i.app, Platform: i.guest.Platform, Node: i.guest.Node, VMID: i.guest.VMID, IP: i.guest.IP, Size: apps[i.app].Size}
		}
	}
	var badPlatforms, badVMIDs, dupVMIDs, dupIPs, badIPs []rule.Item
	for _, g := range guestRows {
		if !slices.Contains(supported["platform"], g.platform) {
			badPlatforms = append(badPlatforms, at(fmt.Sprintf("%s: %s (supported: %s)", g.name, g.platform, strings.Join(supported["platform"], ", ")), g.path.Child("platform")))
		}
		if g.vmID == nil || *g.vmID < 100 || *g.vmID != float64(int64(*g.vmID)) {
			badVMIDs = append(badVMIDs, at(g.name+": "+g.vmIDs, g.path.Child("vm_id")))
		}
		if !ipv4OK(ipv4Re, g.ip) {
			badIPs = append(badIPs, at(g.name+": "+g.ip, g.path.Child("ip")))
		}
	}
	var dv, dip grouped[guestRow]
	for _, g := range guestRows {
		dv.add(g.platform+"/"+g.vmIDs, g)
		dip.add(g.platform+"/"+g.ip, g)
	}
	for _, pair := range []struct {
		g   *grouped[guestRow]
		out *[]rule.Item
		f   string
	}{{&dv, &dupVMIDs, "vm_id"}, {&dip, &dupIPs, "ip"}} {
		for _, k := range pair.g.sorted() {
			if g := pair.g.by[k]; len(g) > 1 {
				names := make([]string, len(g))
				for j, x := range g {
					names[j] = x.name
				}
				text := fmt.Sprintf("%s (%s)", k, strings.Join(names, ", "))
				for _, x := range g {
					*pair.out = append(*pair.out, at(text, x.path.Child(pair.f)))
				}
			}
		}
	}

	// ── Sign-in ─────────────────────────────────────────────────────────────
	// One registration per app and environment with every name of that
	// environment's instances and the aliases pointing at them, plus
	// <app>-local when sign_in.local is set.
	type regRow struct {
		key, app string
		env      *string
		local    bool
		urls     []string
	}
	var regRows []regRow
	for _, app := range appNames {
		if apps[app].SignIn == nil {
			continue
		}
		var envs []string
		for _, i := range insts {
			if i.app == app && i.env != nil {
				envs = append(envs, *i.env)
			}
		}
		for _, env := range distinct(envs) {
			urls := []string{}
			for _, i := range insts {
				if i.app == app && i.env != nil && *i.env == env {
					urls = append(urls, "https://"+i.name+"."+suffix)
				}
			}
			for _, a := range aliases {
				if a.app == app {
					if e := instanceEnv[a.instance]; e != nil && *e == env {
						urls = append(urls, "https://"+a.alias+"."+suffix)
					}
				}
			}
			regRows = append(regRows, regRow{key: app + "-" + env, app: app, env: strp(env), urls: urls})
		}
	}
	for _, app := range appNames {
		if si := apps[app].SignIn; si != nil && si.Local != nil {
			regRows = append(regRows, regRow{key: app + "-local", app: app, local: true, urls: []string{*si.Local}})
		}
	}
	signIn := map[string]SignIn{}
	var dr grouped[regRow]
	for _, r := range regRows {
		dr.add(r.key, r)
		if _, ok := signIn[r.key]; ok {
			continue
		}
		si := apps[r.app].SignIn
		reg := SignIn{App: r.app, Env: r.env, Local: r.local, URLs: r.urls, RedirectURIs: []string{}, Roles: si.Roles, RefreshTokens: si.RefreshTokens, IDTokenClaims: si.IDTokenClaims}
		for _, u := range r.urls {
			for _, pth := range si.RedirectPaths {
				reg.RedirectURIs = append(reg.RedirectURIs, u+pth)
			}
		}
		signIn[r.key] = reg
	}
	var dupRegs, noIdentity, badRedirects []rule.Item
	for _, k := range dr.sorted() {
		if g := dr.by[k]; len(g) > 1 {
			names := make([]string, len(g))
			for j, x := range g {
				names[j] = x.app
			}
			text := fmt.Sprintf("%s (%s)", k, strings.Join(names, ", "))
			for _, x := range g {
				dupRegs = append(dupRegs, at(text, p("apps", x.app, "sign_in")))
			}
		}
	}
	for _, app := range appNames {
		si := apps[app].SignIn
		if si == nil {
			continue
		}
		if site.Identity == nil {
			noIdentity = append(noIdentity, at(app, p("apps", app, "sign_in")))
		}
		rp := strList(appNode(app).Get("sign_in").Get("redirect_paths"))
		if len(rp) == 0 {
			badRedirects = append(badRedirects, at(app+": (none)", p("apps", app, "sign_in", "redirect_paths")))
		}
		for _, x := range rp {
			if !strings.HasPrefix(x.text, "/") {
				badRedirects = append(badRedirects, at(app+": "+x.text, x.path))
			}
		}
	}

	// ── Report, in the order the modules did ────────────────────────────────
	set.Report(ruleAppNames, badApps...)
	if groupsNotMap {
		set.Fail(ruleGroupsNotMap, p("groups"))
	}
	set.Report(ruleGroupOrigins, badOrigins...)
	set.Report(ruleUndeclaredGroups, undeclared...)
	set.Report(ruleUnusedGroups, unused...)
	set.Report(ruleGroupCollisions, collisions...)
	set.Report(ruleRoutedNotMaps, routedNotMaps...)
	set.Report(ruleRoutedNames, routedNames...)
	set.Report(ruleEmptyRouted, emptyRouted...)
	set.Report(ruleRepeatedRouters, repeatedRouters...)
	set.Report(ruleAddressXorRange, addrXorRange...)
	set.Report(ruleBadAddresses, badAddrs...)
	set.Report(ruleBadRanges, badRanges...)
	set.Report(ruleDuplicateResources, dupResources...)
	set.Report(ruleResourceNameTaken, resTaken...)
	set.Report(ruleDuplicateAddresses, dupAddrs...)
	set.Report(ruleInstanceNames, badInstNames...)
	set.Report(ruleDuplicateInstances, dupInsts...)
	set.Report(ruleHostXorGuest, hostXorGuest...)
	set.Report(ruleUpstreams, badUpstreams...)
	set.Report(ruleGuestHostFields, guestHost...)
	set.Report(ruleDuplicateCompose, dupCompose...)
	set.Report(ruleNotMaps, notMaps...)
	set.Report(ruleUpstreamNoAcme, noAcme...)
	set.Report(ruleComposeProjects, badCompose...)
	set.Report(ruleAliasTargets, aliasTargets...)
	set.Report(ruleAliasIsInstance, aliasIsInst...)
	set.Report(ruleDuplicateAliases, dupAliases...)
	set.Report(ruleLongLabels, longLabels...)
	set.Report(ruleAliasNames, badAliasNames...)
	set.Report(ruleAccessNotMaps, accessNotMaps...)
	set.Report(ruleNoRoles, noRoles...)
	set.Report(ruleRoleNames, badRoles...)
	set.Report(ruleEmptyPorts, emptyPorts...)
	set.Report(ruleBadPorts, badPorts...)
	set.Report(ruleAllNotAlone, allNotAlone...)
	set.Report(ruleAllOnApp, allOnApp...)
	set.Report(ruleRepeatedEntries, repeated...)
	set.Report(ruleBadIPs, badIPs...)
	set.Report(ruleDuplicateVMIDs, dupVMIDs...)
	set.Report(ruleDuplicateIPs, dupIPs...)
	set.Report(rulePlatforms, badPlatforms...)
	set.Report(ruleVMIDs, badVMIDs...)
	set.Report(ruleDuplicateRegs, dupRegs...)
	set.Report(ruleSignInNoIdentity, noIdentity...)
	set.Report(ruleRedirectPaths, badRedirects...)
	set.Report(ruleConventionKeys, badConvKeys...)
	desc := ""
	if conventions.AliasNames != nil {
		desc = conventions.AliasNames.Description
	}
	set.ReportLead(ruleAliasConvention, "convention alias_names ("+desc+")", aliasConv...)

	return &Model{
		Site: site, Apps: apps, Instances: instances, ServiceNames: services, AcmeNames: acmeNames,
		Policies: policies, Groups: groups, Routed: routed, Guests: guests, SignIn: signIn, Conventions: conventions,
	}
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

func num(n *source.Node) *float64 {
	f, ok := n.Number()
	if !ok {
		return nil
	}
	return &f
}

func formatNumber(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// portNumber is the number after the slash, or a value above every port when
// there is none.
func portNumber(s string) int {
	parts := strings.SplitN(s, "/", 2)
	if len(parts) != 2 {
		return 1 << 30
	}
	n, err := strconv.Atoi(parts[1])
	if err != nil {
		return 1 << 30
	}
	return n
}

func upstreamOK(re *regexp.Regexp, s string) bool {
	if !re.MatchString(s) {
		return false
	}
	if strings.HasPrefix(s, "unix//") {
		return true
	}
	i := strings.LastIndex(s, ":")
	n, err := strconv.Atoi(s[i+1:])
	return err == nil && n >= 1 && n <= 65535
}
