package catalog

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Radiant-Garden/iac-kit/internal/feature/acme"
	"github.com/Radiant-Garden/iac-kit/internal/feature/dns"
	"github.com/Radiant-Garden/iac-kit/internal/feature/identity"
	"github.com/Radiant-Garden/iac-kit/internal/feature/platform"
	"github.com/Radiant-Garden/iac-kit/internal/rule"
	"github.com/Radiant-Garden/iac-kit/internal/source"
	"github.com/Radiant-Garden/iac-kit/internal/tree"
)

// SchemaFile is the catalog's schema, carried in the program.
const SchemaFile = "catalog.v1.schema.json"

// nullS stands for a null where a value is required, so that the rule that
// owns it can name it.
const nullS = tree.Null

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
	start := len(set.Findings)
	m := c.derive()
	set.SortFrom(start, reportOrder)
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
func (c *checker) pattern(pointer string) *regexp.Regexp { return tree.Pattern(c.sch, pointer) }

// enum reads a list of allowed values from the schema.
func (c *checker) enum(pointer string) []string { return tree.Enum(c.sch, pointer) }

// Shorter names for what the core uses most.
type item = tree.Item

func strList(n *source.Node) []item { return tree.StrList(n) }
func texts(items []item) []string   { return tree.Texts(items) }
func strp(s string) *string         { return tree.Strp(s) }
func orNull(s *string) string       { return tree.OrNull(s) }
func distinct(xs []string) []string { return tree.Distinct(xs) }
func nonNil(s []string) []string    { return tree.NonNil(s) }
func num(n *source.Node) *float64   { return tree.Num(n) }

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
	guest          *platform.Fields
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
	site := Site{
		Domains: Domains{Services: domain}, Environments: environments,
		DNS:      dns.ReadSite(rawSite.Get("dns")),
		Acme:     acme.ReadSite(rawSite.Get("acme")),
		Identity: identity.ReadSite(rawSite.Get("identity")),
	}
	site.AllowFrom = []string{"100.64.0.0/10"}
	if af := rawSite.Get("allow_from"); !af.IsNull() {
		site.AllowFrom = texts(strList(af))
	}

	set.Report(ruleNullEntries, nullEntries...)
	if len(environments) == 0 {
		set.Fail(ruleEnvironments, p("site", "environments"))
	}
	envRe := c.pattern("/$defs/environment/pattern")
	var badEnvs []rule.Item
	for _, e := range strList(rawSite.Get("environments")) {
		if !envRe.MatchString(e.Text) {
			badEnvs = append(badEnvs, at(e.Text, e.Path))
		}
	}
	set.Report(ruleEnvironmentNames, badEnvs...)

	var badProviders []rule.Item
	for _, it := range []*rule.Item{dns.Provider(c.sch, site.DNS), acme.Provider(c.sch, site.Acme), identity.Provider(c.sch, site.Identity)} {
		if it != nil {
			badProviders = append(badProviders, *it)
		}
	}
	set.Report(ruleProviders, badProviders...)
	identity.CheckSite(set, c.sch, site.Identity)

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
		a.Size = platform.ReadSize(an.Get("size"))
		a.SignIn = identity.ReadApp(an.Get("sign_in"))
		for _, al := range aliasNames[app] {
			a.Aliases[al] = orNull(an.Get("aliases").Get(al).Str())
		}
		apps[app] = a
	}

	appRe := c.pattern("/$defs/app_name/pattern")
	var badApps []rule.Item
	badApp := map[string]bool{}
	for _, app := range appNames {
		if !appRe.MatchString(app) {
			badApp[app] = true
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
			if pt.Text == "all" || pt.Text == nullS {
				continue
			}
			if !portRe.MatchString(pt.Text) || portNumber(pt.Text) > 65535 {
				badPorts = append(badPorts, at(label+": "+pt.Text, pt.Path))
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
			uses = append(uses, use{g.Text, r.path.Child("groups"), g.Path})
		}
	}
	for _, g := range dns.GroupUses(site.DNS, rawSite.Get("dns")) {
		uses = append(uses, use{g.Text, p("site", "dns", "distribution_groups"), g.Path})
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
	var gn tree.Grouped[nameRow]
	for _, r := range gnRows {
		gn.Add(r.name, r)
	}
	var collisions []rule.Item
	for _, k := range gn.Sorted() {
		g := gn.By[k]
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
			if r.Text != nullS && !labelRe.MatchString(r.Text) {
				routedNames = append(routedNames, at("routed."+n+".routers: "+r.Text, r.Path))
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
		if r.address != nil && !tree.IPv4OK(ipv4Re, *r.address) {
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
	var dupRes tree.Grouped[resourceRow]
	for _, r := range resources {
		dupRes.Add(r.name, r)
	}
	var dupResources []rule.Item
	for _, k := range dupRes.Sorted() {
		if g := dupRes.By[k]; len(g) > 1 {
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
			row.guest = platform.ReadFields(in.Get("guest"))
			row.guestNode = in.Get("guest")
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
	var dupAddr tree.Grouped[resourceRow]
	for _, r := range resources {
		k := nullS
		if r.address != nil {
			k = *r.address
		} else if r.rng != nil {
			k = *r.rng
		}
		dupAddr.Add(k, r)
	}
	var dupAddrs []rule.Item
	for _, k := range dupAddr.Sorted() {
		if g := dupAddr.By[k]; len(g) > 1 && k != nullS {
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

	var badInstNames, dupInsts, hostXorGuest, badUpstreams, guestHost, badCompose, dupCompose []rule.Item
	var upstreams []acme.Named
	for _, i := range insts {
		// An app whose own name breaks its rule has instance names that can't
		// match it; that one finding says it.
		if i.env == nil && !badApp[i.app] {
			badInstNames = append(badInstNames, at(i.app+": "+i.name, i.path))
		}
	}
	var di tree.Grouped[instanceRow]
	for _, i := range insts {
		di.Add(i.name, i)
	}
	for _, k := range di.Sorted() {
		if g := di.By[k]; len(g) > 1 {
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
		if i.upstream != nil {
			upstreams = append(upstreams, acme.Named{Name: i.name, Path: i.path.Child("upstream")})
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
	var dc tree.Grouped[instanceRow]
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
		dc.Add(*i.host+"/"+cp, i)
	}
	for _, k := range dc.Sorted() {
		if g := dc.By[k]; len(g) > 1 {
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
	var da tree.Grouped[aliasRow]
	for _, a := range aliases {
		da.Add(a.alias, a)
	}
	for _, k := range da.Sorted() {
		if g := da.By[k]; len(g) > 1 {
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

	// The challenge names of the names that belong to an instance; a routed
	// device asks for no certificate.
	instanceNamed := map[string]string{}
	for fqdn, sn := range services {
		if sn.Instance != nil {
			instanceNamed[fqdn] = sn.Name
		}
	}
	acmeNames := acme.Names(site.Acme, instanceNamed)
	var fqdns []acme.Named
	for _, r := range nameRows {
		fqdns = append(fqdns, acme.Named{Name: r.name + "." + suffix, Path: r.path})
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
			if portRe.MatchString(pt.Text) {
				protos = append(protos, strings.SplitN(pt.Text, "/", 2)[0])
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
				if portRe.MatchString(pt.Text) {
					parts := strings.SplitN(pt.Text, "/", 2)
					if parts[0] == proto {
						pol.Ports = append(pol.Ports, parts[1])
					}
				}
			}
			policies[key] = pol
		}
	}

	// ── Guests and sign-in, the features that need the instances ───────────
	var guestInsts []platform.Instance
	for _, i := range insts {
		if i.guest != nil {
			guestInsts = append(guestInsts, platform.Instance{Name: i.name, App: i.app, Fields: i.guest, Node: i.guestNode, Path: i.path})
		}
	}
	guestApps := map[string]platform.App{}
	for _, app := range appNames {
		guestApps[app] = platform.App{Size: apps[app].Size, StartOrder: platform.ReadStartOrder(appNode(app).Get("start_order")), Path: p("apps", app)}
	}
	var signing []identity.Signing
	for _, app := range appNames {
		if si := apps[app].SignIn; si != nil {
			signing = append(signing, identity.Signing{App: app, SignIn: si, Node: appNode(app).Get("sign_in")})
		}
	}
	var instNamed, aliasNamed []identity.Name
	for _, i := range insts {
		instNamed = append(instNamed, identity.Name{Name: i.name, App: i.app, Env: i.env})
	}
	for _, a := range aliases {
		aliasNamed = append(aliasNamed, identity.Name{Name: a.alias, App: a.app, Env: instanceEnv[a.instance]})
	}

	// ── Report; reportOrder puts the findings in the order the modules did ──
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
	acme.CheckUpstreams(set, site.Acme, upstreams)
	set.Report(ruleComposeProjects, badCompose...)
	set.Report(ruleAliasTargets, aliasTargets...)
	set.Report(ruleAliasIsInstance, aliasIsInst...)
	set.Report(ruleDuplicateAliases, dupAliases...)
	acme.CheckLabels(set, fqdns)
	set.Report(ruleAliasNames, badAliasNames...)
	set.Report(ruleAccessNotMaps, accessNotMaps...)
	set.Report(ruleNoRoles, noRoles...)
	set.Report(ruleRoleNames, badRoles...)
	set.Report(ruleEmptyPorts, emptyPorts...)
	set.Report(ruleBadPorts, badPorts...)
	set.Report(ruleAllNotAlone, allNotAlone...)
	set.Report(ruleAllOnApp, allOnApp...)
	set.Report(ruleRepeatedEntries, repeated...)
	guests := platform.Guests(set, c.sch, appNames, guestApps, guestInsts)
	signIn := identity.Registrations(set, site.Identity, signing, instNamed, aliasNamed, suffix)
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

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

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
