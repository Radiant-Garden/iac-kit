// Package catalogcmd is `kit catalog` and the catalog side of `kit tofu`.
package catalogcmd

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Radiant-Garden/iac-kit/internal/catalog"
	"github.com/Radiant-Garden/iac-kit/internal/cli"
)

const catalogHelp = `catalog – check a catalog and look things up in it.

What it shows is what the file says (the derived model, every rule checked),
not what is deployed. No providers, no state, no secrets.

  kit catalog [-f catalog.yml] [--json] <command> [argument]

Commands:
  check               validate; prints a summary or every broken rule
  apps                apps with their roles, ports and instances
  app <app>           one app: description, roles, policies, instances
  routed              devices and networks reached through routing peers
  groups              every user group: the general ones and one per role
  instance <name>     one instance: where it runs, upstream, names, ACME targets
  host <host>         what runs on a host (shared host or guest node)
  name <name|fqdn>    what a DNS name is and where it points
  access <group>      what a group may reach (a general group or a role's)
  sign-in [app]       sign-in registrations and redirect URIs
  hosts               every host and guest node the catalog uses
  conventions         the repository's own rules from catalog.yml
  json [jq filter]    the whole model as JSON; a filter needs jq, e.g. json '.instances | keys'

--json prints the answer as JSON instead of text (for scripts and AI agents).
`

// loadCatalog reads and checks a catalog; a broken one ends the command with
// every broken rule.
func loadCatalog(tool, file string) (*catalog.Model, error) {
	if st, err := os.Stat(file); err != nil || st.IsDir() {
		return nil, cli.Fail(2, "%s: %s not found (use -f)", tool, file)
	}
	file = cli.AbsFile(file)
	res := catalog.Load(file)
	if !res.OK() {
		return nil, cli.BrokenRules(file, "the catalog", res.Findings)
	}
	return res.Model, nil
}

// Main is `kit catalog`.
func Main(args []string) error {
	o, err := cli.ParseOptions("catalog", args, map[string]bool{"-f": true, "--file": true}, catalogHelp)
	if err != nil {
		return err
	}
	file := "catalog.yml"
	if f, ok := o.Extra["-f"]; ok {
		file = f
	}
	if f, ok := o.Extra["--file"]; ok {
		file = f
	}
	switch o.Cmd {
	case "check", "apps", "app", "routed", "groups", "instance", "host", "name", "access", "sign-in", "hosts", "conventions", "json":
	default:
		fmt.Fprint(os.Stderr, catalogHelp)
		return cli.Fail(2, "catalog: unknown command %s", o.Cmd)
	}
	m, err := loadCatalog("catalog", file)
	if err != nil {
		return err
	}
	file = cli.AbsFile(file)
	q := &catalogQuery{m: m, o: o, file: file}
	return q.run()
}

type catalogQuery struct {
	m    *catalog.Model
	o    *cli.Options
	file string
}

func (q *catalogQuery) needArg() error {
	if q.o.Arg == "" {
		return cli.Fail(2, "catalog %s: needs an argument", q.o.Cmd)
	}
	return nil
}

func (q *catalogQuery) notFound(what string) error {
	return cli.Fail(1, "catalog %s: no %s %q in %s", q.o.Cmd, what, q.o.Arg, q.file)
}

func rolesShort(access map[string]catalog.Role) string {
	var parts []string
	for _, r := range cli.Sorted(access) {
		parts = append(parts, r+": "+strings.Join(access[r].Ports, ","))
	}
	return strings.Join(parts, "; ")
}

func rolesLong(access map[string]catalog.Role) string {
	var parts []string
	for _, r := range cli.Sorted(access) {
		parts = append(parts, fmt.Sprintf("%s (%s)", r, strings.Join(access[r].Ports, ", ")))
	}
	return strings.Join(parts, "; ")
}

func (q *catalogQuery) run() error {
	m, a := q.m, q.o.Arg
	switch q.o.Cmd {
	case "check":
		if q.o.JSON {
			cli.PrintJSON(map[string]any{"valid": true, "apps": len(m.Apps), "routed": len(m.Routed.Resources), "instances": len(m.Instances), "names": len(m.ServiceNames), "registrations": len(m.SignIn)})
		} else {
			fmt.Fprintf(cli.Stdout, "ok: %d apps, %d routed resources, %d instances, %d names, %d sign-in registrations\n",
				len(m.Apps), len(m.Routed.Resources), len(m.Instances), len(m.ServiceNames), len(m.SignIn))
		}

	case "apps":
		if q.o.JSON {
			cli.PrintJSON(m.Apps)
			return nil
		}
		var rows [][]string
		for _, name := range cli.Sorted(m.Apps) {
			app := m.Apps[name]
			rows = append(rows, []string{name, rolesShort(app.Access), strings.Join(app.Instances, ",")})
		}
		cli.Table([]string{"APP", "ROLES", "INSTANCES"}, rows)

	case "app":
		if err := q.needArg(); err != nil {
			return err
		}
		app, ok := m.Apps[a]
		if !ok {
			return q.notFound("app")
		}
		var policyKeys []string
		for _, k := range cli.Sorted(m.Policies) {
			if p := m.Policies[k]; p.Kind == "app" && p.Thing == a {
				policyKeys = append(policyKeys, k)
			}
		}
		var insts []catalog.Instance
		for _, k := range cli.Sorted(m.Instances) {
			if m.Instances[k].App == a {
				insts = append(insts, m.Instances[k])
			}
		}
		if q.o.JSON {
			out := cli.Plain(app).(map[string]any)
			out["app"] = a
			pol := map[string]any{}
			for _, k := range policyKeys {
				pol[k] = m.Policies[k]
			}
			out["policies"] = pol
			out["instances"] = cli.NonNil(insts)
			cli.PrintJSON(out)
			return nil
		}
		head := "app " + a
		if app.Description != "" {
			head += " – " + app.Description
		}
		fmt.Fprintln(cli.Stdout, head)
		fmt.Fprintf(cli.Stdout, "  role:      %s\n", app.Role)
		fmt.Fprintf(cli.Stdout, "  group:     %s\n", app.Group)
		fmt.Fprintln(cli.Stdout, "  roles:")
		for _, r := range cli.Sorted(app.Access) {
			role := app.Access[r]
			line := fmt.Sprintf("    %s: %s, user group %s", r, strings.Join(role.Ports, ", "), role.Group)
			if len(role.Groups) > 0 {
				line += ", also held by " + strings.Join(role.Groups, ", ")
			}
			fmt.Fprintln(cli.Stdout, line)
		}
		var names []string
		for _, k := range policyKeys {
			names = append(names, m.Policies[k].Name)
		}
		fmt.Fprintln(cli.Stdout, "  policies:  "+strings.Join(names, "; "))
		signIn := "no"
		if app.SignIn != nil {
			var regs []string
			for _, k := range cli.Sorted(m.SignIn) {
				if m.SignIn[k].App == a {
					regs = append(regs, k)
				}
			}
			signIn = strings.Join(regs, ", ")
		}
		fmt.Fprintln(cli.Stdout, "  sign-in:   "+signIn)
		fmt.Fprintln(cli.Stdout, "  instances:")
		for _, i := range insts {
			fmt.Fprintf(cli.Stdout, "    %s  %s  %s\n", i.Name, runsOn(i, "guest on "), strings.Join(i.Hostnames, ", "))
		}

	case "routed":
		if q.o.JSON {
			cli.PrintJSON(m.Routed)
			return nil
		}
		var rows [][]string
		for _, name := range cli.Sorted(m.Routed.Resources) {
			r := m.Routed.Resources[name]
			addr := cli.Deref(r.Address, cli.Deref(r.Range, "null"))
			rows = append(rows, []string{name, r.Network, addr, rolesShort(r.Access)})
		}
		cli.Table([]string{"RESOURCE", "NETWORK", "ADDRESS", "ROLES"}, rows)

	case "groups":
		if q.o.JSON {
			cli.PrintJSON(m.Groups)
			return nil
		}
		var rows [][]string
		for _, g := range cli.Sorted(m.Groups.General) {
			rows = append(rows, []string{g, "general, " + m.Groups.General[g]})
		}
		for _, g := range cli.Sorted(m.Groups.Roles) {
			r := m.Groups.Roles[g]
			rows = append(rows, []string{g, fmt.Sprintf("role %s of %s %s", r.Role, r.Kind, r.Thing)})
		}
		cli.Table([]string{"GROUP", "WHAT"}, rows)

	case "instance":
		if err := q.needArg(); err != nil {
			return err
		}
		i, ok := m.Instances[a]
		if !ok {
			return q.notFound("instance")
		}
		if q.o.JSON {
			out := cli.Plain(i).(map[string]any)
			acme := []string{}
			for _, h := range i.Hostnames {
				if n, ok := m.AcmeNames[h]; ok {
					acme = append(acme, n.Target)
				}
			}
			out["acme"] = acme
			if g, ok := m.Guests[a]; ok {
				out["guest_placement"] = g
			} else {
				out["guest_placement"] = nil
			}
			cli.PrintJSON(out)
			return nil
		}
		fmt.Fprintf(cli.Stdout, "instance %s (app %s, env %s)\n", a, i.App, cli.Deref(i.Env, "null"))
		if i.Host != nil {
			fmt.Fprintf(cli.Stdout, "  host:            %s\n", *i.Host)
		} else if i.Guest != nil {
			fmt.Fprintf(cli.Stdout, "  guest:           %s on %s, vm_id %s, ip %s\n", cli.Deref(i.Guest.Platform, "null"), cli.Deref(i.Guest.Node, "null"), numText(i.Guest.VMID), cli.Deref(i.Guest.IP, "null"))
			if g, ok := m.Guests[a]; ok {
				storage, order := placement(g)
				fmt.Fprintln(cli.Stdout, "  storage:         "+storage)
				fmt.Fprintln(cli.Stdout, "  start order:     "+order)
			}
		}
		fmt.Fprintln(cli.Stdout, "  upstream:        "+cli.Deref(i.Upstream, "none (NetBird only, no Caddy)"))
		if i.Host != nil {
			cp := cli.Deref(i.ComposeProject, "null")
			fmt.Fprintf(cli.Stdout, "  compose project: %s (/opt/%s)\n", cp, cp)
		}
		if len(i.Networks) > 0 {
			fmt.Fprintln(cli.Stdout, "  networks:        "+strings.Join(i.Networks, ", "))
		}
		fmt.Fprintln(cli.Stdout, "  names:")
		for _, h := range i.Hostnames {
			line := "    " + h
			if n, ok := m.AcmeNames[h]; ok {
				line += "  (ACME: _acme-challenge → " + n.Target + ")"
			}
			fmt.Fprintln(cli.Stdout, line)
		}

	case "host":
		if err := q.needArg(); err != nil {
			return err
		}
		var insts []catalog.Instance
		for _, k := range cli.Sorted(m.Instances) {
			i := m.Instances[k]
			if (i.Host != nil && *i.Host == a) || (i.Guest != nil && i.Guest.Node != nil && *i.Guest.Node == a) {
				insts = append(insts, i)
			}
		}
		if len(insts) == 0 {
			return q.notFound("host")
		}
		if q.o.JSON {
			out := make([]any, len(insts))
			for n, i := range insts {
				o := cli.Plain(i).(map[string]any)
				if g, ok := m.Guests[i.Name]; ok {
					o["guest_placement"] = g
				} else {
					o["guest_placement"] = nil
				}
				out[n] = o
			}
			cli.PrintJSON(out)
			return nil
		}
		var rows [][]string
		for _, i := range insts {
			runs := "container sidecar"
			if i.Host == nil {
				runs = "guest " + cli.Deref(i.Guest.Platform, "null")
				if g, ok := m.Guests[i.Name]; ok {
					storage, order := placement(g)
					runs += ", storage " + storage + ", start order " + order
				}
			}
			rows = append(rows, []string{i.Name, i.App, runs, cli.Deref(i.Upstream, "-"), strings.Join(i.Hostnames, ",")})
		}
		cli.Table([]string{"INSTANCE", "APP", "RUNS AS", "UPSTREAM", "NAMES"}, rows)

	case "name":
		if err := q.needArg(); err != nil {
			return err
		}
		fqdn := ""
		if _, ok := m.ServiceNames[a]; ok {
			fqdn = a
		} else {
			for _, k := range cli.Sorted(m.ServiceNames) {
				if strings.HasPrefix(k, a+".") {
					fqdn = k
					break
				}
			}
		}
		if fqdn == "" {
			return q.notFound("name")
		}
		n := m.ServiceNames[fqdn]
		if q.o.JSON {
			out := cli.Plain(n).(map[string]any)
			out["fqdn"] = fqdn
			if n.Resource != nil {
				r := m.Routed.Resources[*n.Resource]
				out["network"] = r.Network
				out["access"] = r.Access
			} else {
				i := m.Instances[*n.Instance]
				out["app"] = i.App
				out["access"] = m.Apps[i.App].Access
				if an, ok := m.AcmeNames[fqdn]; ok {
					out["acme"] = an
				} else {
					out["acme"] = nil
				}
			}
			cli.PrintJSON(out)
			return nil
		}
		fmt.Fprintln(cli.Stdout, fqdn)
		if n.Resource != nil {
			r := m.Routed.Resources[*n.Resource]
			fmt.Fprintln(cli.Stdout, "  routed device → "+cli.Deref(n.Target, "null"))
			fmt.Fprintf(cli.Stdout, "  network: %s, through %s\n", r.Network, strings.Join(m.Routed.Networks[r.Network].Routers, ", "))
			fmt.Fprintln(cli.Stdout, "  roles:   "+rolesLong(r.Access))
		} else {
			i := m.Instances[*n.Instance]
			if n.Target != nil {
				fmt.Fprintln(cli.Stdout, "  alias → "+*n.Target)
			} else {
				fmt.Fprintln(cli.Stdout, "  instance name → the NetBird peer "+*n.Instance)
			}
			fmt.Fprintf(cli.Stdout, "  app:     %s, roles: %s\n", i.App, rolesLong(m.Apps[i.App].Access))
			fmt.Fprintln(cli.Stdout, "  runs on: "+runsOn(i, "guest "))
			if an, ok := m.AcmeNames[fqdn]; ok {
				fmt.Fprintf(cli.Stdout, "  ACME:    _acme-challenge.%s → %s\n", fqdn, an.Target)
			}
		}

	case "access":
		if err := q.needArg(); err != nil {
			return err
		}
		var pols []catalog.Policy
		for _, k := range cli.Sorted(m.Policies) {
			if slices.Contains(m.Policies[k].Sources, a) {
				pols = append(pols, m.Policies[k])
			}
		}
		if len(pols) == 0 {
			return q.notFound("group")
		}
		if q.o.JSON {
			cli.PrintJSON(pols)
			return nil
		}
		var rows [][]string
		for _, p := range pols {
			ports := "all"
			if p.Protocol != "all" {
				ports = p.Protocol + "/" + strings.Join(p.Ports, ",")
			}
			rows = append(rows, []string{p.Thing, p.Role, ports, p.Name})
		}
		cli.Table([]string{"THING", "ROLE", "PORTS", "POLICY"}, rows)

	case "sign-in":
		sel := map[string]catalog.SignIn{}
		for k, s := range m.SignIn {
			if a == "" || s.App == a {
				sel[k] = s
			}
		}
		if q.o.JSON {
			cli.PrintJSON(sel)
			return nil
		}
		for _, k := range cli.Sorted(sel) {
			s := sel[k]
			kind := "env " + cli.Deref(s.Env, "null")
			if s.Local {
				kind = "local, public client"
			}
			fmt.Fprintf(cli.Stdout, "%s  (%s)\n", k, kind)
			for _, u := range s.RedirectURIs {
				fmt.Fprintln(cli.Stdout, "  "+u)
			}
		}

	case "hosts":
		var hosts, nodes []string
		for _, k := range cli.Sorted(m.Instances) {
			if h := m.Instances[k].Host; h != nil && !slices.Contains(hosts, *h) {
				hosts = append(hosts, *h)
			}
		}
		for _, k := range cli.Sorted(m.Guests) {
			if n := m.Guests[k].Node; n != nil && !slices.Contains(nodes, *n) {
				nodes = append(nodes, *n)
			}
		}
		slices.Sort(hosts)
		slices.Sort(nodes)
		if q.o.JSON {
			cli.PrintJSON(map[string]any{"hosts": cli.NonNil(hosts), "guest_nodes": cli.NonNil(nodes)})
			return nil
		}
		for _, h := range hosts {
			fmt.Fprintln(cli.Stdout, h)
		}
		for _, n := range nodes {
			fmt.Fprintln(cli.Stdout, n+" (guest node)")
		}

	case "conventions":
		if q.o.JSON {
			cli.PrintJSON(m.Conventions)
			return nil
		}
		an := m.Conventions.AliasNames
		if an == nil {
			fmt.Fprintln(cli.Stdout, "no conventions")
			return nil
		}
		fmt.Fprintln(cli.Stdout, "alias_names: "+an.Description)
		for _, k := range cli.Sorted(an.Patterns) {
			fmt.Fprintf(cli.Stdout, "  %s: %s\n", k, an.Patterns[k])
		}

	case "json":
		if a == "" || a == "." {
			cli.PrintJSON(m)
			return nil
		}
		return cli.JQFilter(m, a)
	}
	return nil
}

func runsOn(i catalog.Instance, guestPrefix string) string {
	if i.Host != nil {
		return *i.Host
	}
	if i.Guest != nil {
		return guestPrefix + cli.Deref(i.Guest.Node, "null")
	}
	return "null"
}

// placement is what a guest is made with besides its address: the storage
// its disk lies on and where it starts after its node reboots.
func placement(g catalog.Guest) (storage, order string) {
	return cli.Deref(g.Storage, "module default"), cli.Deref(numStr(g.StartOrder), "none")
}

func numStr(f *float64) *string {
	if f == nil {
		return nil
	}
	s := numText(f)
	return &s
}

func numText(f *float64) string {
	if f == nil {
		return "null"
	}
	return cli.CompactJSON(*f)
}

// Tofu answers the external data source of the catalog module: the query
// names the file; the result is the model as JSON and the number of its form.
func Tofu(query map[string]string) (map[string]string, error) {
	file := query["file"]
	if file == "" {
		return nil, cli.Fail(2, "kit tofu catalog: the query needs file")
	}
	// Messages name the file as the root wrote it (shown), which reads
	// better in a log than the absolute path the program reads it by.
	shown := filepath.Clean(query["shown"])
	if query["shown"] == "" {
		shown = file
	}
	data, err := readFile(file)
	if err != nil {
		return cli.Verdict(fmt.Sprintf("Catalog: %s not found.", shown), nil), nil
	}
	res := catalog.Parse(shown, data)
	if !res.OK() {
		return cli.Verdict(cli.FindingLines(res.Findings.Findings), nil), nil
	}
	model, err := cli.Marshal(cli.Plain(res.Model))
	if err != nil {
		return nil, err
	}
	return cli.Verdict("", map[string]string{"model": string(model), "form": strconv.Itoa(catalog.Form)}), nil
}

// readFile reads a regular file; a directory is not found either.
func readFile(file string) ([]byte, error) {
	if st, err := os.Stat(file); err != nil {
		return nil, err
	} else if st.IsDir() {
		return nil, fmt.Errorf("%s is a directory", file)
	}
	return os.ReadFile(file)
}
