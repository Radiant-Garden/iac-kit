// Package dnscmd is `kit dns` and the DNS side of `kit tofu`.
package dnscmd

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/Radiant-Garden/iac-kit/internal/catalog"
	"github.com/Radiant-Garden/iac-kit/internal/cli"
	"github.com/Radiant-Garden/iac-kit/internal/records"
	"github.com/Radiant-Garden/iac-kit/internal/rule"
)

const help = `dns – check the DNS records of a repository and look things up in them.

What it shows is the one list of every record: what the catalog derives and
what the records file states. No providers, no state, no secrets. ` + "`audit`" + ` compares
that list with what a zone really holds.

  kit dns [-c catalog.yml] [-f dns/records.yml] [--addresses file.json] [--json] <command> [argument...]

Commands:
  init <listing...>   print a first records file from listings of the zones:
                      every record as its zone holds it, so audit reports no
                      difference; needs only the catalog, no records file
  check               validate; prints a summary or every broken rule
  zones               the zones, public and internal
  list [zone]         every record: zone, name, type, value, where it is stated
  show <name>         everything about one name (short or full), across zones
  audit <listing...>  compare with listings of the real zones (JSON, see the
                      dns module's README; kit dns listing makes one)
  lint                what the rules allow and is still likely a mistake: a
                      weak SPF, mail without DMARC, a private address in a
                      public zone, a name pointed at that has no record;
                      and hints, such as web names without a CAA record
  probe [--connect]   ask the network whether what the file points at
                      outside itself is still there; --connect also connects
                      to it: a certificate that is not the name's is a
                      finding, no answer on 443 and 80 a hint
  takeover --state <file|-> [--call <zone>=<name>]... [listing...]
                      the moved blocks and the import list for taking zones
                      over with dns-hetzner; the state is ` + "`tofu show -json`" + `
  listing hetzner [--token-env VAR] <zone>... [--token-env VAR2 <zone>...]
                      what public zones at Hetzner really hold, as a listing
                      for audit; the token comes from HCLOUD_TOKEN or the
                      variable --token-env names, never from an argument
  listing powerdns --url <api> [--key-env VAR] [--default-ttl N] <zone>...
                      what internal zones on a PowerDNS server really hold,
                      as a listing for audit; the key comes from PDNS_API_KEY
                      or the variable --key-env names
  json [jq filter]    the whole list as JSON; a filter needs jq, e.g. json '.records | keys'

--addresses gives the addresses the records file marks ` + "`tofu`" + `, as JSON
({"web": {"a": ["203.0.113.5"]}}): a root's own output. Without it those
records say what they point to, and audit compares their name and type only.
--json prints the answer as JSON instead of text (for scripts and AI agents).
Exit status: 0 fine (lint's warnings included), 1 a rule is broken, a name
is unknown, or audit or probe found something, 2 wrong use or the files
cannot be evaluated.
`

var commands = []string{"init", "check", "zones", "list", "show", "audit", "lint", "probe", "takeover", "json", "listing"}

type run struct {
	o        *cli.Options
	catalog  string
	file     string
	m        *records.Model
	cat      *catalog.Model
	listings []string
}

// Main is `kit dns`.
func Main(args []string) error {
	o, err := cli.ParseOptions("dns", args, map[string]bool{"-c": true, "--catalog": true, "-f": true, "--file": true, "--addresses": true}, help)
	if err != nil {
		return err
	}
	if o.Cmd == "listing" {
		return listing(o)
	}
	r := &run{o: o, catalog: "catalog.yml", file: "dns/records.yml"}
	for _, k := range []string{"-c", "--catalog"} {
		if v, ok := o.Extra[k]; ok {
			r.catalog = v
		}
	}
	for _, k := range []string{"-f", "--file"} {
		if v, ok := o.Extra[k]; ok {
			r.file = v
		}
	}
	if !isFile(r.catalog) {
		return cli.Fail(2, "dns: %s not found (use -c)", r.catalog)
	}
	r.catalog = cli.AbsFile(r.catalog)
	if o.Cmd == "init" {
		return r.init()
	}
	if !isFile(r.file) {
		return cli.Fail(2, "dns: %s not found (use -f)", r.file)
	}
	r.file = cli.AbsFile(r.file)
	var addrs map[string]records.RootAddress
	if a, ok := o.Extra["--addresses"]; ok {
		if !isFile(a) {
			return cli.Fail(2, "dns: %s not found", a)
		}
		data, _ := os.ReadFile(a)
		if err := json.Unmarshal(data, &addrs); err != nil || addrs == nil {
			return cli.Fail(2, "dns: %s is not a JSON object of addresses", a)
		}
	}
	if err := r.load(addrs); err != nil {
		return err
	}
	if !slices.Contains(commands, o.Cmd) {
		fmt.Fprint(os.Stderr, help)
		return cli.Fail(2, "dns: unknown command %s", o.Cmd)
	}
	switch o.Cmd {
	case "check":
		return r.check()
	case "zones":
		return r.zones()
	case "list":
		return r.list()
	case "show":
		return r.show()
	case "audit":
		return r.audit()
	case "lint":
		return r.lint()
	case "probe":
		return r.probe(defaultNetwork{})
	case "takeover":
		return r.takeover()
	case "json":
		if o.Arg == "" || o.Arg == "." {
			cli.PrintJSON(r.m)
			return nil
		}
		return cli.JQFilter(r.m, o.Arg)
	}
	return nil
}

func isFile(f string) bool {
	st, err := os.Stat(f)
	return err == nil && !st.IsDir()
}

// load checks the catalog and the records file. A broken rule in either ends
// the command with every broken rule; a file that cannot be read is wrong use.
func (r *run) load(addrs map[string]records.RootAddress) error {
	cres := catalog.Load(r.catalog)
	if unreadable(cres.Findings) {
		return cannotEvaluate(cres.Findings)
	}
	if !cres.OK() {
		return broken(r.file, nil, cres.Findings)
	}
	r.cat = cres.Model
	res := records.Load(r.file, r.cat, addrs)
	if unreadable(res.Findings) {
		return cannotEvaluate(res.Findings)
	}
	if !res.OK() {
		return broken(r.file, res.Findings, nil)
	}
	r.m = res.Model
	return nil
}

func unreadable(s *rule.Set) bool {
	for _, f := range s.Findings {
		if f.Rule == "read" {
			return true
		}
	}
	return false
}

func cannotEvaluate(s *rule.Set) error {
	var b strings.Builder
	b.WriteString("dns: the files cannot be evaluated:")
	for _, f := range s.Findings {
		b.WriteString("\n  " + f.String())
	}
	return &cli.ExitError{Code: 2, Msg: b.String()}
}

func broken(file string, dns, cat *rule.Set) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: these rules are broken:", file)
	if dns != nil {
		for _, f := range dns.Findings {
			b.WriteString("\n  - " + strings.TrimPrefix(f.String(), dns.Prefix))
		}
	}
	if cat != nil {
		for _, f := range cat.Findings {
			b.WriteString("\n  - catalog: " + strings.TrimPrefix(f.String(), cat.Prefix))
		}
	}
	return &cli.ExitError{Code: 1, Msg: b.String()}
}

func (r *run) needArg() error {
	if r.o.Arg == "" {
		return cli.Fail(2, "dns %s: needs an argument", r.o.Cmd)
	}
	return nil
}

func (r *run) notFound(what string) error {
	return cli.Fail(1, "dns %s: no %s %q in %s or %s", r.o.Cmd, what, r.o.Arg, r.file, r.catalog)
}

// table prints like `column -t -s $'\t'`, which drops empty cells.
func table(header string, rows [][]string) {
	var out [][]string
	for _, row := range rows {
		var kept []string
		for _, c := range row {
			if c != "" {
				kept = append(kept, c)
			}
		}
		out = append(out, kept)
	}
	cli.Table(strings.Split(header, "\t"), out)
}

// shown is how a record's value reads: the values, or what it points to
// where the value is not known here.
func shown(rec records.Record) string {
	switch {
	case rec.Values != nil:
		return strings.Join(*rec.Values, " | ")
	case rec.To != nil:
		return "→ address " + *rec.To + " (from Tofu)"
	}
	return "→ " + rec.Detail
}

func (r *run) sortedRecords() []records.Record {
	var out []records.Record
	for _, k := range cli.Sorted(r.m.Records) {
		out = append(out, r.m.Records[k])
	}
	return out
}

func num(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

func (r *run) check() error {
	m := r.m
	var cat, file, mail int
	for _, rec := range m.Records {
		switch {
		case rec.Source == "catalog":
			cat++
		case rec.Source == "mail":
			mail++
		}
		if strings.Contains(rec.Source, "records") {
			file++
		}
	}
	zones := len(m.Zones.Public) + len(m.Zones.Internal)
	if r.o.JSON {
		cli.PrintJSON(map[string]any{"valid": true, "zones": zones, "records": len(m.Records), "catalog": cat, "file": file, "mail": mail})
		return nil
	}
	fmt.Fprintf(cli.Stdout, "ok: %d zones, %d records (%d from the catalog, %d from the file, %d from mail: none)\n", zones, len(m.Records), cat, file, mail)
	return nil
}

func (r *run) zones() error {
	if r.o.JSON {
		cli.PrintJSON(r.m.Zones)
		return nil
	}
	count := func(h, z string) string {
		n := 0
		for _, rec := range r.m.Records {
			if rec.Horizon == h && rec.Zone == z {
				n++
			}
		}
		return strconv.Itoa(n)
	}
	var rows [][]string
	for _, z := range cli.Sorted(r.m.Zones.Public) {
		note := ""
		if m := r.m.Zones.Public[z].Mail; m != nil {
			note = "mail: " + *m
		}
		rows = append(rows, []string{z, "public", count("public", z), note})
	}
	for _, z := range cli.Sorted(r.m.Zones.Internal) {
		rows = append(rows, []string{z, "internal", count("internal", z), "written by " + cli.Deref(r.m.Zones.Internal[z].Provider, "null")})
	}
	table("ZONE\tWHERE\tRECORDS\tNOTE", rows)
	return nil
}

func (r *run) list() error {
	a := r.o.Arg
	var sel []records.Record
	for _, rec := range r.sortedRecords() {
		if a == "" || rec.Zone == a {
			sel = append(sel, rec)
		}
	}
	if a != "" && len(sel) == 0 {
		return r.notFound("zone")
	}
	if r.o.JSON {
		cli.PrintJSON(cli.NonNil(sel))
		return nil
	}
	var rows [][]string
	for _, rec := range sel {
		rows = append(rows, []string{rec.Zone, rec.Horizon, rec.Name, rec.TypeText(), shown(rec), rec.Source, cli.Deref(rec.Note, "-")})
	}
	table("ZONE\tWHERE\tNAME\tTYPE\tVALUE\tSTATED IN\tNOTE", rows)
	return nil
}

func (r *run) show() error {
	if err := r.needArg(); err != nil {
		return err
	}
	a := r.o.Arg
	var sel []records.Record
	for _, rec := range r.sortedRecords() {
		if rec.FQDN == a || rec.Name == a {
			sel = append(sel, rec)
		}
	}
	if len(sel) == 0 {
		return r.notFound("name")
	}
	if r.o.JSON {
		cli.PrintJSON(sel)
		return nil
	}
	byFQDN := map[string][]records.Record{}
	for _, rec := range sel {
		byFQDN[rec.FQDN] = append(byFQDN[rec.FQDN], rec)
	}
	for _, f := range cli.Sorted(byFQDN) {
		fmt.Fprintln(cli.Stdout, f)
		var notes []string
		for _, rec := range byFQDN[f] {
			line := fmt.Sprintf("  %s  %s  %s", rec.Horizon, rec.TypeText(), shown(rec))
			if rec.TTL != nil {
				line += "  (ttl " + num(*rec.TTL) + ")"
			}
			line += "  [" + rec.Source
			if rec.Detail != "" {
				line += ": " + rec.Detail
			}
			line += "]"
			if rec.Protect {
				line += "  protected"
			}
			fmt.Fprintln(cli.Stdout, line)
			if rec.Note != nil && !slices.Contains(notes, *rec.Note) {
				notes = append(notes, *rec.Note)
			}
		}
		slices.Sort(notes)
		for _, n := range notes {
			fmt.Fprintln(cli.Stdout, "  note: "+n)
		}
	}
	return nil
}

// readListings reads and merges listings ({"public": {"<zone>": [...]}}), as
// jq's `*` did: a later file's zone replaces an earlier one's.
func readListings(cmd string, files []string, validate bool) (*value, error) {
	out := &value{kind: 'o'}
	for _, l := range files {
		if !isFile(l) {
			return nil, cli.Fail(2, "dns %s: %s not found", cmd, l)
		}
		data, _ := os.ReadFile(l)
		v, err := parseJSON(data)
		if validate && (err != nil || !isListing(v)) {
			return nil, cli.Fail(2, "dns %s: %s is not a listing: {\"public\": {\"<zone>\": [{\"name\", \"type\", \"ttl\", \"values\"}]}}", cmd, l)
		}
		if err != nil {
			return nil, cli.Fail(2, "dns %s: %s is not JSON", cmd, l)
		}
		out = merge(out, v)
	}
	return out, nil
}

func isListing(v *value) bool {
	if v.kind != 'o' {
		return false
	}
	for i, k := range v.keys {
		h := v.vals[i]
		if (k != "public" && k != "internal") || h.kind != 'o' {
			return false
		}
		for _, z := range h.vals {
			if z.kind != 'a' {
				return false
			}
		}
	}
	return true
}

// A listed record set.
type listed struct {
	name, typ string
	ttl       *value
	values    []string
	hasValues bool
}

func listedSets(v *value) []listed {
	var out []listed
	if v == nil {
		return nil
	}
	for _, s := range v.arr {
		l := listed{name: s.get("name").textOr(), typ: s.get("type").textOr(), ttl: s.get("ttl")}
		if vs := s.get("values"); vs != nil && vs.kind == 'a' {
			l.hasValues = true
			for _, x := range vs.arr {
				l.values = append(l.values, x.text())
			}
		}
		out = append(out, l)
	}
	return out
}

func (v *value) textOr() string {
	if v == nil {
		return "null"
	}
	return v.text()
}
