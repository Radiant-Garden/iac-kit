package secretscmd

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Radiant-Garden/iac-kit/internal/cli"
	"github.com/Radiant-Garden/iac-kit/internal/compare"
	"github.com/Radiant-Garden/iac-kit/internal/secrets"
)

func gitCmd(dir string, args ...string) *exec.Cmd {
	cmd := exec.Command("git", append([]string{"-c", "submodule.recurse=false"}, args...)...)
	cmd.Dir = dir
	return cmd
}

type query struct {
	m        *secrets.Model
	json     bool
	arg      string
	today    string
	file     string
	root     string
	register string
	store    *secrets.ReadResult
}

func (q *query) notFound(cmd, what string) error {
	return &cli.ExitError{Code: 1, Msg: fmt.Sprintf("secrets %s: no %s %q in %s", cmd, what, q.arg, q.file)}
}

func (q *query) check() error {
	m := q.m
	// A key that nothing outside the SOPS files and the register mentions is
	// probably left over. A hint, not a rule: a search can't prove use.
	unused := []string{}
	if q.store.InGit {
		unused = secrets.Unused(q.root, q.register, m.Files)
	}
	elsewhere, keys := 0, 0
	for _, c := range m.Credentials {
		if len(c.Keys) == 0 {
			elsewhere++
		}
	}
	for _, f := range m.Files {
		keys += len(f.Keys)
	}
	if q.json {
		cli.PrintJSON(map[string]any{"valid": true, "credentials": len(m.Credentials) - elsewhere, "elsewhere": elsewhere,
			"keys": keys, "files": len(m.Files), "issuers": len(m.Issuers), "unused": unused})
		return nil
	}
	out := fmt.Sprintf("ok: %d credentials, %d keys in %d SOPS files, %d issuers", len(m.Credentials)-elsewhere, keys, len(m.Files), len(m.Issuers))
	if elsewhere > 0 {
		out += fmt.Sprintf(", %d kept elsewhere", elsewhere)
	}
	fmt.Fprintln(cli.Stdout, out)
	if len(unused) > 0 {
		fmt.Fprintln(Stderr, "note: nothing outside the SOPS files and the register mentions: "+strings.Join(unused, ", "))
	}
	return nil
}

func (q *query) files() error {
	if q.json {
		cli.PrintJSON(q.m.Files)
		return nil
	}
	var rows [][]string
	for _, p := range cli.Sorted(q.m.Files) {
		f := q.m.Files[p]
		rows = append(rows, row(s(p), s(f.Format), s(fmt.Sprint(len(f.Recipients))), s(strings.Join(f.Keys, ", "))))
	}
	cli.Table([]string{"FILE", "FORMAT", "RECIPIENTS", "KEYS"}, rows)
	return nil
}

// before orders as jq's sort_by did: null first, then false, true, numbers,
// texts.
type sortKey []any

func rank(v any) int {
	switch v.(type) {
	case nil:
		return 0
	case bool:
		return 1
	case int:
		return 2
	}
	return 3
}

func compareKeys(a, b sortKey) int {
	for i := range a {
		x, y := a[i], b[i]
		if c := cmp.Compare(rank(x), rank(y)); c != 0 {
			return c
		}
		switch xv := x.(type) {
		case bool:
			yv := y.(bool)
			if xv != yv {
				if !xv {
					return -1
				}
				return 1
			}
		case int:
			if c := cmp.Compare(xv, y.(int)); c != 0 {
				return c
			}
		case string:
			if c := strings.Compare(xv, y.(string)); c != 0 {
				return c
			}
		}
	}
	return 0
}

func opt(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

func (q *query) list() error {
	if q.json {
		cli.PrintJSON(q.m.Credentials)
		return nil
	}
	names := cli.Sorted(q.m.Credentials)
	key := func(n string) sortKey {
		c := q.m.Credentials[n]
		return sortKey{c.Expires != nil && *c.Expires == "never", days(c.Expires, q.today) != nil, opt(c.Expires), n}
	}
	slices.SortStableFunc(names, func(a, b string) int { return compareKeys(key(a), key(b)) })
	var rows [][]string
	for _, n := range names {
		c := q.m.Credentials[n]
		exp := expiry(c.Expires, q.today)
		if c.Automatic {
			exp += ", renews itself"
		}
		rows = append(rows, row(s(n), s(c.Issuer), c.Account, s(who(c)), s(exp), c.Changed))
	}
	cli.Table([]string{"CREDENTIAL", "ISSUER", "ACCOUNT", "KIND", "EXPIRES", "UNCHANGED SINCE"}, rows)
	return nil
}

func updates(c secrets.Credential) []string {
	out := []string{}
	for _, st := range c.Stored {
		if st.Update != nil && !slices.Contains(out, *st.Update) {
			out = append(out, *st.Update)
		}
	}
	slices.Sort(out)
	return out
}

func (q *query) show() error {
	name := ""
	if _, ok := q.m.Credentials[q.arg]; ok {
		name = q.arg
	} else {
		for _, n := range cli.Sorted(q.m.Credentials) {
			if slices.Contains(q.m.Credentials[n].Keys, q.arg) {
				name = n
				break
			}
		}
	}
	if name == "" {
		return q.notFound("show", "credential or key")
	}
	c := q.m.Credentials[name]
	if q.json {
		out := cli.Plain(c).(map[string]any)
		out["credential"] = name
		cli.PrintJSON(out)
		return nil
	}
	w := cli.Stdout
	fmt.Fprintf(w, "credential %s\n", name)
	iss := "  issuer:   " + c.Issuer
	if c.URL != nil {
		iss += " (" + *c.URL + ")"
	}
	fmt.Fprintln(w, iss)
	if c.Account != nil {
		fmt.Fprintf(w, "  account:  %s, %s\n", *c.Account, who(c))
	}
	if c.Label != nil {
		fmt.Fprintf(w, "  label:    %s\n", *c.Label)
	}
	if c.Scope != nil {
		fmt.Fprintf(w, "  scope:    %s\n", *c.Scope)
	}
	exp := "  expires:  " + expiry(c.Expires, q.today)
	if c.Automatic {
		exp += ", renews itself"
	}
	fmt.Fprintln(w, exp)
	if c.Checked != nil {
		fmt.Fprintf(w, "  checked:  %s\n", *c.Checked)
	}
	if len(c.Stored) > 0 {
		fmt.Fprintln(w, "  stored:")
	}
	for _, st := range c.Stored {
		l := "    " + st.Key + " in " + st.Location
		if st.Changed != nil {
			l += ", unchanged since " + *st.Changed
		}
		fmt.Fprintln(w, l)
	}
	if c.Renew != nil {
		fmt.Fprintf(w, "  renew:    %s\n", *c.Renew)
	}
	for _, u := range updates(c) {
		fmt.Fprintf(w, "  then:     %s\n", u)
	}
	return nil
}

// expiryRow is a credential that expires: what due and ics work on.
type expiryRow struct {
	Name      string   `json:"name"`
	Expires   *string  `json:"expires"`
	Issuer    string   `json:"issuer"`
	Account   *string  `json:"account"`
	Label     *string  `json:"label"`
	Renew     *string  `json:"renew"`
	URL       *string  `json:"url"`
	Automatic bool     `json:"automatic"`
	Update    []string `json:"update"`
	Days      *int     `json:"days"`
}

func (q *query) expiries() []expiryRow {
	var out []expiryRow
	for _, n := range cli.Sorted(q.m.Credentials) {
		c := q.m.Credentials[n]
		if c.Expires != nil && *c.Expires == "never" {
			continue
		}
		out = append(out, expiryRow{Name: n, Expires: c.Expires, Issuer: c.Issuer, Account: c.Account, Label: c.Label,
			Renew: c.Renew, URL: c.URL, Automatic: c.Automatic, Update: updates(c), Days: days(c.Expires, q.today)})
	}
	key := func(r expiryRow) sortKey { return sortKey{r.Days != nil, opt(r.Expires), r.Name} }
	slices.SortStableFunc(out, func(a, b expiryRow) int { return compareKeys(key(a), key(b)) })
	return out
}

func (q *query) days() int {
	var n int
	fmt.Sscan(q.arg, &n)
	return n
}

func (q *query) due() error {
	// What somebody has to do: a credential that renews itself is none until
	// it is overdue, which says its renewal did not run.
	sel := []expiryRow{}
	for _, r := range q.expiries() {
		if r.Days == nil || (r.Automatic && *r.Days < 0) || (!r.Automatic && *r.Days <= q.days()) {
			sel = append(sel, r)
		}
	}
	if q.json {
		cli.PrintJSON(sel)
	} else if len(sel) == 0 {
		fmt.Fprintf(cli.Stdout, "nothing to renew within %s days, and every expiry is stated\n", q.arg)
	} else {
		var rows [][]string
		for _, r := range sel {
			exp, when := "unknown", "not stated"
			if r.Days != nil {
				exp = *r.Expires
				switch {
				case *r.Days < 0:
					when = fmt.Sprintf("expired %d days ago", -*r.Days)
					if r.Automatic {
						when += ", its renewal did not run"
					}
				default:
					when = fmt.Sprintf("in %d days", *r.Days)
				}
			}
			rows = append(rows, row(s(r.Name), s(exp), s(when), s(r.Issuer), r.Renew))
		}
		cli.Table([]string{"CREDENTIAL", "EXPIRES", "WHEN", "ISSUER", "RENEW"}, rows)
	}
	if len(sel) > 0 {
		return &cli.ExitError{Code: 1}
	}
	return nil
}

func (q *query) person() error {
	if !slices.Contains(q.m.People, q.arg) {
		return q.notFound("person", "person")
	}
	sel := map[string]secrets.Credential{}
	for n, c := range q.m.Credentials {
		if c.Person != nil && *c.Person == q.arg {
			sel[n] = c
		}
	}
	if q.json {
		cli.PrintJSON(sel)
		return nil
	}
	if len(sel) == 0 {
		fmt.Fprintf(cli.Stdout, "nothing hangs on the accounts of %s\n", q.arg)
		return nil
	}
	var rows [][]string
	for _, n := range cli.Sorted(sel) {
		c := sel[n]
		var locs []string
		for _, st := range c.Stored {
			if !slices.Contains(locs, st.Location) {
				locs = append(locs, st.Location)
			}
		}
		slices.Sort(locs)
		rows = append(rows, row(s(n), s(c.Issuer), c.Account, c.Label, s(strings.Join(locs, ", "))))
	}
	cli.Table([]string{"CREDENTIAL", "ISSUER", "ACCOUNT", "LABEL", "STORED IN"}, rows)
	return nil
}

// uri percent-encodes all but the unreserved characters, as jq's @uri did.
func uri(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

var icsEscape = strings.NewReplacer(`\`, `\\`, ";", `\;`, ",", `\,`, "\r\n", `\n`, "\r", `\n`, "\n", `\n`)

// fold cuts a line at 75 octets (RFC 5545), never inside a character.
func fold(line string) []string {
	var lines []string
	cur, octets := "", 0
	for _, r := range line {
		n := utf8.RuneLen(r)
		if octets+n > 75 {
			lines = append(lines, cur)
			cur, octets = " "+string(r), 1+n
		} else {
			cur += string(r)
			octets += n
		}
	}
	return append(lines, cur)
}

func (q *query) ics() error {
	var unstated []string
	for _, r := range q.expiries() {
		if r.Days == nil {
			unstated = append(unstated, r.Name)
		}
	}
	if len(unstated) > 0 {
		warn("no event for a credential without a stated expiry: %s", strings.Join(unstated, ", "))
	}
	// One all-day event per expiry that somebody has to act on: like due, one
	// that renews itself only once it is overdue. The UID is the directory's
	// name and the credential's (percent-encoded, so two names never share
	// one), so importing the file again moves an event instead of adding one.
	repo := filepath.Base(q.root)
	lines := []string{"BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//iac-kit//secrets//EN"}
	for _, r := range q.expiries() {
		if r.Days == nil || (r.Automatic && *r.Days >= 0) {
			continue
		}
		var desc []string
		iss := "Issuer: " + r.Issuer
		if r.Account != nil {
			iss += ", account " + *r.Account
		}
		if r.Label != nil {
			iss += ", label " + *r.Label
		}
		desc = append(desc, iss)
		if r.URL != nil {
			desc = append(desc, *r.URL)
		}
		if r.Renew != nil {
			desc = append(desc, "Renew: "+*r.Renew)
		}
		for _, u := range r.Update {
			desc = append(desc, "Then: "+u)
		}
		lines = append(lines,
			"BEGIN:VEVENT",
			"UID:secrets-"+uri(repo)+"-"+uri(r.Name),
			"DTSTAMP:"+strings.ReplaceAll(q.today, "-", "")+"T000000Z",
			"DTSTART;VALUE=DATE:"+strings.ReplaceAll(*r.Expires, "-", ""),
			"SUMMARY:"+icsEscape.Replace(r.Name+" expires ("+repo+")"),
			"DESCRIPTION:"+icsEscape.Replace(strings.Join(desc, "\n")),
			"BEGIN:VALARM", "ACTION:DISPLAY", "DESCRIPTION:"+icsEscape.Replace(r.Name+" expires in "+q.arg+" days"), "TRIGGER:-P"+q.arg+"D", "END:VALARM",
			"END:VEVENT")
	}
	lines = append(lines, "END:VCALENDAR")
	var b strings.Builder
	for _, l := range lines {
		for _, f := range fold(l) {
			b.WriteString(f + "\r\n")
		}
	}
	fmt.Fprint(cli.Stdout, b.String())
	return nil
}

// auditRow is one line of `audit`.
type auditRow struct {
	Issuer      string         `json:"issuer"`
	Account     *string        `json:"account"`
	Label       *string        `json:"label"`
	State       string         `json:"state"`
	Credential  *string        `json:"credential"`
	Scope       *string        `json:"scope"`
	Expires     *string        `json:"expires"`
	Here        *string        `json:"here"`
	Credentials []string       `json:"credentials,omitempty"`
	Checked     *string        `json:"checked,omitempty"`
	manual      bool           // credentials and checked are shown, also when null
	Listed      map[string]any `json:"listed"`
}

type listed struct {
	account, label, expires *string
	raw                     map[string]any
}

func (q *query) audit(files []string) error {
	bad := func(f string) error {
		return die("audit: %s must be one JSON object { \"<issuer>\": [ { \"account\": ..., \"label\": ..., \"expires\": ... } ] } with texts or null (see --help)", f)
	}
	// Several files may list the same issuer: their lists are joined.
	listings := map[string][]listed{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil || !oneObject(data) {
			return bad(f)
		}
		var doc map[string]any
		_ = json.Unmarshal(data, &doc)
		for _, issuer := range cli.Sorted(doc) {
			list, ok := doc[issuer].([]any)
			if !ok {
				return bad(f)
			}
			if listings[issuer] == nil {
				listings[issuer] = []listed{}
			}
			for _, e := range list {
				obj, ok := e.(map[string]any)
				if !ok {
					return bad(f)
				}
				var l listed
				l.raw = obj
				for k, dst := range map[string]**string{"account": &l.account, "label": &l.label, "expires": &l.expires} {
					switch v := obj[k].(type) {
					case nil:
					case string:
						if v != "" {
							*dst = s(v)
						}
					default:
						return bad(f)
					}
					// As listed, with "" for "not stated" made null.
					obj[k] = opt(*dst)
				}
				listings[issuer] = append(listings[issuer], l)
			}
		}
	}
	var strangers []string
	for _, i := range cli.Sorted(listings) {
		if _, ok := q.m.Issuers[i]; !ok {
			strangers = append(strangers, i)
		}
	}
	if len(strangers) > 0 {
		return die("audit: the register declares no issuer %s", strings.Join(strangers, ", "))
	}

	date := func(v *string) *string {
		if v == nil || *v == "" {
			return nil
		}
		if *v == "never" || len(*v) <= 10 {
			return v
		}
		return s((*v)[:10])
	}
	// A credential is found at its issuer by account and label, its key here;
	// without both it can't be found.
	byName := func(account, label *string) (string, bool) {
		if account == nil || label == nil {
			return "", false
		}
		return *account + "\x00" + *label, true
	}
	type here struct {
		name string
		c    secrets.Credential
	}
	// Expiries may differ by a day (time zones).
	expiries := func(h here, t listed) (compare.State, string) {
		if there := date(t.expires); there != nil && !compare.SameExpiry(there, h.c.Expires, 1) {
			return compare.Different, "expiry"
		}
		return compare.Same, ""
	}

	// One row per credential at a listed issuer, there or here; one row per
	// issuer that has accounts and no listing.
	var rows []auditRow
	for _, i := range cli.Sorted(q.m.Issuers) {
		var hs []here
		for _, n := range cli.Sorted(q.m.Credentials) {
			if c := q.m.Credentials[n]; c.Issuer == i {
				hs = append(hs, here{n, c})
			}
		}
		accounts := cli.Sorted(q.m.Issuers[i].Accounts)
		for _, h := range hs {
			if h.c.Account != nil && !slices.Contains(accounts, *h.c.Account) {
				accounts = append(accounts, *h.c.Account)
			}
		}
		slices.Sort(accounts)
		list, ok := listings[i]
		if !ok {
			if len(accounts) == 0 {
				continue
			}
			r := auditRow{Issuer: i, State: "manual", manual: true, Credentials: []string{}}
			for _, h := range hs {
				r.Credentials = append(r.Credentials, h.name)
				if h.c.Checked != nil && (r.Checked == nil || *h.c.Checked < *r.Checked) {
					r.Checked = h.c.Checked
				}
			}
			rows = append(rows, r)
			continue
		}
		// The register's credentials against the listing's, by account and
		// label; of two with the same key, the first counts.
		declared := map[string]here{}
		for _, h := range hs {
			if k, ok := byName(h.c.Account, h.c.Label); ok {
				if _, dup := declared[k]; !dup {
					declared[k] = h
				}
			}
		}
		observed := map[string]listed{}
		for _, t := range list {
			if k, ok := byName(t.account, t.label); ok {
				if _, dup := observed[k]; !dup {
					observed[k] = t
				}
			}
		}
		byKey := compare.ByKey(compare.Sets(declared, observed, expiries))

		// The listing in its order: an account the issuer has here, a key
		// seen before, a credential not known here, an expiry that differs.
		seen := map[string]bool{}
		for _, t := range list {
			k, named := byName(t.account, t.label)
			e := byKey[k]
			var c *here
			if named && e.State != compare.OnlyObserved {
				c = &e.Declared
			}
			twice := named && seen[k]
			if named {
				seen[k] = true
			}
			r := auditRow{Issuer: i, Account: t.account, Label: t.label, Expires: date(t.expires), Listed: t.raw}
			switch {
			case t.account == nil || !slices.Contains(accounts, *t.account):
				r.State = "other"
			case twice:
				r.State = "twice"
			case c == nil:
				r.State = "unknown"
			case e.State == compare.Different:
				r.State = "differs"
			default:
				r.State = "ok"
			}
			if c != nil {
				r.Credential, r.Scope, r.Here = s(c.name), c.c.Scope, c.c.Expires
			}
			rows = append(rows, r)
		}
		// Then the register's: not at the issuer, or not comparable.
		for _, h := range hs {
			k, named := byName(h.c.Account, h.c.Label)
			if named && byKey[k].State != compare.OnlyDeclared {
				continue
			}
			state := "not compared"
			if named {
				state = "missing"
			}
			rows = append(rows, auditRow{Issuer: i, Account: h.c.Account, Label: h.c.Label, State: state, Credential: s(h.name), Scope: h.c.Scope, Here: h.c.Expires})
		}
	}
	key := func(r auditRow) sortKey {
		return sortKey{r.Issuer, r.State == "manual", cli.Deref(r.Account, ""), cli.Deref(r.Label, "")}
	}
	slices.SortStableFunc(rows, func(a, b auditRow) int { return compareKeys(key(a), key(b)) })

	failing := 0
	for _, r := range rows {
		switch r.State {
		case "unknown", "missing", "differs", "twice":
			failing++
		}
	}
	if q.json {
		out := make([]any, 0, len(rows))
		for _, r := range rows {
			m := cli.Plain(r).(map[string]any)
			if r.manual {
				m["credentials"] = r.Credentials
				m["checked"] = r.Checked
			}
			out = append(out, m)
		}
		cli.PrintJSON(out)
	} else {
		var table [][]string
		for _, r := range rows {
			cred := r.Credential
			if r.State == "manual" {
				cred = s(fmt.Sprintf("%d credentials", len(r.Credentials)))
			}
			var state string
			switch r.State {
			case "ok":
				state = "ok"
			case "unknown":
				state = "not known here"
			case "missing":
				state = "not at the issuer"
			case "other":
				state = "other account"
			case "twice":
				state = "twice at the issuer"
			case "differs":
				state = "expiry differs, here " + cli.Deref(r.Here, "null")
			case "not compared":
				state = "not compared (no account or label)"
			case "manual":
				state = "no listing, compare by hand"
				if r.Checked != nil {
					state += ", last checked " + *r.Checked
				}
			}
			table = append(table, row(s(r.Issuer), r.Account, r.Label, r.Expires, cred, s(state), r.Scope))
		}
		cli.Table([]string{"ISSUER", "ACCOUNT", "LABEL", "EXPIRES THERE", "CREDENTIAL", "STATE", "SCOPE"}, table)
	}
	if failing > 0 {
		return &cli.ExitError{Code: 1}
	}
	return nil
}
