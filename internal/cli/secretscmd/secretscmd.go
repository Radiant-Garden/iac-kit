// Package secretscmd is `kit secrets`: check a register of credentials
// against the SOPS files, and look things up in it.
package secretscmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Radiant-Garden/iac-kit/internal/cli"
	"github.com/Radiant-Garden/iac-kit/internal/rule"
	"github.com/Radiant-Garden/iac-kit/internal/secrets"
	"github.com/Radiant-Garden/iac-kit/internal/source"
)

// Stderr gets warnings and notes; tests replace it.
var Stderr io.Writer = os.Stderr

const help = `secrets – check a register of credentials against the SOPS files, and look
things up in it.

The register (secrets/register.yml) says for every credential who issued it,
on which account, what it is called there, what it may do and when it
expires. Where a key is stored and when its value last changed are read
from the SOPS files and their git history. Nothing is decrypted: SOPS
leaves key names and recipients in plain text, so no key is needed, and
this runs in CI. No providers, no state.

  kit secrets [-f secrets/register.yml] [--root dir] [--also file] [--json] <command> [argument...]

Options go before the command.

Commands:
  check               every rule: the register, the SOPS files, and that each
                      key has exactly one credential and the other way round
  files               the SOPS files with their keys and recipients
  list                credentials by expiry: issuer, account, kind, expiry,
                      and since when the value is unchanged (the commit that
                      last changed the encrypted value; for a value moved
                      into SOPS, the day it was moved)
  show <name|key>     one credential: where it is stored and how to renew it
  due [days]          what somebody has to renew within <days> (default 30),
                      and what has no expiry stated; fails if there is any.
                      A credential that renews itself is left out until it
                      is overdue.
  person <name>       what hangs on a person's own accounts
  ics [days]          a calendar file: one event per expiry that somebody
                      has to act on, reminder <days> before (default 30);
                      like due, without one that renews itself until it is
                      overdue
  audit [listing...]  compare with what the issuers themselves list: a
                      credential there that is not known here, one here that
                      is not there, an expiry that differs; fails on any.
                      An issuer without a listing is to be compared by hand.
  json [jq filter]    the whole model as JSON, e.g. json '.credentials | keys'
                      (a filter needs jq; one that fails ends with jq's own
                      exit status)

--root   the directory of .sops.yaml (default: the nearest one above the
         register, inside its git repository)
--also   a JSON file of credentials that are not in the register because
         OpenTofu makes and rotates them; ` + "`tofu output -json <name>`" + ` of an
         output in this shape:
           { "<name>": { "issuer": "...", "expires": "<date, timestamp or never>",
                         "account": "...", "label": "...", "scope": "...",
                         "location": "tofu state", "renew": "...", "automatic": true } }
         issuer and expires are required. ` + "`automatic`" + ` says it renews itself.
         Every command includes them.
--json   prints the answer as JSON instead of text (for scripts and AI
         agents). Not for ics; a failing check lists the rules as text.

A listing is a JSON file of what an issuer says exists, by issuer:
  { "<issuer>": [ { "account": "...", "label": "...", "expires": "<date, timestamp, never or null>" } ] }
null is "not stated" and is not compared. Other fields (created, last_used)
are kept and shown with --json. A credential is found by its account and
label. Every credential on an account the register knows must be known
here, and once; those on other accounts are listed and don't fail. Several
files may list the same issuer. How a listing is fetched is the
repository's business.

Only ` + "`check`" + ` fails on a broken rule. The other commands say that rules are
broken and answer with what the register does say, because a register is
incomplete for a while and ` + "`show`" + ` and ` + "`due`" + ` are needed all the same.

Exit status: 0; 1 when check, due or audit find something, or a name is not
known; 2 for wrong usage and when nothing can be evaluated.

One .sops.yaml, and every file under its directory that is not in a
submodule (a submodule is a repository of its own). A file name with a line
break is refused. Dates of the last change are the author's dates of the
commits (so a rebase keeps them; a squash on a later day does not, and
` + "`checked`" + ` must then be that day or later). Without git, or when git can't
say, there are none: that is said, and ` + "`checked`" + ` is then not compared.

Needs git. SECRETS_TODAY=YYYY-MM-DD overrides today.
`

func die(format string, args ...any) error {
	return &cli.ExitError{Code: 2, Msg: "secrets: " + fmt.Sprintf(format, args...)}
}

func warn(format string, args ...any) {
	fmt.Fprintf(Stderr, "secrets: "+format+"\n", args...)
}

// absolute is a path with its directory made physical, as git gives paths: a
// symbolic link on the way would make "inside the repository" and "under the
// root" false where they are true.
func absolute(p string) string {
	dir, err := filepath.EvalSymlinks(filepath.Dir(p))
	if err != nil {
		dir = filepath.Dir(p)
	}
	if a, err := filepath.Abs(dir); err == nil {
		dir = a
	}
	return filepath.Join(dir, filepath.Base(p))
}

func isFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

var reDigits = regexp.MustCompile(`^[0-9]+$`)

// Main is `kit secrets`.
func Main(args []string) error {
	file, root, also := "secrets/register.yml", "", ""
	asJSON := false
	for len(args) > 0 {
		a := args[0]
		switch {
		case a == "-f" || a == "--file" || a == "--root" || a == "--also":
			if len(args) < 2 || args[1] == "" {
				return die("%s needs a value", a)
			}
			switch a {
			case "--root":
				root = args[1]
			case "--also":
				also = args[1]
			default:
				file = args[1]
			}
			args = args[2:]
			continue
		case a == "--json":
			asJSON = true
			args = args[1:]
			continue
		case a == "-h" || a == "--help":
			fmt.Fprint(cli.Stdout, help)
			return nil
		case strings.HasPrefix(a, "-"):
			return &cli.ExitError{Code: 2, Msg: "secrets: unknown option " + a + "\n" + help}
		}
		break
	}
	if len(args) == 0 {
		return &cli.ExitError{Code: 2, Msg: strings.TrimRight(help, "\n")}
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "check", "files", "list", "show", "due", "person", "ics", "audit", "json":
	default:
		return &cli.ExitError{Code: 2, Msg: "secrets: unknown command " + cmd + "\n" + help}
	}
	if cmd != "json" {
		for _, a := range rest {
			if strings.HasPrefix(a, "--") || (len(a) > 1 && a[0] == '-' && a[1] >= 'a' && a[1] <= 'z') {
				return die("options go before the command: %s", a)
			}
		}
	}
	switch cmd {
	case "check", "files", "list":
		if len(rest) > 0 {
			return die("%s takes no argument", cmd)
		}
	case "audit":
	default:
		if len(rest) > 1 {
			return die("%s takes one argument", cmd)
		}
	}
	if asJSON && cmd == "ics" {
		return die("ics is a calendar file, --json does not apply")
	}
	arg := ""
	if len(rest) > 0 {
		arg = rest[0]
	}
	switch cmd {
	case "show", "person":
		if arg == "" {
			return die("%s needs an argument", cmd)
		}
	case "due", "ics":
		if arg == "" {
			arg = "30"
		}
		if !reDigits.MatchString(arg) {
			return die("%s: %q is not a number of days", cmd, arg)
		}
	}
	today := os.Getenv("SECRETS_TODAY")
	if today == "" {
		today = time.Now().Format("2006-01-02")
	} else if !secrets.ValidDate(today) {
		return die("SECRETS_TODAY must be YYYY-MM-DD, not %q", today)
	}

	// Paths are the caller's, so they are made absolute first.
	if !isFile(file) {
		return die("%s not found (use -f)", file)
	}
	file = absolute(file)
	if also != "" {
		if !isFile(also) {
			return die("%s not found", also)
		}
		also = absolute(also)
	}
	var listings []string
	if cmd == "audit" {
		for _, f := range rest {
			if !isFile(f) {
				return die("audit: %s not found", f)
			}
			listings = append(listings, absolute(f))
		}
	}
	if root == "" {
		// The nearest .sops.yaml above the register, but not above its
		// repository: one further up belongs to something else.
		top := ""
		if out, err := gitTop(filepath.Dir(file)); err == nil {
			top = out
		}
		root = filepath.Dir(file)
		for !isFile(filepath.Join(root, ".sops.yaml")) && root != "/" && root != top {
			root = filepath.Dir(root)
		}
	}
	if !isFile(filepath.Join(root, ".sops.yaml")) {
		return die("no .sops.yaml at or above %s (use --root)", filepath.Dir(file))
	}
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	if r, err := filepath.Abs(root); err == nil {
		root = r
	}
	for _, pth := range []string{root, file} {
		if strings.Contains(pth, "\n") {
			return die("a path with a line break can't be used: %s", pth)
		}
	}
	register := ""
	if strings.HasPrefix(file, root+"/") {
		register = strings.TrimPrefix(file, root+"/")
	}
	shown := file
	if register != "" {
		shown = register
	}

	// ── Read the store ──────────────────────────────────────────────────────
	store, err := secrets.ReadStore(root, register, func(s string) { warn("%s", s) })
	if err != nil {
		if ue, ok := err.(*secrets.UsageError); ok {
			return die("%s", ue.Msg)
		}
		return err
	}
	var alsoNode *source.Node
	if also != "" {
		data, err := os.ReadFile(also)
		if err != nil || !oneObject(data) {
			return die("%s must be one JSON object { \"<name>\": { \"issuer\": ..., \"expires\": ... } } (see --help)", also)
		}
		var problems []source.Problem
		alsoNode, problems = source.ParseYAMLOrJSON(also, data)
		var why []string
		for _, p := range problems {
			if p.Rule != "read.ambiguous" {
				why = append(why, rule.Describe(p))
			}
		}
		if alsoNode == nil || len(why) > 0 {
			return die("%s can't be read: %s", also, strings.Join(why, "; "))
		}
	}

	// ── Evaluate ────────────────────────────────────────────────────────────
	regRoot, problems := source.Read(file)
	config, configProblems := source.Read(filepath.Join(root, ".sops.yaml"))
	if regRoot == nil || config == nil {
		var b strings.Builder
		fmt.Fprintf(&b, "%s can't be evaluated:", shown)
		for _, pr := range problems {
			fmt.Fprintf(&b, "\n  - %s", pr.Text)
		}
		if config == nil {
			fmt.Fprintf(&b, "\n  - .sops.yaml is not valid YAML")
		}
		return &cli.ExitError{Code: 2, Msg: b.String()}
	}
	store.Config = config
	store.ConfigProblems = configProblems
	sopsSet := &rule.Set{Prefix: "Secrets: ", File: shown}
	files, inventory := secrets.Sops(store.Store, sopsSet)
	set := &rule.Set{Prefix: "Secrets: ", Root: regRoot, File: shown}
	set.FromRead(problems)
	m := secrets.Check(secrets.Input{Root: regRoot, Inventory: inventory, Also: alsoNode}, set)
	m.Files = files
	findings := append(set.Findings, sopsSet.Findings...)

	if len(findings) > 0 {
		if cmd == "check" {
			var b strings.Builder
			fmt.Fprintf(&b, "%s, the SOPS files under %s and --also break these rules:", shown, root)
			for _, f := range findings {
				fmt.Fprintf(&b, "\n  - %s", line(f))
			}
			return &cli.ExitError{Code: 1, Msg: b.String()}
		}
		warn("%d rule(s) are broken, so this answer may be incomplete (run check)", len(findings))
	}

	// A key whose lines were not found in a file that has dates: said, so that
	// `checked` is never left uncompared without a word.
	var undated []string
	for _, name := range cli.Sorted(m.Credentials) {
		for _, s := range m.Credentials[name].Stored {
			if _, ok := store.Changed[s.Location]; ok && s.Changed == nil {
				undated = append(undated, s.Key+" in "+s.Location)
			}
		}
	}
	if len(undated) > 0 {
		warn("no date of the last change found for %s, so `checked` is not compared there", strings.Join(undated, ", "))
	}

	q := &query{m: m, json: asJSON, arg: arg, today: today, file: file, root: root, register: register, store: store}
	switch cmd {
	case "check":
		return q.check()
	case "files":
		return q.files()
	case "list":
		return q.list()
	case "show":
		return q.show()
	case "due":
		return q.due()
	case "person":
		return q.person()
	case "ics":
		return q.ics()
	case "audit":
		return q.audit(listings)
	}
	if arg == "" {
		cli.PrintJSON(m)
		return nil
	}
	// ". |" first: a filter that starts with a dash is a filter, not an option of jq.
	return cli.JQFilter(m, ". | "+arg)
}

// line is a finding as `check` prints it: the message, and where in the
// register, when it is about the register.
func line(f *rule.Finding) string {
	msg := strings.TrimPrefix(f.Message, "Secrets: ")
	if len(f.Places) > 0 {
		pl := f.Places[0]
		top := strings.SplitN(pl.Path, ".", 2)[0]
		if pl.Line > 0 && slices.Contains([]string{"schema", "people", "issuers", "credentials"}, top) {
			msg += fmt.Sprintf(" (%s:%d)", pl.File, pl.Line)
		}
	}
	return msg
}

func gitTop(dir string) (string, error) {
	cmd := gitCmd(dir, "rev-parse", "--show-toplevel")
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

// oneObject: the data is exactly one JSON value, an object.
func oneObject(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	var v any
	if dec.Decode(&v) != nil {
		return false
	}
	if _, ok := v.(map[string]any); !ok {
		return false
	}
	var more any
	return dec.Decode(&more) == io.EOF
}

// days from today to a date; nil for anything that is no date.
func days(d *string, today string) *int {
	if d == nil {
		return nil
	}
	t, err := time.Parse("2006-01-02", *d)
	if err != nil {
		return nil
	}
	now, _ := time.Parse("2006-01-02", today)
	n := int(math.Floor(t.Sub(now).Hours() / 24))
	return &n
}

func expiry(e *string, today string) string {
	if e != nil && *e == "never" {
		return "never"
	}
	d := days(e, today)
	if d == nil {
		return "unknown"
	}
	return fmt.Sprintf("%s (%d days)", *e, *d)
}

func who(c secrets.Credential) string {
	if c.Kind != nil && *c.Kind == "user" {
		return "user (" + cli.Deref(c.Person, "null") + ")"
	}
	return cli.Deref(c.Kind, "-")
}

var reCellBreak = regexp.MustCompile(`[\t\r\n]+`)

// row is a row of a table: a tab or a line break inside a cell would break it.
func row(cells ...*string) []string {
	out := make([]string, len(cells))
	for i, c := range cells {
		if c == nil {
			out[i] = "-"
		} else {
			out[i] = reCellBreak.ReplaceAllString(*c, " ")
		}
	}
	return out
}

func s(v string) *string { return &v }
