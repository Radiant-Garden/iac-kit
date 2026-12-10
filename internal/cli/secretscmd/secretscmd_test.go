package secretscmd

// What ci/check-secrets.sh checked of bin/secrets, against `kit secrets`: on
// a copy of the example in a new git repository with fixed commit dates,
// every command answers with the right exit status, credentials kept
// elsewhere (also.json) join them, `audit` compares with the listings in
// listings/, and each change that should break a rule or an audit does, also
// where git, a file name or the caller's environment is unusual.
//
// The command runs as a process of its own (this test binary, started again),
// so exit status, stdout and stderr are the program's. No sops, no key: the
// example's files are only read, never decrypted. Needs git, and jq for the
// cases of `json` with a filter.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Radiant-Garden/iac-kit/internal/cli"
	"github.com/Radiant-Garden/iac-kit/internal/kittest"
)

const childEnv = "KIT_SECRETS_TEST_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(childEnv) == "1" {
		err := Main(os.Args[1:])
		code := 0
		if err != nil {
			code = 1
			var ee *cli.ExitError
			if errors.As(err, &ee) {
				code = ee.Code
				if ee.Msg != "" {
					fmt.Fprintln(os.Stderr, ee.Msg)
				}
			} else {
				fmt.Fprintln(os.Stderr, "kit:", err)
			}
		}
		os.Exit(code)
	}
	os.Exit(m.Run())
}

var examples = filepath.Join(kittest.Repo(), "examples", "secrets")

// env is the environment of every git and every run: no git configuration of
// the machine, and a fixed today.
func env(extra ...string) []string {
	e := append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "SECRETS_TODAY=2026-12-01")
	return append(e, extra...)
}

func run(t *testing.T, dir string, extra []string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = env(extra...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

type fixture struct {
	t    *testing.T
	tmp  string
	copy string
}

// newFixture is a copy of the example in a repository of its own, so the
// dates come from its commits and not from the kit's history.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, tmp: t.TempDir()}
	f.copy = filepath.Join(f.tmp, "example")
	copyDir(t, examples, f.copy, ".terraform", ".terraform.lock.hcl")
	f.git("init", "-q")
	f.commit("2026-06-01T12:00:00+00:00", "example", "")
	return f
}

func (f *fixture) git(args ...string) string {
	return run(f.t, f.copy, nil, "git", args...)
}

func (f *fixture) commit(author, msg, committer string) {
	if committer == "" {
		committer = author
	}
	f.git("add", "-A")
	run(f.t, f.copy, []string{"GIT_AUTHOR_DATE=" + author, "GIT_COMMITTER_DATE=" + committer}, "git",
		"-c", "user.name=ci", "-c", "user.email=ci@example.org", "commit", "-q", "-m", msg)
}

func (f *fixture) restore() {
	f.git("reset", "-q", "--hard")
	f.git("clean", "-q", "-fd")
}

func (f *fixture) write(rel, content string) string {
	p := rel
	if !filepath.IsAbs(rel) {
		p = filepath.Join(f.copy, rel)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *fixture) appendTo(rel, content string) {
	p := filepath.Join(f.copy, rel)
	data, _ := os.ReadFile(p)
	f.write(rel, string(data)+content)
}

// edit replaces lines matching re in a file of the copy.
func (f *fixture) edit(rel, re, repl string) {
	p := filepath.Join(f.copy, rel)
	data, err := os.ReadFile(p)
	if err != nil {
		f.t.Fatal(err)
	}
	f.write(rel, regexp.MustCompile("(?m)"+re).ReplaceAllString(string(data), repl))
}

// fakeGit is a git that fails for the subcommand named in FAIL_GIT, first in
// PATH.
func (f *fixture) fakeGit() string {
	dir := filepath.Join(f.tmp, "fakegit")
	real, err := exec.LookPath("git")
	if err != nil {
		f.t.Fatal(err)
	}
	f.write(filepath.Join(dir, "git"), fmt.Sprintf("#!/bin/sh\nfor a in \"$@\"; do if [ \"$a\" = \"${FAIL_GIT:-}\" ]; then echo \"fatal: simulated\" >&2; exit 128; fi; done\nexec %q \"$@\"\n", real))
	os.Chmod(filepath.Join(dir, "git"), 0o755)
	return dir
}

type result struct {
	rc       int
	out, err string
	ran      string
}

var spaces = regexp.MustCompile(` +`)

// try runs `kit secrets` in dir ("" for the copy) with extra environment.
// Runs of spaces are squeezed, so a needle does not depend on how wide a
// table is.
func (f *fixture) try(dir string, extra []string, args ...string) result {
	f.t.Helper()
	if dir == "" {
		dir = f.copy
	}
	self, _ := os.Executable()
	cmd := exec.Command(self, args...)
	cmd.Dir = dir
	cmd.Env = env(append([]string{childEnv + "=1"}, extra...)...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	r := result{ran: "secrets " + strings.Join(args, " ")}
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			f.t.Fatal(err)
		}
		r.rc = ee.ExitCode()
	}
	r.out = spaces.ReplaceAllString(out.String(), " ")
	r.err = spaces.ReplaceAllString(errb.String(), " ")
	return r
}

// is: the run had this exit status, and this text in that stream ("" for
// none to check).
func (r result) is(t *testing.T, what string, rc int, stream, needle string) {
	t.Helper()
	if r.rc != rc {
		t.Errorf("%s: '%s' exited %d, not %d: %s %s", what, r.ran, r.rc, rc, r.out, r.err)
		return
	}
	text := r.out
	if stream == "err" {
		text = r.err
	}
	if stream != "" && !strings.Contains(text, needle) {
		t.Errorf("%s: %q not in std%s of '%s': %s", what, needle, stream, r.ran, text)
	}
}

func (r result) lacks(t *testing.T, what, stream, needle string) {
	t.Helper()
	text := r.out
	if stream == "err" {
		text = r.err
	}
	if strings.Contains(text, needle) {
		t.Errorf("%s: %q in std%s of '%s': %s", what, needle, stream, r.ran, text)
	}
}

func TestLookups(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	r := f.try("", nil, "check")
	r.is(t, "check summarises", 0, "out", "ok: 7 credentials, 9 keys in 2 SOPS files, 5 issuers")
	r.lacks(t, "check has no note while every key is mentioned somewhere", "err", "note:")
	f.try("", nil, "files").is(t, "files lists the keys of a SOPS file", 0, "out", "SYNC_NETBIRD_TOKEN, TF_VAR_cloud_token, TF_VAR_dns_token")
	r = f.try("", nil, "list")
	r.is(t, "list shows the expiry in days", 0, "out", "2027-06-01 (182 days)")
	r.is(t, "list shows who an account belongs to", 0, "out", "user (alex)")
	r.is(t, "list shows the date of the last change", 0, "out", "never 2026-06-01")
	f.try("", nil, "show", "backup_s3_secret_key").is(t, "show finds a credential by one of its keys", 0, "out", "credential backup_s3")
	r = f.try("", nil, "show", "backup_s3")
	r.is(t, "show fills in the issuer's way to renew", 0, "out", "Project production → Security → API tokens → backup")
	r.is(t, "show says how to store the new value", 0, "out", "then: sops edit group_vars/all.sops.yaml")
	f.try("", nil, "show", "backup_repo_password").is(t, "a credential's own renew replaces the issuer's", 0, "out", "restic key add")
	f.try("", nil, "show", "site_licence_key").is(t, "{keys} names the keys", 0, "out", "store it as site_licence_key")
	f.try("", nil, "show", "nope").is(t, "an unknown name is not found", 1, "err", `no credential or key "nope"`)
	f.try("", nil, "due").is(t, "due is quiet when nothing expires soon", 0, "out", "nothing to renew within 30 days")
	f.try("", nil, "due", "200").is(t, "due fails when something expires", 1, "out", "SYNC_NETBIRD_TOKEN 2027-06-01 in 182 days netbird")
	f.try("", nil, "due", "182").is(t, "due counts the last day of the window", 1, "out", "in 182 days")
	f.try("", nil, "due", "181").is(t, "...and not the day after it", 0, "out", "nothing to renew within 181 days")
	f.try("", []string{"SECRETS_TODAY=2027-06-01"}, "due").is(t, "due counts the day of expiry as due", 1, "out", "in 0 days")
	f.try("", []string{"SECRETS_TODAY=2027-06-03"}, "due").is(t, "due says since when something is expired", 1, "out", "expired 2 days ago")
	f.try("", nil, "person", "alex").is(t, "person lists what hangs on a personal account", 0, "out", "registry_pull registry alex-example pull group_vars/all.sops.yaml")
	f.try("", nil, "person", "nope").is(t, "an unknown person is not found", 1, "err", `no person "nope"`)
	if _, err := exec.LookPath("jq"); err == nil {
		f.try("", nil, "json", ".credentials | keys | length").is(t, "json takes a filter", 0, "out", "7")
		f.try("", nil, "json", "-1").is(t, "a json filter may start with a dash", 0, "out", "-1")
	}

	// The calendar: one event per dated expiry, CRLF on every line, no line
	// over 75 octets, continuation lines start with a space.
	r = f.try("", nil, "ics", "14")
	r.is(t, "ics has an event per expiry", 0, "out", "DTSTART;VALUE=DATE:20270601")
	r.is(t, "ics sets the reminder", 0, "out", "TRIGGER:-P14D")
	r.is(t, "ics has a stable UID", 0, "out", "UID:secrets-example-SYNC_NETBIRD_TOKEN")
	self, _ := os.Executable()
	cmd := exec.Command(self, "ics")
	cmd.Dir, cmd.Env = f.copy, env(childEnv+"=1")
	raw, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	ics := string(raw)
	lines := strings.SplitAfter(ics, "\n")
	for _, l := range lines[:len(lines)-1] {
		if !strings.HasSuffix(l, "\r\n") || len(l) > 77 {
			t.Errorf("ics has a line without CRLF or over 75 octets: %q", l)
		}
	}
	if !strings.Contains(strings.ReplaceAll(ics, " ", ""), "DESCRIPTION:Issuer:netbird") {
		t.Errorf("ics has no DESCRIPTION of netbird")
	}
	unfolded := strings.ReplaceAll(strings.ReplaceAll(ics, "\r\n ", ""), "\r", "")
	if !strings.Contains(unfolded, `DESCRIPTION:Issuer: netbird\, account sync\, label sync-2026\nhttps://netbird.example.com\nRenew: Team → Service Users → sync → create token sync-2026\nThen: sops edit secrets/controller.enc.env`) {
		t.Errorf("ics: the unfolded DESCRIPTION is not what it should be:\n%s", unfolded)
	}

	f.try("", nil, "--json", "show", "SYNC_NETBIRD_TOKEN").is(t, "--json answers show in JSON", 0, "out", `"label": "sync-2026"`)
	f.try("", nil, "--json", "check").is(t, "--json answers check in JSON", 0, "out", `"valid": true`)
	f.try("", nil, "--json", "files").is(t, "--json answers files in JSON", 0, "out", `"format": "dotenv"`)
	f.try("", nil, "--json", "list").is(t, "--json answers list in JSON", 0, "out", `"issuer": "netbird"`)
	r = f.try("", nil, "--json", "person", "alex")
	r.is(t, "--json answers person in JSON", 0, "out", `"label": "pull"`)
	r.lacks(t, "...with that person's credentials only", "out", "SYNC_NETBIRD_TOKEN")
	f.try("", nil, "--help").is(t, "--help prints the usage", 0, "out", "Commands:")
	f.try("", nil, "--json", "due", "200").is(t, "--json keeps the exit status of due", 1, "out", `"days": 182`)

	// Wrong usage is exit status 2, before anything is evaluated: also where
	// no register is.
	empty := t.TempDir()
	f.try("", nil).is(t, "no command is refused", 2, "err", "Commands:")
	f.try("", nil, "--nope", "check").is(t, "an unknown option is refused", 2, "err", "unknown option --nope")
	f.try("", nil, "--also", "", "check").is(t, "an option with an empty value is refused", 2, "err", "--also needs a value")
	f.try(empty, nil, "show").is(t, "a missing argument is said before the register is looked for", 2, "err", "show needs an argument")
	f.try(empty, nil, "due", "soon").is(t, "...and so is an argument that is no number", 2, "err", `"soon" is not a number of days`)
	f.try("", nil, "check", "--json").is(t, "an option after the command is refused", 2, "err", "options go before the command: --json")
	f.try("", nil, "-f").is(t, "an option without its value is refused", 2, "err", "-f needs a value")
	f.try("", nil, "nope").is(t, "an unknown command is refused", 2, "err", "unknown command nope")
	f.try("", nil, "--json", "ics").is(t, "--json with ics is refused", 2, "err", "ics is a calendar file")
	f.try("", nil, "person").is(t, "person needs a name", 2, "err", "person needs an argument")
	f.try("", nil, "ics", "soon").is(t, "ics takes a number", 2, "err", `"soon" is not a number of days`)
	f.try("", nil, "list", "more").is(t, "an argument too many is refused", 2, "err", "list takes no argument")
	f.try("", nil, "show", "a", "b").is(t, "...also for a command that takes one", 2, "err", "show takes one argument")
	f.try("", []string{"SECRETS_TODAY=tomorrow"}, "list").is(t, "SECRETS_TODAY must be a date", 2, "err", "SECRETS_TODAY must be YYYY-MM-DD")
	f.try("", nil, "-f", "nowhere.yml", "check").is(t, "a register that is not there is refused", 2, "err", "nowhere.yml not found")
}

func TestPaths(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	// Paths are the caller's: from a subdirectory, and a register outside the root.
	f.try(filepath.Join(f.copy, "secrets"), nil, "-f", "register.yml", "--also", "../also.json", "audit", "../listings/netbird.json", "../listings/registry.json").
		is(t, "relative paths are read from where the command is run", 0, "out", "sync sync-2026 2027-06-01 SYNC_NETBIRD_TOKEN ok")
	elsewhere := filepath.Join(f.tmp, "elsewhere")
	data, _ := os.ReadFile(filepath.Join(f.copy, "secrets", "register.yml"))
	f.write(filepath.Join(elsewhere, "register.yml"), string(data))
	f.try("", nil, "-f", filepath.Join(elsewhere, "register.yml"), "--root", f.copy, "check").
		is(t, "--root names the directory of .sops.yaml for a register outside it", 0, "out", "ok: 7 credentials")
	f.try(elsewhere, nil, "-f", "register.yml", "check").
		is(t, "without --root a .sops.yaml is looked for above the register only", 2, "err", "no .sops.yaml at or above")
	link := filepath.Join(f.tmp, "link")
	os.Symlink(f.copy, link)
	r := f.try(filepath.Join(link, "secrets"), nil, "-f", "register.yml", "check")
	r.is(t, "a symbolic link on the way to the repository changes nothing", 0, "out", "ok: 7 credentials")
	r.lacks(t, "...and git still reads it", "err", "git can't read")

	// A register that can't be read breaks no rule: nothing can be answered.
	broken := f.write(filepath.Join(elsewhere, "broken.yml"), "schema: 1\nissuers: [\n")
	f.try("", nil, "-f", broken, "--root", f.copy, "check").is(t, "a register that is no YAML can't be evaluated", 2, "err", "can't be evaluated")
	f.try("", nil, "-f", broken, "--root", f.copy, "list").is(t, "...by a lookup either", 2, "err", "can't be evaluated")
	// One without issuers breaks rules, and the lookups still answer.
	bare := f.write(filepath.Join(elsewhere, "bare.yml"), "schema: 1\npeople: [alex]\n")
	f.try("", nil, "-f", bare, "--root", f.copy, "check").is(t, "a register without issuers breaks a rule", 1, "err", "missing required keys: register.issuers, register.credentials")
	f.try("", nil, "-f", bare, "--root", f.copy, "list").is(t, "...and a lookup still answers", 0, "err", "rule(s) are broken")
}

func TestAlso(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	also := func(s string) string { return f.write(filepath.Join(f.tmp, "also.json"), s) }
	f.try("", nil, "--also", "also.json", "check").is(t, "--also counts them apart", 0, "out", "7 credentials, 9 keys in 2 SOPS files, 5 issuers, 2 kept elsewhere")
	r := f.try("", nil, "--also", "also.json", "list")
	r.is(t, "--also adds them to list, the timestamp cut to a date", 0, "out", "netbird_sync_rotating netbird sync service 2027-03-01 (90 days)")
	r.is(t, "list marks one that renews itself", 0, "out", "netbird_setup_key netbird - - 2026-12-20 (19 days), renews itself")
	r = f.try("", nil, "--also", "also.json", "show", "netbird_setup_key")
	r.is(t, "show says where one is", 0, "out", "netbird_setup_key in tofu state: netbird_setup_key.hosts")
	r.is(t, "show marks one that renews itself", 0, "out", "expires: 2026-12-20 (19 days), renews itself")
	f.try("", nil, "--also", "also.json", "due").is(t, "due leaves out one that renews itself", 0, "out", "nothing to renew within 30 days")
	r = f.try("", nil, "--also", "also.json", "due", "100")
	r.is(t, "due has one that somebody has to renew", 1, "out", "netbird_sync_rotating 2027-03-01 in 90 days")
	r.lacks(t, "due 100 still leaves out the one that renews itself", "out", "netbird_setup_key")
	f.try("", []string{"SECRETS_TODAY=2026-12-20"}, "--also", "also.json", "due").is(t, "...also on the day it expires", 0, "out", "nothing to renew within 30 days")
	f.try("", []string{"SECRETS_TODAY=2026-12-22"}, "--also", "also.json", "due").
		is(t, "due has one that renews itself once it is overdue", 1, "out", "netbird_setup_key 2026-12-20 expired 2 days ago, its renewal did not run")
	f.try("", []string{"SECRETS_TODAY=2026-12-22"}, "--also", "also.json", "ics").is(t, "...and so has ics", 0, "out", "DTSTART;VALUE=DATE:20261220")
	r = f.try("", nil, "--also", "also.json", "ics")
	r.is(t, "ics has what somebody has to renew", 0, "out", "DTSTART;VALUE=DATE:20270301")
	r.lacks(t, "ics has no event for one that renews itself", "out", "DTSTART;VALUE=DATE:20261220")
	a := also(`{"wiki_sso": {"issuer": "directory", "expires": "2027-03-01"}}`)
	f.try("", nil, "--also", a, "check").is(t, "one of an undeclared issuer fails", 1, "err", "issuer must be declared under issuers: wiki_sso: directory")
	f.try("", nil, "--json", "--also", a, "check").is(t, "a failing check fails with --json too", 1, "err", "issuer must be declared under issuers")
	a = also(`{"backup_s3_secret_key": {"issuer": "netbird", "expires": "2027-03-01"}}`)
	f.try("", nil, "--also", a, "check").is(t, "one with a name of the register fails", 1, "err", "backup_s3_secret_key has the name of a credential or a key in the register")
	a = also(`{"sync_again": {"issuer": "netbird", "account": "sync", "label": "sync-2026", "expires": "2027-03-01"}}`)
	f.try("", nil, "--also", a, "check").is(t, "one with a label of the register fails", 1, "err", "a label must be unique on its account: netbird/sync: sync-2026 (SYNC_NETBIRD_TOKEN, sync_again)")
	a = also(`{"netbird_setup_key": {"issuer": "netbird", "expires": "next year"}}`)
	f.try("", nil, "--also", a, "check").is(t, "one without a date fails", 1, "err", "also.netbird_setup_key.expires: next year")
	a = also(`{"netbird_setup_key": {"issuer": "netbird", "expires": "2027-03-01", "lable": "hosts"}}`)
	f.try("", nil, "--also", a, "check").is(t, "one with a misspelled key fails", 1, "err", "unknown keys: also.netbird_setup_key.lable")
	a = also(`{"netbird_setup_key": {"issuer": "netbird"}}`)
	f.try("", nil, "--also", a, "check").is(t, "one without an expiry fails", 1, "err", "missing required keys: also.netbird_setup_key.expires")
	f.try("", nil, "--also", a, "due").is(t, "...and the lookups still answer, with it as not stated", 1, "out", "netbird_setup_key unknown not stated")
	a = also(`{"netbird_setup_key": {"issuer": "netbird", "expires": ""}}`)
	f.try("", nil, "--also", a, "check").is(t, "one with an empty expiry fails", 1, "err", "also.netbird_setup_key.expires")
	a = also(`{"netbird_setup_key": "2026-12-20"}`)
	f.try("", nil, "--also", a, "check").is(t, "an entry of another shape fails a rule", 1, "err", "must be a map: also.netbird_setup_key")
	a = also(`[1]`)
	f.try("", nil, "--also", a, "check").is(t, "a file that is no object is refused", 2, "err", "must be one JSON object")
	a = also(`{"netbird_setup_key": {"issuer": "netbird", "expires": "2027-03-01"}, "netbird_setup_key": {"issuer": "netbird", "expires": "never"}}`)
	f.try("", nil, "--also", a, "check").is(t, "a file with a key twice is refused, not read in part", 2, "err", "a key is stated twice: netbird_setup_key")
}

func TestAudit(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	listing := func(s, name string) string { return f.write(filepath.Join(f.tmp, name+".json"), s) }
	r := f.try("", nil, "--also", "also.json", "audit", "listings/netbird.json", "listings/registry.json")
	r.is(t, "audit passes on the example's listings", 0, "out", "sync sync-2026 2027-06-01 SYNC_NETBIRD_TOKEN ok read-only")
	r.is(t, "audit finds one kept elsewhere", 0, "out", "sync rotating 2027-03-01 netbird_sync_rotating ok")
	r.is(t, "audit lists other accounts without failing", 0, "out", "alex laptop 2027-01-15 - other account")
	r.is(t, "audit says what it can't compare", 0, "out", "netbird_setup_key not compared (no account or label)")
	r.is(t, "audit says what is left to compare by hand", 0, "out", "cloud - - - 3 credentials no listing, compare by hand, last checked 2026-06-01")
	r.is(t, "an expiry that is not stated there is not compared", 0, "out", "alex-example pull - registry_pull ok")
	r.lacks(t, "audit leaves out an issuer without accounts", "out", "vendor")
	f.try("", nil, "--also", "also.json", "--json", "audit", "listings/netbird.json").is(t, "audit answers in JSON, with the issuer's own fields", 0, "out", `"last_used": "2026-11-30"`)
	both := `{"account": "sync", "label": "sync-2026", "expires": "2027-06-01"}, {"account": "sync", "label": "rotating", "expires": "2027-03-01"}`
	l := listing(`{"netbird": [`+both+`, {"account": "sync", "label": "left-over", "expires": null}]}`, "listing")
	f.try("", nil, "--also", "also.json", "audit", l).is(t, "a credential at the issuer that is not known here fails", 1, "out", "sync left-over - - not known here")
	first := listing(`{"netbird": [{"account": "sync", "label": "left-over", "expires": null}]}`, "first")
	second := listing(`{"netbird": [`+both+`]}`, "second")
	f.try("", nil, "--also", "also.json", "audit", first, second).is(t, "...also when two files list the issuer", 1, "out", "sync left-over - - not known here")
	l = listing(`{"netbird": [`+both+`, {"account": "sync", "label": "rotating", "expires": "2027-03-01"}]}`, "listing")
	f.try("", nil, "--also", "also.json", "audit", l).is(t, "a second credential of the same account and label fails", 1, "out", "sync rotating 2027-03-01 netbird_sync_rotating twice at the issuer")
	l = listing(`{"netbird": [`+both+`, {"account": "sync", "label": null, "expires": null}]}`, "listing")
	f.try("", nil, "--also", "also.json", "audit", l).is(t, "a credential without a label there is not known here", 1, "out", "sync - - - not known here")
	l = listing(`{"netbird": [`+both+`, {"account": "alex", "label": "laptop"}, {"account": "alex", "label": "laptop"}, {"account": "", "label": "nameless"}]}`, "listing")
	r = f.try("", nil, "--also", "also.json", "audit", l)
	r.is(t, "what is on other accounts never fails, also twice or without an account", 0, "out", "- nameless - - other account")
	r.lacks(t, "...and is not called twice", "out", "twice at the issuer")
	l = listing(`{"netbird": [{"account": "sync", "label": "rotating", "expires": "2027-03-01"}]}`, "listing")
	f.try("", nil, "--also", "also.json", "audit", l).is(t, "a credential that is not at the issuer fails", 1, "out", "sync sync-2026 - SYNC_NETBIRD_TOKEN not at the issuer")
	l = listing(`{"netbird": [{"account": "sync", "label": "sync-2026", "expires": "2027-06-03"}, {"account": "sync", "label": "rotating", "expires": "2027-03-02T00:30:00Z"}]}`, "listing")
	r = f.try("", nil, "--also", "also.json", "audit", l)
	r.is(t, "an expiry that differs by two days fails", 1, "out", "SYNC_NETBIRD_TOKEN expiry differs, here 2027-06-01")
	r.is(t, "...and one day passes", 1, "out", "netbird_sync_rotating ok")
	l = listing(`{"netbird": [{"account": "sync", "label": "sync-2026", "expires": "never"}, {"account": "sync", "label": "rotating", "expires": "2027-03-01"}]}`, "listing")
	f.try("", nil, "--also", "also.json", "audit", l).is(t, "never there and a date here differ", 1, "out", "sync sync-2026 never SYNC_NETBIRD_TOKEN expiry differs, here 2027-06-01")
	l = listing(`{"netbird": []}`, "listing")
	f.try("", nil, "--also", "also.json", "audit", l).is(t, "an empty listing is a listing: what is here is missing there", 1, "out", "sync sync-2026 - SYNC_NETBIRD_TOKEN not at the issuer")
	l = listing(`{"directory": []}`, "listing")
	f.try("", nil, "--also", "also.json", "audit", l).is(t, "a listing of an undeclared issuer is refused", 2, "err", "the register declares no issuer directory")
	l = listing(`{"netbird": []} {"netbird": []}`, "listing")
	f.try("", nil, "--also", "also.json", "audit", l).is(t, "a file with two JSON documents is refused", 2, "err", "must be one JSON object")
	l = listing(`{"netbird": [{"account": {"id": 1}, "label": "x"}]}`, "listing")
	f.try("", nil, "--also", "also.json", "audit", l).is(t, "an account that is no text is refused", 2, "err", "must be one JSON object")
	f.try("", nil, "audit").is(t, "audit without listings says what is left to compare by hand", 0, "out", "netbird - - - 1 credentials no listing, compare by hand")
}

// Each change below should break one rule; the copy is restored after each.
func TestFiles(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.write("secrets/new.enc.env", "NEW_TOKEN=plain\n")
	f.try("", nil, "check").is(t, "a plain file under a SOPS rule fails", 1, "err", "not encrypted: secrets/new.enc.env")
	f.restore()

	// git quotes such a name; it is a file like any other.
	f.write(`secrets/ne"w \ here.enc.env`, "NEW_TOKEN=plain\n")
	f.try("", nil, "check").is(t, "...also when its name has a quote and a backslash", 1, "err", `not encrypted: secrets/ne"w \ here.enc.env`)
	f.restore()

	// Many names with characters of several bytes: each is read whole.
	for _, n := range "0123456789" {
		for _, m := range "0123456789abcde" {
			f.write(fmt.Sprintf("secrets/schlüssel-für-größe-%c%c.enc.env", n, m), "X=plain\n")
		}
	}
	r := f.try("", nil, "check")
	r.is(t, "plain files with non-ASCII names are found", 1, "err", "secrets/schlüssel-für-größe-9e.enc.env")
	names := map[string]bool{}
	for _, m := range regexp.MustCompile(`schlüssel-für-größe-[0-9][0-9a-e]\.enc\.env`).FindAllString(r.err, -1) {
		names[m] = true
	}
	if len(names) != 150 {
		t.Errorf("non-ASCII names were not all read whole: %d of 150", len(names))
	}
	f.restore()

	f.write("secrets/two\nlines.enc.env", "X=plain\n")
	f.try("", nil, "check").is(t, "a file name with a line break is refused", 2, "err", "a file name with a line break can't be read")
	f.restore()

	f.appendTo("secrets/controller.enc.env", "EXTRA_TOKEN=ENC[x]\n")
	f.try("", nil, "check").is(t, "a key without a credential fails", 1, "err", "no credential in the register: EXTRA_TOKEN (secrets/controller.enc.env)")
	f.restore()

	f.appendTo("secrets/controller.enc.env", "export EXPORTED=ENC[x]\n")
	f.try("", nil, "check").is(t, "...whatever the key looks like: it is all before the first =", 1, "err", "no credential in the register: export EXPORTED (secrets/controller.enc.env)")
	f.restore()

	f.edit("secrets/controller.enc.env", `^TF_VAR_dns_token=.*\n`, "")
	f.try("", nil, "check").is(t, "a credential without its key fails", 1, "err", "not stored anywhere: TF_VAR_dns_token: TF_VAR_dns_token")
	f.restore()
}

func TestRules(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	link := filepath.Join(f.tmp, "link")
	os.Symlink(f.copy, link)
	data, _ := os.ReadFile(filepath.Join(f.copy, "group_vars", "all.sops.yaml"))
	f.write("copy.yaml", string(data))
	f.try("", nil, "check").is(t, "an encrypted file outside the rules fails", 1, "err", "no rule in .sops.yaml covers them: copy.yaml")
	f.git("config", "submodule.recurse", "true")
	f.try("", nil, "check").is(t, "...also with submodule.recurse set, which git grep refuses otherwise", 1, "err", "no rule in .sops.yaml covers them: copy.yaml")
	f.git("config", "--unset", "submodule.recurse")
	// A git that can't search: without the list of SOPS files nothing can be said.
	fake := f.fakeGit()
	f.try("", []string{"FAIL_GIT=grep", "PATH=" + fake + ":" + os.Getenv("PATH")}, "check").is(t, "git grep failing is no 'ok'", 2, "err", "git grep failed")
	f.restore()

	f.edit(".sops.yaml", `^      age1[a-z0-9]*,$`, "      age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq,")
	f.try("", nil, "check").is(t, "recipients that differ from .sops.yaml fail", 1, "err", "run sops updatekeys")
	f.restore()

	f.appendTo("secrets/controller.enc.env", "ADDED_BY_HAND=plain\n")
	f.try("", nil, "check").is(t, "a plain value in an encrypted file fails", 1, "err", "plain text: secrets/controller.enc.env: ADDED_BY_HAND")
	f.restore()

	f.write("secrets/app.enc.ini", "[sops]\nmac = ENC[x]\n    mac: ENC[x]\n")
	f.try("", nil, "check").is(t, "a SOPS file of another format fails", 1, "err", "only dotenv, YAML and JSON SOPS files are supported: secrets/app.enc.ini")
	f.restore()

	f.write("group_vars/list.sops.yaml", "- a\n- b\n")
	f.try("", nil, "check").is(t, "a file under a rule that can't be read fails", 1, "err", "can't be read as dotenv, YAML or JSON: group_vars/list.sops.yaml")
	f.restore()

	f.edit(".sops.yaml", `path_regex: .*`, "path_regex: (?!public)")
	f.try("", nil, "check").is(t, "a path_regex that is no regular expression fails", 1, "err", ".sops.yaml can't be read: path_regex is not a regular expression (RE2): (?!public)")
	f.restore()

	// A rule as wide as the directory: the register and .sops.yaml are plain by design.
	f.edit(".sops.yaml", `path_regex: .*`, "path_regex: ^(secrets/|group_vars/|[.]sops[.]yaml$)")
	f.try("", nil, "check").is(t, "a wide rule does not ask the register or .sops.yaml to be encrypted", 0, "out", "ok: 7 credentials")
	f.try("", nil, "-f", filepath.Join(link, "secrets", "register.yml"), "--root", f.copy, "check").
		is(t, "...also when the register is named through a symbolic link", 0, "out", "ok: 7 credentials")
	f.restore()

	// A key that only the SOPS file and the register mention is probably left
	// over: a note, not a failure. The example's other files name every key.
	for _, p := range []string{"expected.json", "inventory.json", "generate.sh"} {
		os.Remove(filepath.Join(f.copy, p))
	}
	f.try("", nil, "check").is(t, "check notes keys that nothing else mentions", 0, "err", "note: nothing outside the SOPS files and the register mentions: backup_repo_password, ")
	f.restore()
}

func TestHistory(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	fake := f.fakeGit()
	// Things around the repository that must not change the answer.
	f.write("secrets/zzz.enc.env", "GONE=plain\n")
	f.commit("2026-06-01T12:00:00+00:00", "a file", "")
	os.Remove(filepath.Join(f.copy, "secrets", "zzz.enc.env"))
	f.try("", nil, "check").is(t, "a tracked file that is gone from disk is no file", 0, "out", "ok: 7 credentials")
	f.git("rm", "-q", "--cached", "secrets/zzz.enc.env")
	f.commit("2026-06-01T12:00:00+00:00", "the file is gone", "")
	f.git("config", "color.ui", "always")
	f.try("", nil, "check").is(t, "git's colours stay out of the file names", 0, "out", "ok: 7 credentials")
	f.git("config", "--unset", "color.ui")

	// A value of several lines: its date is that of the newest of them.
	f.edit("group_vars/all.sops.yaml", `^backup_repo_password: .*$`, "backup_repo_password:\n    first: ENC[a]\n    second: ENC[b]")
	f.commit("2026-07-01T12:00:00+00:00", "a value of several lines", "")
	f.try("", nil, "show", "backup_repo_password").is(t, "a value moved gets the date of the move", 0, "out", "backup_repo_password in group_vars/all.sops.yaml, unchanged since 2026-07-01")

	// A value renewed after the entry was checked (checked is 2026-06-01).
	// Authored late in the evening, five hours west of UTC, committed two days
	// later: the date is the author's, where the author was.
	f.edit("secrets/controller.enc.env", `^SYNC_NETBIRD_TOKEN=.*$`, "SYNC_NETBIRD_TOKEN=ENC[renewed]")
	f.edit("group_vars/all.sops.yaml", `^    second: .*$`, "    second: ENC[renewed]")
	f.commit("2026-09-01T23:30:00-05:00", "renew the sync token", "2026-09-03T12:00:00+00:00")
	f.try("", nil, "check").is(t, "a value renewed after checked fails, with the author's date", 1, "err", "SYNC_NETBIRD_TOKEN (changed 2026-09-01, checked 2026-06-01)")
	r := f.try("", nil, "show", "SYNC_NETBIRD_TOKEN")
	r.is(t, "lookups still answer while a rule is broken", 0, "out", "SYNC_NETBIRD_TOKEN in secrets/controller.enc.env, unchanged since 2026-09-01")
	r.is(t, "...and say that a rule is broken", 0, "err", "1 rule(s) are broken")
	f.try("", nil, "show", "TF_VAR_cloud_token").is(t, "the other values of the file keep their date", 0, "out", "unchanged since 2026-06-01")
	f.try("", nil, "show", "backup_repo_password").is(t, "a key of a YAML file gets the date of its newest line", 0, "out", "backup_repo_password in group_vars/all.sops.yaml, unchanged since 2026-09-01")
	f.try("", nil, "show", "site_licence_key").is(t, "...and the other keys of that file keep theirs", 0, "out", "unchanged since 2026-06-01")

	// What must not hide that: the caller's tofu settings, and a pull request
	// that calls the SOPS files binary.
	f.try("", []string{"TF_CLI_ARGS_plan=-var enforce=false"}, "check").is(t, "the caller's TF_CLI_ARGS_plan changes nothing", 1, "err", "SYNC_NETBIRD_TOKEN (changed 2026-09-01")
	f.try("", []string{"TF_CLI_ARGS=-var enforce=false", "TF_WORKSPACE=prod"}, "check").is(t, "...nor do TF_CLI_ARGS and TF_WORKSPACE", 1, "err", "SYNC_NETBIRD_TOKEN (changed 2026-09-01")
	// A diff driver that decrypts, as the SOPS manual sets one up: it must not
	// run, and the dates are read all the same.
	ran := filepath.Join(f.tmp, "textconv-ran")
	textconv := f.write(filepath.Join(f.tmp, "textconv"), fmt.Sprintf("#!/bin/sh\ntouch %q\ncat \"$1\"\n", ran))
	os.Chmod(textconv, 0o755)
	f.git("config", "diff.sopsdiffer.textconv", textconv)
	f.write(".gitattributes", "*.enc.env diff=sopsdiffer\n*.sops.yaml diff=sopsdiffer\n")
	f.try("", nil, "check").is(t, "a diff driver for SOPS files does not hide the dates", 1, "err", "SYNC_NETBIRD_TOKEN (changed 2026-09-01")
	if _, err := os.Stat(ran); err == nil {
		t.Errorf("the diff driver's textconv ran: nothing may be decrypted")
	}
	os.Remove(filepath.Join(f.copy, ".gitattributes"))
	f.git("config", "--unset", "diff.sopsdiffer.textconv")
	f.write(".gitattributes", "*.enc.env -diff\n")
	f.try("", nil, "check").is(t, "a file that .gitattributes calls binary is still read", 1, "err", "SYNC_NETBIRD_TOKEN (changed 2026-09-01")
	os.Remove(filepath.Join(f.copy, ".gitattributes"))

	// Where no date can be read, that is said: the rule is off, and not silently.
	f.try("", []string{"FAIL_GIT=blame", "PATH=" + fake + ":" + os.Getenv("PATH")}, "check").is(t, "git blame failing is said, with git's reason", 0, "err", "git blame failed (fatal: simulated)")
	shallow := filepath.Join(f.tmp, "shallow")
	run(t, f.tmp, nil, "git", "clone", "-q", "--depth", "1", "file://"+f.copy, shallow)
	f.try(shallow, nil, "check").is(t, "a shallow clone is said", 0, "err", "shallow clone: no dates of the last change")
	plain := filepath.Join(f.tmp, "plain")
	copyDir(t, f.copy, plain, ".git")
	f.try(plain, nil, "check").is(t, "a directory that is no repository is said, and still checked", 0, "err", "files are listed without it")
	f.write(filepath.Join(plain, "secrets", "new.enc.env"), "NEW_TOKEN=plain\n")
	f.try(plain, nil, "check").is(t, "...with the rules that need no history", 1, "err", "not encrypted: secrets/new.enc.env")
}

// The printed answer of each command on the example, with and without
// `also`, and the audit of the example's listings. The text was compared
// with the last bash release's output (equal, JSON with sorted keys).
func TestCommands(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	calls, err := os.ReadFile(filepath.Join("testdata", "calls.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, line := range strings.Split(strings.TrimSpace(string(calls)), "\n") {
		self, _ := os.Executable()
		cmd := exec.Command(self, strings.Fields(line)...)
		cmd.Dir, cmd.Env = f.copy, env(childEnv+"=1")
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		code := 0
		if err := cmd.Run(); err != nil {
			var ee *exec.ExitError
			if !errors.As(err, &ee) {
				t.Fatal(err)
			}
			code = ee.ExitCode()
		}
		// The copy's path, also as the program sees it with symlinks
		// resolved (macOS: /var is /private/var).
		text := out.String()
		if real, err := filepath.EvalSymlinks(f.copy); err == nil && real != f.copy {
			text = strings.ReplaceAll(text, real, "<example>")
		}
		text = strings.ReplaceAll(text, f.copy, "<example>")
		fmt.Fprintf(&b, "$ kit secrets %s\n%s\n[exit %d]\n\n", line, strings.TrimRight(text, "\n"), code)
	}
	golden := filepath.Join("testdata", "example.golden")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		os.WriteFile(golden, []byte(b.String()), 0o644)
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if b.String() != string(want) {
		gl, wl := strings.Split(b.String(), "\n"), strings.Split(string(want), "\n")
		for i := 0; i < len(gl) && i < len(wl); i++ {
			if gl[i] != wl[i] {
				t.Fatalf("output differs from example.golden at line %d:\n got: %s\nwant: %s", i+1, gl[i], wl[i])
			}
		}
		t.Fatalf("output differs from example.golden in length")
	}
}

// copyDir copies the regular files of a directory, without the top-level
// entries named in skip.
func copyDir(t *testing.T, src, dst string, skip ...string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		if slices.Contains(skip, rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		info, _ := d.Info()
		return os.WriteFile(filepath.Join(dst, rel), data, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
}
