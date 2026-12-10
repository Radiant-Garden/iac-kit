package secrets

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Radiant-Garden/iac-kit/internal/rule"
	"github.com/Radiant-Garden/iac-kit/internal/source"
)

// The cases of the secrets module's tests that are no invalid example.

func inline(t *testing.T, register string, inv []Entry, also string) (*Model, []*rule.Finding) {
	t.Helper()
	root, problems := source.Parse("register.yml", []byte(register))
	if root == nil {
		t.Fatalf("register: %v", problems)
	}
	var alsoNode *source.Node
	if also != "" {
		alsoNode, _ = source.Parse("also.json", []byte(also))
	}
	set := &rule.Set{Prefix: "Secrets: ", Root: root, File: "register.yml"}
	set.FromRead(problems)
	return Check(Input{Root: root, Inventory: inv, Also: alsoNode}, set), set.Findings
}

func inventory(t *testing.T, file string) []Entry {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var inv []Entry
	if err := json.Unmarshal(data, &inv); err != nil {
		t.Fatal(err)
	}
	return inv
}

func rules(fs []*rule.Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Rule)
	}
	return strings.Join(out, ",")
}

func messages(fs []*rule.Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Message)
	}
	return strings.Join(out, "\n")
}

var (
	exampleRegister = func(t *testing.T) string {
		data, err := os.ReadFile(filepath.Join(examples, "secrets", "register.yml"))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	invalidInventory = filepath.Join(examples, "invalid", "inventory.json")
)

func TestAlso(t *testing.T) {
	inv := inventory(t, filepath.Join(examples, "inventory.json"))
	data, _ := os.ReadFile(filepath.Join(examples, "also.json"))
	m, fs := inline(t, exampleRegister(t), inv, string(data))
	if len(fs) > 0 {
		t.Fatalf("findings: %s", messages(fs))
	}
	if len(m.Credentials) != 9 {
		t.Errorf("the two credentials kept elsewhere should join the seven of the register: %d", len(m.Credentials))
	}
	got, _ := json.Marshal(m.Credentials["netbird_sync_rotating"])
	want := `{"issuer":"netbird","account":"sync","kind":"service","person":null,"label":"rotating","scope":"read-only","expires":"2027-03-01","checked":null,"keys":[],"url":"https://netbird.example.com","renew":"rotates itself: tofu apply","stored":[{"key":"netbird_sync_rotating","location":"tofu state: netbird_token.sync","changed":null,"update":null}],"changed":null,"automatic":false}`
	if string(got) != want {
		t.Errorf("netbird_sync_rotating:\n got: %s\nwant: %s", got, want)
	}
	if c := m.Credentials["netbird_setup_key"]; c.Account != nil || deref(c.Expires) != "2026-12-20" || !c.Automatic {
		t.Errorf("netbird_setup_key: %+v", c)
	}
}

func TestAlsoRules(t *testing.T) {
	inv := inventory(t, filepath.Join(examples, "inventory.json"))
	cases := []struct{ name, also, rule, text string }{
		{"issuer unknown", `{"wiki_sso": {"issuer": "directory", "expires": "2027-03-01"}}`, "secrets.issuer-unknown", "wiki_sso: directory"},
		{"name taken", `{"backup_s3_secret_key": {"issuer": "netbird", "expires": "2027-03-01"}}`, "secrets.also", "has the name of a credential or a key"},
		{"label duplicate", `{"sync_again": {"issuer": "netbird", "account": "sync", "label": "sync-2026", "expires": "2027-03-01"}}`, "secrets.label-duplicate", "netbird/sync: sync-2026 (SYNC_NETBIRD_TOKEN, sync_again)"},
		{"expires no date", `{"netbird_setup_key": {"issuer": "netbird", "expires": "next year"}}`, "secrets.dates", "also.netbird_setup_key.expires: next year"},
		{"expires no timestamp", `{"netbird_setup_key": {"issuer": "netbird", "expires": "2027-03-01Tgarbage"}}`, "secrets.dates", "also.netbird_setup_key.expires: 2027-03-01Tgarbage"},
		{"unknown key", `{"netbird_setup_key": {"issuer": "netbird", "expires": "2027-03-01", "lable": "hosts"}}`, "schema.unknown", "unknown keys: also.netbird_setup_key.lable"},
		{"automatic no boolean", `{"netbird_setup_key": {"issuer": "netbird", "expires": "2027-03-01", "automatic": "yes"}}`, "secrets.also", "netbird_setup_key.automatic is true or false"},
		{"expires empty", `{"netbird_setup_key": {"issuer": "netbird", "expires": ""}}`, "secrets.texts", "also.netbird_setup_key.expires"},
		{"expires a list", `{"netbird_setup_key": {"issuer": "netbird", "expires": ["2027-03-01"]}}`, "secrets.texts", "also.netbird_setup_key.expires"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, fs := inline(t, exampleRegister(t), inv, tc.also)
			if len(fs) != 1 || fs[0].Rule != tc.rule || !strings.Contains(fs[0].Message, tc.text) {
				t.Errorf("want only %s with %q, got:\n%s", tc.rule, tc.text, messages(fs))
			}
		})
	}
	// An entry of another shape: no map, so its keys are missing too.
	_, fs := inline(t, exampleRegister(t), inv, `{"netbird_setup_key": "2027-03-01"}`)
	if !strings.Contains(messages(fs), "must be a map: also.netbird_setup_key") {
		t.Errorf("also no map: %s", messages(fs))
	}
}

// An issuer or an account that only a credential kept elsewhere uses is used.
func TestAlsoUsesIssuer(t *testing.T) {
	data, _ := os.ReadFile(filepath.Join(examples, "invalid", "unused.yml"))
	_, fs := inline(t, string(data), inventory(t, invalidInventory), `{"made_by_tofu": {"issuer": "netbird", "account": "sync", "label": "tofu", "expires": "never"}}`)
	if len(fs) > 0 {
		t.Errorf("findings: %s", messages(fs))
	}
}

func TestInventory(t *testing.T) {
	data, _ := os.ReadFile(filepath.Join(examples, "invalid", "checked-stale.yml"))
	// Without a date of the last change `checked` can't be stale.
	m, fs := inline(t, string(data), []Entry{{Key: "API_TOKEN", Location: "secrets/app.enc.env"}, {Key: "DB_PASSWORD", Location: "secrets/app.enc.env"}}, "")
	if len(fs) > 0 || m.Credentials["API_TOKEN"].Changed != nil {
		t.Errorf("without dates: %s %v", messages(fs), m.Credentials["API_TOKEN"].Changed)
	}
}

// Entries of the wrong shape fail rules, and every part of the model is
// still derived: lookups need that while a register is incomplete.
func TestWrongShapes(t *testing.T) {
	reg := `{schema: 1, people: alex, issuers: {self: "expires never", cloud: {accounts: {production: {kind: service}}}},
	         credentials: {API_TOKEN: null, DB_PASSWORD: {issuer: cloud, keys: DB_PASSWORD}}}`
	m, fs := inline(t, reg, inventory(t, invalidInventory), `{"broken": "soon", "gaps": {}}`)
	for _, id := range []string{"secrets.not-maps", "secrets.texts", "secrets.keys"} {
		if !strings.Contains(rules(fs), id) {
			t.Errorf("expected %s among %s", id, rules(fs))
		}
	}
	if len(m.Credentials) != 4 {
		t.Errorf("credentials: %v", m.Credentials)
	}
	// Without issuers: the rule says so, and the model is empty, not broken.
	m, fs = inline(t, "{schema: 1, people: [alex]}", nil, "")
	if !strings.Contains(messages(fs), "missing required keys: register.issuers, register.credentials") || len(m.Credentials) != 0 || len(m.Issuers) != 0 {
		t.Errorf("no issuers: %s", messages(fs))
	}
	_, fs = inline(t, "{schema: 1, people: [alex], isuers: {}}", nil, "")
	if !strings.Contains(messages(fs), "unknown keys: register.isuers") {
		t.Errorf("misspelt issuers: %s", messages(fs))
	}
}

// One fault each: each of these rules has a register that only it fails.
func TestOneFault(t *testing.T) {
	inv := inventory(t, invalidInventory)
	cases := []struct{ name, reg, rule, text string }{
		{"issuer no map", "{schema: 1, issuers: {self: expires never}, credentials: {API_TOKEN: {issuer: self, expires: never}, DB_PASSWORD: {issuer: self, expires: never}}}", "secrets.not-maps", "issuers.self"},
		{"people no list", "{schema: 1, people: {alex: x}, issuers: {self: {expires: never}}, credentials: {API_TOKEN: {issuer: self}, DB_PASSWORD: {issuer: self}}}", "secrets.texts", "people (a list)"},
		{"text of two lines", "{schema: 1, issuers: {self: {expires: never}}, credentials: {API_TOKEN: {issuer: self, scope: \"one\\ntwo\"}, DB_PASSWORD: {issuer: self}}}", "secrets.texts", "credentials.API_TOKEN.scope"},
		{"text infinity", "{schema: 1, issuers: {self: {expires: never}}, credentials: {API_TOKEN: {issuer: self, scope: .inf}, DB_PASSWORD: {issuer: self}}}", "secrets.texts", "credentials.API_TOKEN.scope"},
		{"keys empty", "{schema: 1, issuers: {self: {expires: never}}, credentials: {API_TOKEN: {issuer: self}, DB_PASSWORD: {issuer: self}, NOTHING: {issuer: self, keys: []}}}", "secrets.keys", "NOTHING"},
		{"keys no list", "{schema: 1, issuers: {self: {expires: never}}, credentials: {API_TOKEN: {issuer: self, keys: API_TOKEN}, DB_PASSWORD: {issuer: self}}}", "secrets.keys", "API_TOKEN"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, fs := inline(t, tc.reg, inv, "")
			if len(fs) != 1 || fs[0].Rule != tc.rule || !strings.Contains(fs[0].Message, tc.text) {
				t.Errorf("want only %s with %q, got:\n%s", tc.rule, tc.text, messages(fs))
			}
		})
	}
}

func TestText(t *testing.T) {
	inv := inventory(t, invalidInventory)
	// A block scalar ends in a line end and is one line all the same.
	m, fs := inline(t, "schema: 1\nissuers:\n  self:\n    expires: never\ncredentials:\n  API_TOKEN:\n    issuer: self\n    scope: >\n      one line\n  DB_PASSWORD:\n    issuer: self\n", inv, "")
	if len(fs) > 0 || deref(m.Credentials["API_TOKEN"].Scope) != "one line" {
		t.Errorf("block scalar: %s %v", messages(fs), m.Credentials["API_TOKEN"].Scope)
	}
	// A label or a scope that happens to be a date stays one; braces that are
	// no placeholder are text.
	m, fs = inline(t, `{schema: 1, issuers: {cloud: {renew: "awk '{print $1}' ${HOME}/x {{ path }} {} {label}", accounts: {production: {kind: service}}}, self: {expires: never}},
	  credentials: {API_TOKEN: {issuer: cloud, account: production, label: 2026-06-01, scope: 2026-07-01, expires: 2027-06-01, checked: 2026-06-01}, DB_PASSWORD: {issuer: self}}}`, inv, "")
	c := m.Credentials["API_TOKEN"]
	if len(fs) > 0 || deref(c.Label) != "2026-06-01" || deref(c.Scope) != "2026-07-01" || deref(c.Renew) != "awk '{print $1}' ${HOME}/x {{ path }} {} 2026-06-01" {
		t.Errorf("dates and braces: %s %+v", messages(fs), c)
	}
}
