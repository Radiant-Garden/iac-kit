package secrets

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Radiant-Garden/iac-kit/internal/rule"
	"github.com/Radiant-Garden/iac-kit/internal/source"
)

// The cases of the secrets-sops module's tests: small contents inline, since
// only structure is looked at, so the "encrypted" values need not be real.

const defaultConfig = `creation_rules:
  - { path_regex: 'secrets/.*\.enc\.env$', age: "age1aaa, age1bbb" }
  - { path_regex: 'vars/.*\.sops\.yaml$', key_groups: [ { age: [age1aaa] } ] }
`

var defaultContents = map[string]string{
	"secrets/app.enc.env": "API_TOKEN=ENC[x]\nsops_age__list_0__map_recipient=age1bbb\nsops_age__list_1__map_recipient=age1aaa\nsops_mac=ENC[y]\n",
	"vars/all.sops.yaml":  "db_password: ENC[x]\nnested:\n    a: ENC[y]\nsops:\n    age:\n        - recipient: age1aaa\n    mac: ENC[z]\n",
}

type sopsCase struct {
	config   string
	paths    []string
	marked   []string
	contents map[string]string
	changed  map[string]map[string]string
}

func runSops(t *testing.T, c sopsCase) (map[string]File, []Entry, []*rule.Finding) {
	t.Helper()
	if c.config == "" {
		c.config = defaultConfig
	}
	cfg, problems := source.Parse(".sops.yaml", []byte(c.config))
	if cfg == nil {
		t.Fatalf(".sops.yaml: %v", problems)
	}
	set := &rule.Set{Prefix: "Secrets: "}
	files, inv := Sops(Store{
		Config: cfg, ConfigProblems: problems, Paths: c.paths, Marked: c.marked, Changed: c.changed,
		Content: func(p string) (string, bool) { s, ok := c.contents[p]; return s, ok },
	}, set)
	return files, inv, set.Findings
}

// fails checks that exactly the rule given fired, with the text in its message.
func fails(t *testing.T, fs []*rule.Finding, id, text string) {
	t.Helper()
	if len(fs) != 1 || fs[0].Rule != id || !strings.Contains(fs[0].Message, text) {
		var got []string
		for _, f := range fs {
			got = append(got, f.Rule+": "+f.Message)
		}
		t.Errorf("expected only %s with %q, got %v", id, text, got)
	}
}

func clean(t *testing.T, fs []*rule.Finding) {
	t.Helper()
	for _, f := range fs {
		t.Errorf("unexpected finding: %s", f.Message)
	}
}

func TestSopsExample(t *testing.T) {
	read := func(p string) string {
		data, err := os.ReadFile(filepath.Join(examples, p))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	dates := map[string]map[string]string{"secrets/controller.enc.env": {}, "group_vars/all.sops.yaml": {}}
	for _, k := range []string{"SYNC_NETBIRD_TOKEN", "TF_VAR_cloud_token", "TF_VAR_dns_token"} {
		dates["secrets/controller.enc.env"][k] = "2026-06-01"
	}
	for _, k := range []string{"backup_repo_password", "backup_s3_access_key", "backup_s3_secret_key", "registry_pull_token", "registry_user", "site_licence_key"} {
		dates["group_vars/all.sops.yaml"][k] = "2026-06-01"
	}
	files, inv, fs := runSops(t, sopsCase{
		config: read(".sops.yaml"),
		paths:  []string{"main.tf", "secrets/register.yml", "secrets/controller.enc.env", "group_vars/all.sops.yaml"},
		contents: map[string]string{
			"secrets/controller.enc.env": read("secrets/controller.enc.env"),
			"group_vars/all.sops.yaml":   read("group_vars/all.sops.yaml"),
		},
		changed: dates,
	})
	clean(t, fs)
	got := map[string]string{}
	for _, e := range inv {
		got[e.Key] = e.Location + " " + deref(e.Changed) + " " + deref(e.Update)
	}
	if len(got) != 9 || got["registry_user"] != "group_vars/all.sops.yaml 2026-06-01 sops edit group_vars/all.sops.yaml" {
		t.Errorf("inventory: %v", got)
	}
	if len(files["secrets/controller.enc.env"].Recipients) != 2 {
		t.Errorf("the example files have two recipients: %v", files)
	}
}

func TestSopsInline(t *testing.T) {
	files, inv, fs := runSops(t, sopsCase{
		paths:    []string{"README.md", "secrets/app.enc.env", "vars/all.sops.yaml"},
		marked:   []string{"secrets/app.enc.env", "vars/all.sops.yaml"},
		contents: defaultContents,
	})
	clean(t, fs)
	if k := files["vars/all.sops.yaml"].Keys; !slices.Equal(k, []string{"db_password", "nested"}) {
		t.Errorf("keys: %v", k)
	}
	if r := files["secrets/app.enc.env"].Recipients; !slices.Equal(r, []string{"age1aaa", "age1bbb"}) {
		t.Errorf("recipients: %v", r)
	}
	if inv[0].Changed != nil {
		t.Errorf("changed should be null without dates")
	}
}

func TestSopsRules(t *testing.T) {
	two := "sops_age__list_0__map_recipient=age1aaa\nsops_age__list_1__map_recipient=age1bbb\nsops_mac=ENC[y]\n"
	yamlTail := "sops:\n    age:\n        - recipient: age1aaa\n    mac: ENC[z]\n"
	cases := []struct {
		name, id, text string
		c              sopsCase
	}{
		{"not encrypted", "sops.unencrypted", "secrets/new.enc.env", sopsCase{
			paths:    []string{"secrets/app.enc.env", "secrets/new.enc.env", "vars/all.sops.yaml"},
			contents: map[string]string{"secrets/app.enc.env": defaultContents["secrets/app.enc.env"], "vars/all.sops.yaml": defaultContents["vars/all.sops.yaml"], "secrets/new.enc.env": "NEW_TOKEN=plain\n"}}},
		{"no rule", "sops.no-rule", "other.yaml", sopsCase{paths: []string{"other.yaml"}, marked: []string{"other.yaml"},
			contents: map[string]string{"other.yaml": "db_password: ENC[x]\n" + yamlTail}}},
		{"recipients differ", "sops.recipients", "secrets/app.enc.env", sopsCase{paths: []string{"secrets/app.enc.env"},
			contents: map[string]string{"secrets/app.enc.env": "API_TOKEN=ENC[x]\nsops_age__list_0__map_recipient=age1aaa\nsops_mac=ENC[y]\n"}}},
		{"plain value", "sops.plain", "secrets/app.enc.env: ADDED_BY_HAND", sopsCase{paths: []string{"secrets/app.enc.env"},
			contents: map[string]string{"secrets/app.enc.env": "API_TOKEN=ENC[x]\nADDED_BY_HAND=plain\n" + two}}},
		{"plain value under encrypted_regex", "sops.plain", "vars/all.sops.yaml: db_password", sopsCase{paths: []string{"vars/all.sops.yaml"},
			contents: map[string]string{"vars/all.sops.yaml": "db_password: hunter2\napi_password: ENC[x]\nsops:\n    age:\n        - recipient: age1aaa\n    encrypted_regex: password\n    mac: ENC[z]\n"}}},
		{"plain value nested", "sops.plain", "vars/all.sops.yaml: db", sopsCase{paths: []string{"vars/all.sops.yaml"},
			contents: map[string]string{"vars/all.sops.yaml": "db:\n    user: ENC[x]\n    port: 5432\n" + yamlTail}}},
		{"plain value in a repeated key", "sops.plain", "API_TOKEN", sopsCase{paths: []string{"secrets/app.enc.env"},
			contents: map[string]string{"secrets/app.enc.env": "API_TOKEN=ENC[x]\nAPI_TOKEN=plain\n" + two}}},
		{"unsupported format", "sops.unsupported", "secrets/app.enc.ini", sopsCase{paths: []string{"secrets/app.enc.ini"}, marked: []string{"secrets/app.enc.ini"},
			contents: map[string]string{"secrets/app.enc.ini": "[sops]\nmac = ENC[x]\n"}}},
		{"unreadable", "sops.unreadable", "vars/all.sops.yaml", sopsCase{paths: []string{"vars/all.sops.yaml"},
			contents: map[string]string{"vars/all.sops.yaml": "- a\n- b\n"}}},
		{"path_regex no regex", "sops.config", "path_regex is not a regular expression (RE2): (?!public)", sopsCase{
			config: "creation_rules: [{ path_regex: '(?!public)', age: age1aaa }]\n", paths: []string{"README.md"}}},
		{"rules no list", "sops.config", "creation_rules must be a list", sopsCase{
			config: "creation_rules: { first: { age: age1aaa } }\n", paths: []string{"README.md"}}},
		{"rule no map", "sops.config", "creation_rules[0] must be a map, with a text as path_regex", sopsCase{
			config: "creation_rules: ['secrets/.*']\n", paths: []string{"README.md"}}},
		{"plain value nested under encrypted_regex", "sops.plain", "vars/all.sops.yaml: data", sopsCase{paths: []string{"vars/all.sops.yaml"},
			contents: map[string]string{"vars/all.sops.yaml": "data:\n    thing_unencrypted: plain\n    other: ENC[x]\nsops:\n    age:\n        - recipient: age1aaa\n    encrypted_regex: ^data$\n    mac: ENC[z]\n"}}},
		{"plain boolean under encrypted_suffix", "sops.plain", "vars/all.sops.yaml: db_secret", sopsCase{paths: []string{"vars/all.sops.yaml"},
			contents: map[string]string{"vars/all.sops.yaml": "db_secret: true\nhost: db.example.org\nsops:\n    age:\n        - recipient: age1aaa\n    encrypted_suffix: _secret\n    mac: ENC[z]\n"}}},
		{"plain value outside unencrypted_regex", "sops.plain", "vars/all.sops.yaml: db_password", sopsCase{paths: []string{"vars/all.sops.yaml"},
			contents: map[string]string{"vars/all.sops.yaml": "host: db.example.org\ndb_password: hunter2\nsops:\n    age:\n        - recipient: age1aaa\n    unencrypted_regex: ^host$\n    mac: ENC[z]\n"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, fs := runSops(t, tc.c)
			fails(t, fs, tc.id, tc.text)
		})
	}
}

func TestSopsOnPurpose(t *testing.T) {
	check := func(name string, c sopsCase, want map[string][]string, plain map[string][]string) {
		t.Run(name, func(t *testing.T) {
			files, _, fs := runSops(t, c)
			clean(t, fs)
			for p, k := range want {
				if !slices.Equal(files[p].Keys, k) {
					t.Errorf("%s keys: got %v, want %v", p, files[p].Keys, k)
				}
			}
			for p, k := range plain {
				if !slices.Equal(files[p].Plain, k) {
					t.Errorf("%s plain: got %v, want %v", p, files[p].Plain, k)
				}
			}
		})
	}
	yamlTail := "sops:\n    age:\n        - recipient: age1aaa\n    mac: ENC[z]\n"
	check("partial encryption is fine", sopsCase{paths: []string{"vars/all.sops.yaml"},
		contents: map[string]string{"vars/all.sops.yaml": "db_password: ENC[x]\ndb_host: db.example.org\nsops:\n    age:\n        - recipient: age1aaa\n    encrypted_regex: password\n    mac: ENC[z]\n"}},
		map[string][]string{"vars/all.sops.yaml": {"db_password"}}, map[string][]string{"vars/all.sops.yaml": {"db_host"}})
	check("plain on purpose", sopsCase{paths: []string{"secrets/app.enc.env", "vars/all.sops.yaml"}, contents: map[string]string{
		"secrets/app.enc.env": "API_TOKEN=ENC[x]\nEMPTY=\nHOST_unencrypted=db.example.org\nsops_age__list_0__map_recipient=age1aaa\nsops_age__list_1__map_recipient=age1bbb\nsops_mac=ENC[y]\n",
		"vars/all.sops.yaml":  "db_password: ENC[x]\nempty: \"\"\nnothing: null\ndb:\n    user: ENC[y]\n    host_unencrypted: db.example.org\n" + yamlTail}},
		map[string][]string{"secrets/app.enc.env": {"API_TOKEN", "EMPTY"}, "vars/all.sops.yaml": {"db", "db_password", "empty", "nothing"}},
		map[string][]string{"secrets/app.enc.env": {"HOST_unencrypted"}})
	check("encrypted by comment", sopsCase{paths: []string{"vars/all.sops.yaml"},
		contents: map[string]string{"vars/all.sops.yaml": "db_password: ENC[x]\ndb_host: db.example.org\nsops:\n    age:\n        - recipient: age1aaa\n    encrypted_comment_regex: secret\n    mac: ENC[z]\n"}},
		map[string][]string{"vars/all.sops.yaml": {"db_host", "db_password"}}, nil)
	check("dotenv keys", sopsCase{paths: []string{"secrets/app.enc.env"}, contents: map[string]string{
		"secrets/app.enc.env": "# a comment=not a key\r\nexport EXPORTED=ENC[x]\r\n1NUM=ENC[x]\r\nWITH SPACE=ENC[x]\r\nlower.case-key=ENC[a=b]\r\nsops_age__list_0__map_recipient=age1aaa\r\nsops_age__list_1__map_recipient=age1bbb\r\nsops_mac=ENC[y]\r\n"}},
		map[string][]string{"secrets/app.enc.env": {"1NUM", "WITH SPACE", "export EXPORTED", "lower.case-key"}}, nil)
	check("json file", sopsCase{config: `{"creation_rules": [{"path_regex": "\\.enc\\.json$", "age": ["age1aaa", "age1bbb"]}]}`, paths: []string{"app.enc.json"},
		contents: map[string]string{"app.enc.json": "{\n\t\"token\": \"ENC[x]\",\n\t\"sops\": {\"age\": [{\"recipient\": \"age1bbb\"}, {\"recipient\": \"age1aaa\"}], \"mac\": \"ENC[z]\"}\n}\n"}},
		map[string][]string{"app.enc.json": {"token"}}, nil)
	check("infinity", sopsCase{paths: []string{"vars/all.sops.yaml"},
		contents: map[string]string{"vars/all.sops.yaml": "db_password: ENC[x]\ntimeout_unencrypted: .inf\n" + yamlTail}},
		map[string][]string{"vars/all.sops.yaml": {"db_password"}}, nil)
	check("plain on purpose by other settings", sopsCase{config: "creation_rules: [{ path_regex: '\\.sops\\.yaml$', age: age1aaa }]\n",
		paths: []string{"a.sops.yaml", "b.sops.yaml", "c.sops.yaml"}, contents: map[string]string{
			"a.sops.yaml": "db_secret: ENC[x]\nhost: db.example.org\nsops:\n    age:\n        - recipient: age1aaa\n    encrypted_suffix: _secret\n    mac: ENC[z]\n",
			"b.sops.yaml": "db_password: ENC[x]\ndb:\n    user: ENC[y]\n    \"host_<p>\": db.example.org\nsops:\n    age:\n        - recipient: age1aaa\n    unencrypted_suffix: _<p>\n    mac: ENC[z]\n",
			"c.sops.yaml": "db_password: ENC[x]\nnote_unencrypted: 'a value looks like \"ENC[AES256_GCM,...]\"'\n" + yamlTail}},
		map[string][]string{"a.sops.yaml": {"db_secret"}, "b.sops.yaml": {"db", "db_password"}, "c.sops.yaml": {"db_password"}}, nil)
}

func TestSopsRecipientsAndRules(t *testing.T) {
	// Several key groups: a rule's own age next to key groups is ignored.
	files, _, fs := runSops(t, sopsCase{
		config: "creation_rules:\n  - { path_regex: '\\.enc\\.env$', age: age1ignored, key_groups: [ { age: [age1aaa] }, { age: [age1bbb, age1ccc] } ] }\n  - { path_regex: '\\.sops\\.yaml$', key_groups: [ { age: [age1aaa] }, { age: [age1bbb] } ] }\n",
		paths:  []string{"secrets/app.enc.env", "vars/all.sops.yaml"},
		contents: map[string]string{
			"secrets/app.enc.env": "API_TOKEN=ENC[x]\nsops_key_groups__list_0__map_age__list_0__map_recipient=age1aaa\nsops_key_groups__list_1__map_age__list_0__map_recipient=age1bbb\nsops_key_groups__list_1__map_age__list_1__map_recipient=age1ccc\nsops_mac=ENC[y]\n",
			"vars/all.sops.yaml":  "db_password: ENC[x]\nsops:\n    key_groups:\n        - age:\n            - recipient: age1aaa\n        - age:\n            - recipient: age1bbb\n    mac: ENC[z]\n",
		},
	})
	clean(t, fs)
	if !slices.Equal(files["secrets/app.enc.env"].Recipients, []string{"age1aaa", "age1bbb", "age1ccc"}) || !slices.Equal(files["vars/all.sops.yaml"].Recipients, []string{"age1aaa", "age1bbb"}) {
		t.Errorf("key groups: %v", files)
	}
	// Key groups without an age recipient: the rule's own age is still ignored.
	files, _, fs = runSops(t, sopsCase{
		config:   "creation_rules: [{ path_regex: '\\.sops\\.yaml$', age: age1stray, key_groups: [ { pgp: [ABCDEF] } ] }]\n",
		paths:    []string{"vars/all.sops.yaml"},
		contents: map[string]string{"vars/all.sops.yaml": "db_password: ENC[x]\nsops:\n    pgp:\n        - fp: ABCDEF\n    mac: ENC[z]\n"},
	})
	clean(t, fs)
	if len(files["vars/all.sops.yaml"].Recipients) != 0 {
		t.Errorf("key groups without age: %v", files)
	}
	// A rule without path_regex matches everything, but makes no file one that
	// must be encrypted; .sops.yaml never is one, and an empty path_regex is none.
	_, _, fs = runSops(t, sopsCase{config: "creation_rules: [{ age: age1aaa }]\n", paths: []string{"README.md", "anything.yaml"}, marked: []string{"anything.yaml"},
		contents: map[string]string{"anything.yaml": "db_password: ENC[x]\nsops:\n    age:\n        - recipient: age1aaa\n    mac: ENC[z]\n"}})
	clean(t, fs)
	files, _, fs = runSops(t, sopsCase{config: "creation_rules: [{ path_regex: '\\.ya?ml$', age: age1aaa }, { path_regex: '', age: age1bbb }]\n",
		paths:    []string{".sops.yaml", "README.md", "vars/all.sops.yaml"},
		contents: map[string]string{"vars/all.sops.yaml": "db_password: ENC[x]\nsops:\n    age:\n        - recipient: age1aaa\n    mac: ENC[z]\n"}})
	clean(t, fs)
	if len(files) != 1 {
		t.Errorf("rules that would cover everything: %v", files)
	}
	// Gaps where values belong fail a rule, not the evaluation.
	files, _, _ = runSops(t, sopsCase{config: "creation_rules: [{ path_regex: '\\.sops\\.yaml$', age: null, key_groups: null }, { path_regex: '(?!public)' }]\n",
		paths: []string{"a.sops.yaml", "b.sops.yaml", "c.sops.yaml", "d.sops.yaml"}, marked: []string{"e.ini"},
		contents: map[string]string{
			"a.sops.yaml": "db_password: plain\nsops:\n    age: null\n    mac: ENC[z]\n",
			"b.sops.yaml": "db_password: ENC[x]\nsops:\n    age: [age1aaa]\n    mac: ENC[z]\n",
			"c.sops.yaml": "- a\n",
		}})
	if len(files) != 2 || files["a.sops.yaml"].Format == "" || files["b.sops.yaml"].Format == "" {
		t.Errorf("gaps: %v", files)
	}
	files, _, _ = runSops(t, sopsCase{config: "creation_rules: null\n", paths: []string{"README.md"}})
	if len(files) != 0 {
		t.Errorf("no rules at all: %v", files)
	}
}

// A file whose values the kit would not all see is unreadable, with the
// reason: a key twice (only one value would be checked), a second document,
// a merge key; in JSON too, also where YAML can't read it.
func TestSopsUnreadableShapes(t *testing.T) {
	enc := "sops:\n    age:\n        - recipient: age1aaa\n    mac: ENC[z]\n"
	for name, c := range map[string]struct{ content, text string }{
		"duplicate": {"db_password: ENC[x]\ndb_password: plain\n" + enc, "a key is stated twice: db_password"},
		"documents": {"db_password: ENC[x]\n" + enc + "---\nleaked: plain\n", "a second document at line 6"},
		"merge":     {"base: &b\n    a: ENC[x]\nother:\n    <<: *b\n    b: plain\n" + enc, "merge keys"},
		"json":      {`{"db_password": "ENC[x]", "db_password": "plain", "sops": {"age": [{"recipient": "age1aaa"}], "mac": "ENC[z]"}}`, "a key is stated twice: db_password"},
	} {
		t.Run(name, func(t *testing.T) {
			path := "vars/all.sops.yaml"
			if strings.HasPrefix(name, "json") {
				path = "vars/all.sops.json"
			}
			config := defaultConfig + "  - { path_regex: 'vars/.*\\.sops\\.json$', age: age1aaa }\n"
			_, _, fs := runSops(t, sopsCase{config: config, paths: []string{path}, contents: map[string]string{path: c.content}})
			fails(t, fs, "sops.unreadable", c.text)
		})
	}
}

// A bare value YAML readers disagree on is no reason to refuse a SOPS file.
func TestSopsAmbiguousIsFine(t *testing.T) {
	path := "vars/all.sops.yaml"
	content := "db_password: ENC[x]\nenabled_unencrypted: yes\nsops:\n    age:\n        - recipient: age1aaa\n    mac: ENC[z]\n"
	_, _, fs := runSops(t, sopsCase{paths: []string{path}, contents: map[string]string{path: content}})
	clean(t, fs)
}

// .sops.yaml with a key twice: SOPS refuses it, so the kit does too.
func TestSopsConfigDuplicate(t *testing.T) {
	_, _, fs := runSops(t, sopsCase{config: defaultConfig + "creation_rules: []\n", paths: []string{"secrets/app.enc.env"}, contents: defaultContents})
	fails(t, fs, "sops.config", "a key is stated twice: creation_rules")
}
