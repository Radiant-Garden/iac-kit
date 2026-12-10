package source

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/Radiant-Garden/iac-kit/schema"
)

// Every schema compiles, and every pattern in it compiles with Go's regular
// expressions, because rules read their patterns from the schema.
func TestSchemas(t *testing.T) {
	names, err := fs.Glob(schema.Files, "*.schema.json")
	if err != nil || len(names) != 3 {
		t.Fatalf("expected three schema files, got %v (%v)", names, err)
	}
	for _, n := range names {
		s, err := LoadSchema(n)
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		var walk func(v any, at string)
		walk = func(v any, at string) {
			switch x := v.(type) {
			case map[string]any:
				for k, c := range x {
					if p, ok := c.(string); ok && k == "pattern" {
						if _, err := regexp.Compile(p); err != nil {
							t.Errorf("%s%s/pattern does not compile in Go: %v", n, at, err)
						}
					}
					walk(c, at+"/"+k)
				}
			case []any:
				for _, c := range x {
					walk(c, at)
				}
			}
		}
		walk(s.Raw(), "#")
	}
}

func TestScalars(t *testing.T) {
	src := "a: yes\nb: 010\nc: 2027-06-01\nd: ~\ne:\nf: 1_000\ng: 'yes'\nh: 1.10\ni: 42\nj: true\nk: off\nl: 0x1F\nm: 1e3\ns: 1.5e3\no: -.5\np: 1.5e+3\nq: .5\nr: e5\n"
	root, problems := Parse("t.yml", []byte(src))
	kinds := map[string]Kind{"a": String, "b": String, "c": String, "d": Null, "e": Null, "f": String, "g": String, "h": Float, "i": Int, "j": Bool, "k": String, "l": Int,
		"m": Float, "s": Float, "o": Float, "p": Float, "q": Float, "r": String}
	for k, want := range kinds {
		if got := root.Get(k).Kind; got != want {
			t.Errorf("%s: kind %v, want %v", k, got, want)
		}
	}
	if got := root.Get("h").Text; got != "1.10" {
		t.Errorf("a scalar keeps its text as written: got %q", got)
	}
	var ambiguous []string
	for _, p := range problems {
		if p.Rule == "read.ambiguous" {
			ambiguous = append(ambiguous, p.Path.String())
		}
	}
	// 1e3, 1.5e3 and -.5 are numbers to YAML 1.2 and text to YAML 1.1.
	if got := strings.Join(ambiguous, ","); got != "a,b,f,k,m,s,o" {
		t.Errorf("ambiguous values: got %s, want a,b,f,k,m,s,o", got)
	}
}

func TestDuplicateKey(t *testing.T) {
	_, problems := Parse("t.yml", []byte("a:\n  b: 1\n  b: 2\n"))
	if len(problems) != 1 || problems[0].Rule != "read.duplicate" || problems[0].Text != "a.b" {
		t.Errorf("got %v", problems)
	}
}

func TestBroken(t *testing.T) {
	root, problems := Parse("t.yml", []byte("a: [\n"))
	if root != nil || len(problems) != 1 || problems[0].Rule != "read" {
		t.Errorf("got %v, %v", root, problems)
	}
}

func TestJSONDuplicate(t *testing.T) {
	for text, want := range map[string]string{
		`{"a": 1, "b": {"c": 1, "c": 2}}`:     "c",
		`{"a": [{"x": 1}, {"x": 1, "x": 2}]}`: "x",
		`{"a": 1, "b": {"a": 1}}`:             "",
		`not json`:                            "",
	} {
		if got := jsonDuplicate([]byte(text)); got != want {
			t.Errorf("%s: got %q, want %q", text, got, want)
		}
	}
}

// A second document is a problem, whether it can be read or not; a trailing
// separator alone is none.
func TestDocuments(t *testing.T) {
	for src, want := range map[string]string{
		"a: 1\n---\nb: 2\n": "a second document at line 2",
		"a: 1\n---\nb: [\n": "a second document, which can't be read either",
		"---\na: 1\n":       "",
		"a: 1\n---\n":       "",
		"a: 1\n...\n":       "",
		"a: 1\n---\n# x\n":  "",
	} {
		root, problems := Parse("t.yml", []byte(src))
		if root == nil || root.Get("a").Text != "1" {
			t.Errorf("%q: the first document must still be read, got %v", src, root)
		}
		var got string
		for _, p := range problems {
			if p.Rule == "read.documents" {
				got = p.Text
			}
		}
		if !strings.HasPrefix(got, want) || (want == "" && got != "") {
			t.Errorf("%q: got %q, want %q", src, got, want)
		}
	}
}

// What the reader refuses, each named where it is; the top of the file is
// "the top level".
func TestReadRules(t *testing.T) {
	deep := strings.Repeat("[", 70) + strings.Repeat("]", 70)
	for src, want := range map[string]Problem{
		"<<: {a: 1}\n":       {Rule: "read.merge", Text: "the top level"},
		"a:\n  <<: {b: 1}\n": {Rule: "read.merge", Text: "a"},
		"? [a]\n: 1\n":       {Rule: "read.key", Text: "the top level"},
		"a: !thing x\n":      {Rule: "read.tag", Text: "a (!thing)"},
		"a: " + deep + "\n":  {Rule: "read.depth"},
	} {
		_, problems := Parse("t.yml", []byte(src))
		if len(problems) != 1 || problems[0].Rule != want.Rule || !strings.HasPrefix(problems[0].Text, want.Text) {
			t.Errorf("%q: got %v, want %v", src, problems, want)
		}
	}
}

// ParseYAMLOrJSON reads JSON that YAML refuses (an escaped slash, a tab
// before the first brace), and refuses a key twice there.
func TestYAMLOrJSON(t *testing.T) {
	root, problems := ParseYAMLOrJSON("t.json", []byte("\t{\"a\": \"x\\/y\"}"))
	if root == nil || root.Get("a").Text != "x/y" || len(problems) != 0 {
		t.Errorf("JSON YAML can't take: got %v, %v", root, problems)
	}
	root, problems = ParseYAMLOrJSON("t.json", []byte("\t{\"a\": \"x\\/y\", \"a\": 2}"))
	if root != nil || len(problems) != 1 || problems[0].Rule != "read.duplicate" || problems[0].Text != "a" {
		t.Errorf("a key twice: got %v, %v", root, problems)
	}
}

// The net: a rejected key name is found in every map that has it, also when
// the validator's location for it is wrong; anyOf says why; a text where a
// map belongs is a problem of shape, in words an author knows.
func TestNet(t *testing.T) {
	s, err := LoadSchema("catalog.v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	root, _ := Parse("t.yml", []byte(`schema: 1
site: x
apps:
  a: {sign_in: {roles: {Bad: x}}}
  b: {sign_in: {roles: {ok: y}}}
  c: {sign_in: {roles: {Bad: z}}}
`))
	var names, shape []string
	for _, p := range s.Check(root) {
		if strings.Contains(p.Text, "the name Bad") {
			names = append(names, p.Path.String())
		}
		if p.Shape {
			shape = append(shape, p.Text)
		}
	}
	if got := strings.Join(names, ","); got != "apps.a.sign_in.roles.Bad,apps.c.sign_in.roles.Bad" {
		t.Errorf("rejected names: got %s", got)
	}
	if got := strings.Join(shape, ","); got != "site: is a text, must be a map" {
		t.Errorf("shape: got %s", got)
	}

	d, err := LoadSchema("dns.v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	root, _ = Parse("t.yml", []byte("schema: 1\naddresses:\n  x: {a: 7}\n"))
	var texts []string
	for _, p := range d.Check(root) {
		texts = append(texts, p.Text)
	}
	if got := strings.Join(texts, " | "); !strings.Contains(got, "addresses.x.a: fits none of the allowed forms: ") || strings.Contains(got, "'anyOf'") {
		t.Errorf("anyOf: got %s", got)
	}
}
