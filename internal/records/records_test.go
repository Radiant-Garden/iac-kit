package records

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Radiant-Garden/iac-kit/internal/catalog"
	"github.com/Radiant-Garden/iac-kit/internal/kittest"
	"github.com/Radiant-Garden/iac-kit/internal/rule"
)

var examples = filepath.Join(kittest.Repo(), "examples", "dns")

func loadCatalog(t *testing.T, file string) *catalog.Model {
	t.Helper()
	res := catalog.Load(file)
	if !res.OK() {
		t.Fatalf("%s breaks rules: %v", file, res.Findings.Findings)
	}
	return res.Model
}

// Every invalid records file gives exactly its expected findings. A
// "# catalog:" header names the catalog to read it with, relative to
// examples/dns; else the example catalog.
func TestInvalid(t *testing.T) {
	def := loadCatalog(t, filepath.Join(kittest.Repo(), "examples", "catalog", "catalog.yml"))
	fired := kittest.Invalid(t, filepath.Join(examples, "invalid"), func(file string) []*rule.Finding {
		cat := def
		if h := kittest.Headers(t, file, "catalog"); len(h) > 0 {
			cat = loadCatalog(t, filepath.Join(examples, h[0]))
		}
		var addrs map[string]RootAddress
		if h := kittest.Headers(t, file, "addresses"); len(h) > 0 {
			if err := json.Unmarshal([]byte(h[0]), &addrs); err != nil {
				t.Fatal(err)
			}
		}
		return Load(file, cat, addrs).Findings.Findings
	})
	kittest.Complete(t, "dns.", fired)
}

// The list of the example equals expected.json, which is checked by hand.
func TestModel(t *testing.T) {
	cat := loadCatalog(t, filepath.Join(kittest.Repo(), "examples", "catalog", "catalog.yml"))
	res := Load(filepath.Join(examples, "records.yml"), cat, nil)
	if !res.OK() {
		t.Fatalf("the example breaks rules: %v", res.Findings.Findings)
	}
	got, _ := json.Marshal(res.Model)
	want, err := os.ReadFile(filepath.Join(examples, "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	if a, b := canonical(t, got), canonical(t, want); !bytes.Equal(a, b) {
		t.Errorf("the list differs from expected.json:\n got: %s\nwant: %s", a, b)
	}
}

func canonical(t *testing.T, data []byte) []byte {
	t.Helper()
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(v)
	return out
}

// An address marked tofu in a zone with mail: none (its value is not known
// here), and what a root gives for it.
func TestAddressesFromTheRoot(t *testing.T) {
	cat := loadCatalog(t, filepath.Join(kittest.Repo(), "examples", "catalog", "catalog.yml"))
	src := []byte("schema: 1\naddresses:\n  web: { a: tofu, aaaa: tofu }\npublic:\n  example.org:\n    mail: none\n    records:\n      www: { to: web }\n  svc.example.org: {}\n  acme.example.com: {}\n")
	res := Parse("t.yml", src, cat, nil)
	if !res.OK() {
		t.Fatalf("breaks rules: %v", res.Findings.Findings)
	}
	if r := res.Model.Records["public/example.org/www/A"]; r.Values != nil || r.To == nil || *r.To != "web" {
		t.Errorf("without a root the record says what it points to: %+v", r)
	}
	res = Parse("t.yml", src, cat, map[string]RootAddress{"web": {A: []string{"203.0.113.5"}, AAAA: []string{"2001:db8:1234::"}}})
	if r := res.Model.Records["public/example.org/www/A"]; r.Values == nil || (*r.Values)[0] != "203.0.113.5" {
		t.Errorf("with a root the record carries its value: %+v", r)
	}
	if len(res.Findings.Findings) != 1 || res.Findings.Findings[0].Rule != "dns.aaaa-network" {
		t.Errorf("the root's network address is refused: %v", res.Findings.Findings)
	}
}
