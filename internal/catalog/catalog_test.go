package catalog

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Radiant-Garden/iac-kit/internal/kittest"
	"github.com/Radiant-Garden/iac-kit/internal/rule"
)

var examples = filepath.Join(kittest.Repo(), "examples", "catalog")

func TestInvalid(t *testing.T) {
	fired := kittest.Invalid(t, filepath.Join(examples, "invalid"), func(file string) []*rule.Finding {
		return Load(file).Findings.Findings
	})
	kittest.Complete(t, "catalog.", fired)
	kittest.Complete(t, "read", fired)
	kittest.Complete(t, "schema.", fired)
}

// The model of the example equals expected.json, which is checked by hand
// against the rules, not taken over from the program unread.
func TestModel(t *testing.T) {
	res := Load(filepath.Join(examples, "catalog.yml"))
	if !res.OK() {
		t.Fatalf("the example breaks rules: %v", res.Findings.Findings)
	}
	got, err := json.Marshal(res.Model)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join(examples, "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	if a, b := canonical(t, got), canonical(t, want); !bytes.Equal(a, b) {
		t.Errorf("the model differs from expected.json:\n got: %s\nwant: %s", a, b)
	}
}

func canonical(t *testing.T, data []byte) []byte {
	t.Helper()
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Every rule of the core and of the features has its place in the report,
// once; a rule left out would be reported last, out of the order.
func TestReportOrder(t *testing.T) {
	seen := map[string]int{}
	for _, r := range reportOrder {
		seen[r.ID]++
	}
	for _, r := range rule.All() {
		if strings.HasPrefix(r.ID, "catalog.") && seen[r.ID] != 1 {
			t.Errorf("%s is in reportOrder %d times", r.ID, seen[r.ID])
		}
	}
	if len(seen) != len(reportOrder) {
		t.Errorf("reportOrder names a rule twice")
	}
}
