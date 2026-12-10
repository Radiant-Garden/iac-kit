package catalog

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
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
