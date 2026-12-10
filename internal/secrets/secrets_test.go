package secrets

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Radiant-Garden/iac-kit/internal/kittest"
	"github.com/Radiant-Garden/iac-kit/internal/rule"
	"github.com/Radiant-Garden/iac-kit/internal/source"
)

var examples = filepath.Join(kittest.Repo(), "examples", "secrets")

// load checks a register against an inventory (a JSON file) and `also` (a
// JSON file, "" for none).
func load(t *testing.T, register, inventory, also string) (*Model, []*rule.Finding) {
	t.Helper()
	root, problems := source.Read(register)
	if root == nil {
		t.Fatalf("%s can't be read: %v", register, problems)
	}
	var inv []Entry
	if inventory != "" {
		data, err := os.ReadFile(inventory)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &inv); err != nil {
			t.Fatal(err)
		}
	}
	var alsoNode *source.Node
	if also != "" {
		data, err := os.ReadFile(also)
		if err != nil {
			t.Fatal(err)
		}
		alsoNode, _ = source.Parse(also, data)
	}
	set := &rule.Set{Prefix: "Secrets: ", Root: root, File: register}
	set.FromRead(problems)
	m := Check(Input{Root: root, Inventory: inv, Also: alsoNode}, set)
	return m, set.Findings
}

// Every invalid register, against invalid/inventory.json or the inventory its
// "# inventory:" header names, with the `also` its "# also:" header names.
func TestInvalid(t *testing.T) {
	dir := filepath.Join(examples, "invalid")
	fired := kittest.Invalid(t, dir, func(file string) []*rule.Finding {
		inv := filepath.Join(dir, "inventory.json")
		if h := kittest.Headers(t, file, "inventory"); len(h) > 0 {
			inv = filepath.Join(dir, h[0])
		}
		also := ""
		if h := kittest.Headers(t, file, "also"); len(h) > 0 {
			also = filepath.Join(dir, h[0])
		}
		_, fs := load(t, file, inv, also)
		return fs
	})
	kittest.Complete(t, "secrets.", fired)
}

// The model of the example equals expected.json, with the inventory the
// example's SOPS files give (inventory.json).
func TestModel(t *testing.T) {
	m, fs := load(t, filepath.Join(examples, "secrets", "register.yml"), filepath.Join(examples, "inventory.json"), "")
	if len(fs) > 0 {
		t.Fatalf("the example breaks rules: %v", fs)
	}
	got, _ := json.Marshal(map[string]any{"people": m.People, "issuers": m.Issuers, "credentials": m.Credentials})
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
	out, _ := json.Marshal(v)
	return out
}
