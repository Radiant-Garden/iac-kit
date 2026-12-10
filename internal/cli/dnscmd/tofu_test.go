package dnscmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Radiant-Garden/iac-kit/internal/catalog"
	"github.com/Radiant-Garden/iac-kit/internal/cli"
)

func TestTofu(t *testing.T) {
	res := catalog.Load(filepath.Join(examples, "catalog", "catalog.yml"))
	model, _ := cli.Marshal(cli.Plain(res.Model))
	q := map[string]string{"file": filepath.Join(examples, "dns", "records.yml"), "catalog": string(model), "form": "1"}
	out, err := Tofu(q)
	if err != nil || out["ok"] != "true" || out["errors"] != "" {
		t.Fatal(out["errors"], err)
	}
	want, _ := os.ReadFile(filepath.Join(examples, "dns", "expected.json"))
	var a, b any
	json.Unmarshal([]byte(out["model"]), &a)
	json.Unmarshal(want, &b)
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Errorf("the model differs from expected.json")
	}
	q["form"] = "2"
	if _, err := Tofu(q); err == nil || !strings.Contains(err.Error(), "form") {
		t.Errorf("a model of another form is refused: %v", err)
	}
	q["form"] = "1"
	q["file"] = filepath.Join(examples, "dns", "invalid", "cname-and-other.yml")
	out, err = Tofu(q)
	if err != nil || out["ok"] != "false" || !strings.Contains(out["errors"], "DNS: a name with a CNAME has no other record") || !strings.Contains(out["errors"], "cname-and-other.yml:") {
		t.Errorf("a broken file is a verdict that names the rule, file and line: %v, %v", out, err)
	}
	q["file"] = filepath.Join(examples, "dns", "nope.yml")
	if out, err = Tofu(q); err != nil || out["ok"] != "false" || !strings.Contains(out["errors"], "not found") {
		t.Errorf("a missing file is a verdict: %v, %v", out, err)
	}
}
