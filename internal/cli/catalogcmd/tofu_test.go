package catalogcmd

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Radiant-Garden/iac-kit/internal/kittest"
)

// The answer to OpenTofu is a verdict: ok with the model, or not ok with
// every broken rule on a line of its own; a broken file is no failure of the
// program.
func TestTofu(t *testing.T) {
	examples := filepath.Join(kittest.Repo(), "examples", "catalog")
	out, err := Tofu(map[string]string{"file": filepath.Join(examples, "catalog.yml")})
	if err != nil || out["ok"] != "true" || out["errors"] != "" || out["form"] != "1" || !strings.HasPrefix(out["model"], "{") {
		t.Fatalf("a valid catalog: %v, %v", out["errors"], err)
	}
	out, err = Tofu(map[string]string{"file": filepath.Join(examples, "invalid", "app-name.yml")})
	if err != nil || out["ok"] != "false" || out["model"] != "null" || !strings.Contains(out["errors"], "Catalog: app names must be DNS labels") || !strings.Contains(out["errors"], "app-name.yml:") {
		t.Errorf("a broken catalog: %v, %v", out, err)
	}
	out, err = Tofu(map[string]string{"file": filepath.Join(examples, "invalid", "app-name.yml"), "shown": "./invalid/../invalid/app-name.yml"})
	if err != nil || !strings.Contains(out["errors"], "(invalid/app-name.yml:") {
		t.Errorf("messages name the file as the root wrote it: %v, %v", out, err)
	}
	out, err = Tofu(map[string]string{"file": filepath.Join(examples, "nope.yml")})
	if err != nil || out["ok"] != "false" || !strings.Contains(out["errors"], "not found") {
		t.Errorf("a missing catalog: %v, %v", out, err)
	}
	if _, err := Tofu(map[string]string{}); err == nil {
		t.Error("a query without file is a fault of the module, not a verdict")
	}
}
