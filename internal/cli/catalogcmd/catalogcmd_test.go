package catalogcmd

import (
	"path/filepath"
	"testing"

	"github.com/Radiant-Garden/iac-kit/internal/kittest"
)

// The printed answer of each command on the example catalog. The text was
// compared with the last bash release's output (equal, JSON with sorted keys).
func TestCommands(t *testing.T) {
	td, _ := filepath.Abs("testdata")
	kittest.Golden(t, filepath.Join(kittest.Repo(), "examples", "catalog"),
		filepath.Join(td, "calls.txt"), filepath.Join(td, "example.golden"),
		"catalog", []string{"-f", "catalog.yml"}, Main)
}
