// Package kittest holds what the tests of every file kind share: the walk over
// examples/*/invalid/ and the check that every rule has an example.
package kittest

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Radiant-Garden/iac-kit/internal/rule"
)

// Repo is the repository's root.
func Repo() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..")
}

// Headers returns the values of "# <name>: " lines of a file.
func Headers(t *testing.T, file, name string) []string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(l, "# "+name+": "); ok {
			out = append(out, v)
		}
	}
	return out
}

// Invalid walks the files of an invalid/ directory. check returns the
// findings of one file. Each file must give exactly the findings its
// "# expect-error:" headers state, one header per finding, matched as a part
// of the message. It returns the rules that fired, for Complete.
func Invalid(t *testing.T, dir string, check func(file string) []*rule.Finding) map[string]bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no invalid examples in %s", dir)
	}
	fired := map[string]bool{}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			want := Headers(t, f, "expect-error")
			if len(want) == 0 {
				t.Fatal("no # expect-error: header")
			}
			got := check(f)
			for _, g := range got {
				fired[g.Rule] = true
			}
			used := make([]bool, len(got))
			for _, w := range want {
				found := false
				for i, g := range got {
					if !used[i] && strings.Contains(g.Message, w) {
						used[i], found = true, true
						break
					}
				}
				if !found {
					t.Errorf("expected a finding with %q, got:\n%s", w, list(got))
				}
			}
			if len(got) != len(want) {
				t.Errorf("expected %d finding(s), got %d:\n%s", len(want), len(got), list(got))
			}
		})
	}
	return fired
}

// Complete checks that every rule whose id starts with prefix fired on some
// invalid example.
func Complete(t *testing.T, prefix string, fired map[string]bool, except ...string) {
	t.Helper()
	for _, r := range rule.All() {
		if !strings.HasPrefix(r.ID, prefix) || fired[r.ID] {
			continue
		}
		skip := false
		for _, e := range except {
			skip = skip || e == r.ID
		}
		if !skip {
			t.Errorf("rule %s (%s) has no invalid example", r.ID, r.Lead)
		}
	}
}

func list(fs []*rule.Finding) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString("  - " + f.Rule + ": " + f.Message + "\n")
	}
	return b.String()
}
