package cli

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Radiant-Garden/iac-kit/internal/rule"
)

// FindingLines are findings one per line, each with file and line.
func FindingLines(fs []*rule.Finding) string {
	var b strings.Builder
	for i, f := range fs {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString(f.String())
	}
	return b.String()
}

// Verdict is the answer to OpenTofu for a file: the program succeeds also
// when the file breaks rules, and says so in ok and errors, so that the
// module checks the verdict with a variable validation and OpenTofu shows
// the kit's message as "Invalid value for variable", not as a failed
// program. Only a fault of the program itself fails it.
func Verdict(errors string, result map[string]string) map[string]string {
	out := map[string]string{"ok": "true", "errors": "", "model": "null"}
	if errors != "" {
		out["ok"], out["errors"] = "false", errors
		return out
	}
	for k, v := range result {
		out[k] = v
	}
	return out
}

// AbsFile makes a path absolute, as messages name it.
func AbsFile(f string) string {
	if a, err := filepath.Abs(f); err == nil {
		return a
	}
	return f
}

// BrokenRules is the message of a file that breaks rules.
func BrokenRules(file, what string, set *rule.Set) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s breaks these rules:", file, what)
	for _, f := range set.Findings {
		fmt.Fprintf(&b, "\n  - %s", strings.TrimPrefix(f.String(), set.Prefix))
	}
	return &ExitError{Code: 1, Msg: b.String()}
}

func Sorted[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func Deref(s *string, def string) string {
	if s == nil {
		return def
	}
	return *s
}

func NonNil[T any](l []T) []T {
	if l == nil {
		return []T{}
	}
	return l
}

// Deref is a string or a default for nil.
