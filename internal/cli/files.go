package cli

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Radiant-Garden/iac-kit/internal/rule"
)

// TofuFindings is every finding on its own line, with file and line, as a
// plan shows it under "External Program Execution Failed".
func TofuFindings(fs []*rule.Finding) error {
	var b strings.Builder
	for i, f := range fs {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString(f.String())
	}
	return &ExitError{Code: 1, Msg: b.String()}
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
