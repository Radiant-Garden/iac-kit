// Package tree holds what the catalog's core and its features share when
// they read the catalog's tree: lists of texts with their places, grouping in
// the order values come, and constants taken from the schema.
package tree

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Radiant-Garden/iac-kit/internal/rule"
	"github.com/Radiant-Garden/iac-kit/internal/source"
)

// Null stands for a null where a value is required, so that the rule that
// owns it can name it.
const Null = "<null>"

// P builds a path.
func P(segs ...string) source.Path { return source.Path(segs) }

// At is an item of a finding.
func At(text string, path source.Path) rule.Item { return rule.At(text, path) }

// Item of a list of strings: its text ("<null>" for a null or a value that
// is no text), whether it is null, and its path.
type Item struct {
	Text string
	Null bool
	Path source.Path
}

// StrList reads a list of strings. A value that is no list gives nothing.
func StrList(n *source.Node) []Item {
	out := []Item{}
	for _, it := range n.List() {
		s := it.Str()
		if s == nil {
			out = append(out, Item{Text: Null, Null: it.IsNull(), Path: it.Path})
		} else {
			out = append(out, Item{Text: *s, Path: it.Path})
		}
	}
	return out
}

// Texts are the texts of items.
func Texts(items []Item) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.Text
	}
	return out
}

// Strp is a pointer to s.
func Strp(s string) *string { return &s }

// OrNull is the text, or "<null>".
func OrNull(s *string) string {
	if s == nil {
		return Null
	}
	return *s
}

// Grouped collects values by key in the order they come, as OpenTofu's
// grouping `{ for x in xs : x.key => x... }` did; keys come out sorted.
type Grouped[T any] struct {
	keys []string
	By   map[string][]T
}

// Add puts v under k.
func (g *Grouped[T]) Add(k string, v T) {
	if g.By == nil {
		g.By = map[string][]T{}
	}
	if _, ok := g.By[k]; !ok {
		g.keys = append(g.keys, k)
	}
	g.By[k] = append(g.By[k], v)
}

// Sorted are the keys, sorted.
func (g *Grouped[T]) Sorted() []string {
	k := slices.Clone(g.keys)
	slices.Sort(k)
	return k
}

// Distinct keeps the first of each value.
func Distinct(xs []string) []string {
	out := []string{}
	for _, x := range xs {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// IPv4OK: the schema's pattern, and an address Go can read.
func IPv4OK(re *regexp.Regexp, s string) bool {
	if !re.MatchString(s) {
		return false
	}
	_, _, err := net.ParseCIDR(s + "/32")
	return err == nil
}

// Pattern reads a regular expression from the schema.
func Pattern(sch *source.Schema, pointer string) *regexp.Regexp {
	s, ok := sch.Def(pointer).(string)
	if !ok {
		panic("no pattern in the schema at " + pointer)
	}
	return regexp.MustCompile(s)
}

// Enum reads a list of allowed values from the schema.
func Enum(sch *source.Schema, pointer string) []string {
	l, ok := sch.Def(pointer).([]any)
	if !ok {
		panic("no enum in the schema at " + pointer)
	}
	out := make([]string, 0, len(l))
	for _, v := range l {
		out = append(out, fmt.Sprint(v))
	}
	return out
}

// Provider is the item of the rule on providers for one block of site, nil
// when its provider is supported.
func Provider(sch *source.Schema, block string, provider *string) *rule.Item {
	supported := Enum(sch, "/$defs/site/properties/"+block+"/properties/provider/enum")
	if slices.Contains(supported, OrNull(provider)) {
		return nil
	}
	it := At(fmt.Sprintf("site.%s.provider = %s (supported: %s)", block, OrNull(provider), strings.Join(supported, ", ")), P("site", block, "provider"))
	return &it
}

// Num is a number, nil when the value is none.
func Num(n *source.Node) *float64 {
	f, ok := n.Number()
	if !ok {
		return nil
	}
	return &f
}

// FormatNumber writes a number as the modules did.
func FormatNumber(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// NonNil is s, or an empty list for nil.
func NonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
