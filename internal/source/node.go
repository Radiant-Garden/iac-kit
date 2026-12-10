// Package source reads the kit's YAML files into a tree that keeps, for every
// value, where it was written and how.
//
// Scalars are resolved by the YAML 1.2 core schema, which is what editors use
// to check a file against the kit's JSON Schema. A plain scalar keeps its text
// as written: `1.10` stays "1.10" where a rule reads text, and an unquoted
// date stays a date, not a timestamp.
package source

import (
	"fmt"
	"strconv"
	"strings"
)

// Kind is the type of a value after resolution.
type Kind int

const (
	Null Kind = iota
	Bool
	Int
	Float
	String
	Map
	Seq
)

func (k Kind) String() string {
	return [...]string{"null", "boolean", "integer", "number", "string", "map", "list"}[k]
}

// Path names a place in a file, one segment per key or list index.
type Path []string

func (p Path) String() string { return strings.Join(p, ".") }

// Place is the path as a message names it; the top of the file is "the top
// level".
func (p Path) Place() string {
	if len(p) == 0 {
		return "the top level"
	}
	return p.String()
}

// Child is the path one level down.
func (p Path) Child(seg string) Path {
	c := make(Path, len(p), len(p)+1)
	copy(c, p)
	return append(c, seg)
}

// Within says whether p is q or lies below it.
func (p Path) Within(q Path) bool {
	if len(p) < len(q) {
		return false
	}
	for i := range q {
		if p[i] != q[i] {
			return false
		}
	}
	return true
}

// Node is one value of a file.
type Node struct {
	Kind Kind
	// Text is a scalar as written (without quotes); empty for null, map, list.
	Text string
	// Quoted: written in quotes or as a block scalar.
	Quoted bool
	Keys   []*Node // a map's keys, in the order written
	Vals   []*Node // a map's values, parallel to Keys
	Items  []*Node // a list's items
	Line   int
	Col    int
	Path   Path
	File   string
}

// Get returns the value of key in a map, or nil when n is no map or has no
// such key. A key written with a null value returns a node of kind Null.
func (n *Node) Get(key string) *Node {
	if n == nil || n.Kind != Map {
		return nil
	}
	for i, k := range n.Keys {
		if k.Text == key {
			return n.Vals[i]
		}
	}
	return nil
}

// Has says whether key is written in the map, with any value.
func (n *Node) Has(key string) bool { return n.Get(key) != nil }

// IsNull: absent or written as null.
func (n *Node) IsNull() bool { return n == nil || n.Kind == Null }

// IsMap, IsSeq: present and of that kind.
func (n *Node) IsMap() bool { return n != nil && n.Kind == Map }
func (n *Node) IsSeq() bool { return n != nil && n.Kind == Seq }

// KeyNames returns the keys of a map, sorted (as OpenTofu's keys() did), or nil.
func (n *Node) KeyNames() []string {
	if !n.IsMap() {
		return nil
	}
	out := make([]string, len(n.Keys))
	for i, k := range n.Keys {
		out[i] = k.Text
	}
	sortStrings(out)
	return out
}

// Str is a scalar's text; nil for null or absent. A map or list has no text:
// it returns nil, and the schema reports the wrong type.
func (n *Node) Str() *string {
	if n == nil || n.Kind == Null || n.Kind == Map || n.Kind == Seq {
		return nil
	}
	s := n.Text
	return &s
}

// StrOr is Str with a default for null or absent.
func (n *Node) StrOr(def string) string {
	if s := n.Str(); s != nil {
		return *s
	}
	return def
}

// Number returns an integer or a number as float64. ok is false for anything
// else, including text that only looks like a number.
func (n *Node) Number() (float64, bool) {
	if n == nil || (n.Kind != Int && n.Kind != Float) {
		return 0, false
	}
	t := n.Text
	if n.Kind == Int {
		if i, err := strconv.ParseInt(strings.TrimPrefix(t, "+"), 0, 64); err == nil {
			return float64(i), true
		}
	}
	f, err := strconv.ParseFloat(t, 64)
	return f, err == nil
}

// BoolVal returns a boolean; ok is false for anything else.
func (n *Node) BoolVal() (bool, bool) {
	if n == nil || n.Kind != Bool {
		return false, false
	}
	return strings.EqualFold(n.Text, "true"), true
}

// List returns a list's items, or nil when n is no list.
func (n *Node) List() []*Node {
	if !n.IsSeq() {
		return nil
	}
	return n.Items
}

// Plain converts the tree to plain Go values (map[string]any, []any, string,
// float64 or json.Number-like int64, bool, nil), as the JSON Schema sees them.
func (n *Node) Plain() any {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case Null:
		return nil
	case Bool:
		b, _ := n.BoolVal()
		return b
	case Int, Float:
		f, ok := n.Number()
		if !ok {
			return n.Text
		}
		return f
	case String:
		return n.Text
	case Map:
		m := make(map[string]any, len(n.Keys))
		for i, k := range n.Keys {
			m[k.Text] = n.Vals[i].Plain()
		}
		return m
	case Seq:
		l := make([]any, len(n.Items))
		for i, it := range n.Items {
			l[i] = it.Plain()
		}
		return l
	}
	return nil
}

// At finds the node at a path, or nil.
func (n *Node) At(p Path) *Node {
	cur := n
	for _, seg := range p {
		switch {
		case cur.IsMap():
			cur = cur.Get(seg)
		case cur.IsSeq():
			i, err := strconv.Atoi(seg)
			if err != nil || i < 0 || i >= len(cur.Items) {
				return nil
			}
			cur = cur.Items[i]
		default:
			return nil
		}
		if cur == nil {
			return nil
		}
	}
	return cur
}

// Where is "file:line" for messages.
func (n *Node) Where() string {
	if n == nil {
		return ""
	}
	return fmt.Sprintf("%s:%d", n.File, n.Line)
}
