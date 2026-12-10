package source

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
	"golang.org/x/text/language"
	"golang.org/x/text/message"

	"github.com/Radiant-Garden/iac-kit/schema"
)

// Schema is one of the kit's schema files, compiled.
type Schema struct {
	name string
	raw  map[string]any
	sch  *jsonschema.Schema
}

var (
	schemaMu    sync.Mutex
	schemaCache = map[string]*Schema{}
)

// LoadSchema compiles a schema file carried in the program, e.g.
// "catalog.v1.schema.json".
func LoadSchema(name string) (*Schema, error) {
	schemaMu.Lock()
	defer schemaMu.Unlock()
	if s, ok := schemaCache[name]; ok {
		return s, nil
	}
	data, err := schema.Files.ReadFile(name)
	if err != nil {
		return nil, err
	}
	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(data)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	url := "kit:///" + name
	c := jsonschema.NewCompiler()
	if err := c.AddResource(url, doc); err != nil {
		return nil, err
	}
	sch, err := c.Compile(url)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	s := &Schema{name: name, raw: raw, sch: sch}
	schemaCache[name] = s
	return s, nil
}

// Raw is the schema as written, to read a constant from it.
func (s *Schema) Raw() map[string]any { return s.raw }

// Def returns the value at a JSON pointer in the schema ("/$defs/port/pattern").
func (s *Schema) Def(pointer string) any {
	var cur any = s.raw
	for _, seg := range strings.Split(strings.TrimPrefix(pointer, "/"), "/") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[strings.ReplaceAll(strings.ReplaceAll(seg, "~1", "/"), "~0", "~")]
	}
	return cur
}

// Rules of the schema as a net. The first two say what OpenTofu's modules
// said for unknown and missing keys; the third covers everything no rule of
// the kit has a message of its own for.
const (
	NetUnknown = "schema.unknown"
	NetMissing = "schema.missing"
	NetOther   = "schema.other"
)

// Check validates a tree and returns what the schema rejects, one problem per
// place. Where a value is null where a map belongs, the keys that map would
// require are reported as missing, as the modules did.
func (s *Schema) Check(root *Node) []Problem {
	err := s.sch.Validate(root.Plain())
	if err == nil {
		return nil
	}
	ve, ok := err.(*jsonschema.ValidationError)
	if !ok {
		return []Problem{{Rule: NetOther, Text: err.Error()}}
	}
	var out []Problem
	p := message.NewPrinter(language.English)
	names := map[string]bool{}
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		at := Path(append([]string{}, e.InstanceLocation...))
		switch k := e.ErrorKind.(type) {
		case *kind.Group, *kind.AllOf, *kind.Reference, *kind.Schema:
			for _, c := range e.Causes {
				walk(c)
			}
			return
		case *kind.AdditionalProperties:
			for _, prop := range k.Properties {
				out = append(out, Problem{Rule: NetUnknown, Text: at.Child(prop).String(), Path: at.Child(prop)})
			}
			return
		case *kind.Required:
			for _, m := range k.Missing {
				out = append(out, Problem{Rule: NetMissing, Text: at.Child(m).String(), Path: at.Child(m)})
			}
			return
		case *kind.Type:
			if k.Got == "null" && contains(k.Want, "object") {
				if req := s.requiredAt(e.SchemaURL); len(req) > 0 {
					for _, m := range req {
						out = append(out, Problem{Rule: NetMissing, Text: at.Child(m).String(), Path: at.Child(m)})
					}
					return
				}
			}
		case *kind.PropertyNames:
			// jsonschema v6.0.3 gives these a location that shares a buffer
			// the validator overwrites later; the maps are found below.
			names[k.Property] = true
			return
		}
		shape := len(at) == 0
		if k, ok := e.ErrorKind.(*kind.Type); ok && (contains(k.Want, "object") || contains(k.Want, "array")) {
			shape = true
		}
		out = append(out, Problem{Rule: NetOther, Text: where(at) + ": " + describe(e, p), Path: at, Shape: shape})
	}
	walk(ve)
	// The validator walks maps in no fixed order; a message names its places
	// map by map in the order of their paths, the same on every run, and the
	// keys of one map in the schema's order.
	parent := func(p Path) string {
		if len(p) == 0 {
			return ""
		}
		return p[:len(p)-1].String()
	}
	slices.SortStableFunc(out, func(a, b Problem) int { return strings.Compare(parent(a.Path), parent(b.Path)) })
	for _, name := range sortedKeys(names) {
		for _, at := range s.rejectedName(root, name) {
			out = append(out, Problem{Rule: NetOther, Text: fmt.Sprintf("%s: the name %s is not allowed here", where(at), name), Path: at.Child(name)})
		}
	}
	return out
}

// rejectedName finds the maps whose key name the schema rejects. Every map
// that has the key is a candidate; with more than one, each is taken out of
// the file in turn, and it is one of them when the schema then rejects the
// name fewer times.
func (s *Schema) rejectedName(root *Node, name string) []Path {
	var candidates []Path
	var find func(n *Node)
	find = func(n *Node) {
		if n == nil {
			return
		}
		if n.IsMap() && n.Has(name) {
			candidates = append(candidates, n.Path)
		}
		for _, v := range n.Vals {
			find(v)
		}
		for _, it := range n.Items {
			find(it)
		}
	}
	find(root)
	if len(candidates) <= 1 {
		return candidates
	}
	all := s.countName(root.Plain(), name)
	var out []Path
	for _, c := range candidates {
		v := root.Plain()
		if m, ok := plainAt(v, c).(map[string]any); ok {
			delete(m, name)
		}
		if s.countName(v, name) < all {
			out = append(out, c)
		}
	}
	return out
}

// countName is how often the schema rejects a key name, counted as Check
// reports them.
func (s *Schema) countName(v any, name string) int {
	err := s.sch.Validate(v)
	ve, ok := err.(*jsonschema.ValidationError)
	if !ok {
		return 0
	}
	n := 0
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		switch k := e.ErrorKind.(type) {
		case *kind.Group, *kind.AllOf, *kind.Reference, *kind.Schema:
			for _, c := range e.Causes {
				walk(c)
			}
		case *kind.PropertyNames:
			if k.Property == name {
				n++
			}
		}
	}
	walk(ve)
	return n
}

// plainAt is the value at a path in a tree made by Plain.
func plainAt(v any, p Path) any {
	for _, seg := range p {
		switch c := v.(type) {
		case map[string]any:
			v = c[seg]
		case []any:
			i, err := strconv.Atoi(seg)
			if err != nil || i < 0 || i >= len(c) {
				return nil
			}
			v = c[i]
		default:
			return nil
		}
	}
	return v
}

// describe is what the schema says about a value. Of anyOf and oneOf the
// validator says only that they failed; this says why each form does not fit.
func describe(e *jsonschema.ValidationError, p *message.Printer) string {
	switch k := e.ErrorKind.(type) {
	case *kind.AnyOf:
		return "fits none of the allowed forms: " + strings.Join(reasons(e, p), "; or ")
	case *kind.OneOf:
		if len(k.Subschemas) == 0 {
			return "fits none of the allowed forms: " + strings.Join(reasons(e, p), "; or ")
		}
		return "fits more than one of the forms that exclude each other"
	case *kind.Type:
		var want []string
		for _, w := range k.Want {
			want = append(want, typeNames[w])
		}
		return fmt.Sprintf("is %s, must be %s", typeNames[k.Got], strings.Join(want, " or "))
	}
	return e.ErrorKind.LocalizedString(p)
}

// The JSON types as the files' authors know them.
var typeNames = map[string]string{
	"object": "a map", "array": "a list", "string": "a text", "integer": "a whole number",
	"number": "a number", "boolean": "true or false", "null": "empty",
}

// reasons: for each form of an anyOf or a oneOf, why the value does not fit
// it, with the place when it is below the value.
func reasons(e *jsonschema.ValidationError, p *message.Printer) []string {
	base := len(e.InstanceLocation)
	var out []string
	for _, form := range e.Causes {
		var parts []string
		var leaves func(c *jsonschema.ValidationError)
		leaves = func(c *jsonschema.ValidationError) {
			switch c.ErrorKind.(type) {
			case *kind.Group, *kind.AllOf, *kind.Reference, *kind.Schema:
				for _, cc := range c.Causes {
					leaves(cc)
				}
				return
			}
			text := describe(c, p)
			if len(c.InstanceLocation) > base {
				text = Path(c.InstanceLocation[base:]).String() + ": " + text
			}
			parts = append(parts, text)
		}
		leaves(form)
		if s := strings.Join(parts, ", "); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func where(p Path) string {
	if len(p) == 0 {
		return "the file"
	}
	return p.String()
}

func (s *Schema) requiredAt(url string) []string {
	i := strings.Index(url, "#")
	if i < 0 {
		return nil
	}
	m, ok := s.Def(url[i+1:]).(map[string]any)
	if !ok {
		return nil
	}
	var out []string
	if req, ok := m["required"].([]any); ok {
		for _, r := range req {
			if s, ok := r.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
