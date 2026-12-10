package source

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"

	"go.yaml.in/yaml/v3"
)

// Problem is something wrong with a file found while reading it or checking
// it against its schema. Rule says which; Text is the place as a message names
// it. The caller turns problems into findings.
type Problem struct {
	Rule string
	Text string
	Path Path
	// Line where the tree cannot tell it (the second of two equal keys).
	Line int
	// Shape: the schema says the value at Path is of the wrong kind where a
	// map or a list belongs, or something is wrong with the whole file. What
	// rules say about the places below follows from it, so it is reported
	// even when they speak.
	Shape bool
}

// Read reads a YAML file. A file that cannot be parsed gives a nil tree and
// one problem; otherwise every problem is collected and the tree is complete.
func Read(file string) (*Node, []Problem) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, []Problem{{Rule: "read", Text: err.Error()}}
	}
	return Parse(file, data)
}

// Parse reads YAML from memory; file is only used in messages. A file holds
// one document: a second one (after ---) is a problem, not ignored, since
// what is in it would otherwise never be checked.
func Parse(file string, data []byte) (*Node, []Problem) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return nil, []Problem{{Rule: "read", Text: fmt.Sprintf("%s: %v", file, err)}}
	}
	r := &reader{file: file}
	var more yaml.Node
	switch err := dec.Decode(&more); {
	case errors.Is(err, io.EOF):
	case err != nil:
		line := 0
		if m := reErrLine.FindStringSubmatch(err.Error()); m != nil {
			line, _ = strconv.Atoi(m[1])
		}
		r.problems = append(r.problems, Problem{Rule: "read.documents", Text: fmt.Sprintf("a second document, which can't be read either (%v)", err), Line: line})
	case len(more.Content) > 0 && !isEmpty(more.Content[0]):
		r.problems = append(r.problems, Problem{Rule: "read.documents", Text: fmt.Sprintf("a second document at line %d", more.Line), Line: more.Line})
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return &Node{Kind: Null, File: file, Line: 1}, r.problems
	}
	root := r.convert(doc.Content[0], Path{}, 0)
	return root, r.problems
}

// ParseYAMLOrJSON reads a file that is YAML or JSON. YAML may refuse what JSON
// allows (a tab before a key, a very long key); such a file is read as JSON,
// written anew, so it loses its lines. A key twice in it is a problem there
// too, not the last value silently.
func ParseYAMLOrJSON(file string, data []byte) (*Node, []Problem) {
	root, problems := Parse(file, data)
	if root != nil {
		return root, problems
	}
	var v any
	if json.Unmarshal(data, &v) != nil {
		return nil, problems
	}
	if dup := jsonDuplicate(data); dup != "" {
		return nil, []Problem{{Rule: "read.duplicate", Text: dup}}
	}
	again, err := json.Marshal(v)
	if err != nil {
		return nil, problems
	}
	return Parse(file, again)
}

// jsonDuplicate is the first key stated twice in one object of a JSON text,
// "" when there is none (or the text is no JSON).
func jsonDuplicate(data []byte) string {
	dec := json.NewDecoder(bytes.NewReader(data))
	var walk func() string
	walk = func() string {
		t, err := dec.Token()
		if err != nil {
			return ""
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return ""
				}
				k, _ := kt.(string)
				if seen[k] {
					return k
				}
				seen[k] = true
				if d := walk(); d != "" {
					return d
				}
			}
			_, _ = dec.Token()
		case json.Delim('['):
			for dec.More() {
				if d := walk(); d != "" {
					return d
				}
			}
			_, _ = dec.Token()
		}
		return ""
	}
	return walk()
}

var reErrLine = regexp.MustCompile(`line ([0-9]+)`)

// isEmpty: a document that is nothing but a separator (a trailing ---).
func isEmpty(y *yaml.Node) bool {
	return y.Kind == yaml.ScalarNode && y.Tag == "!!null" && y.Value == ""
}

type reader struct {
	file     string
	problems []Problem
}

func (r *reader) problem(rule, text string, p Path) {
	r.problems = append(r.problems, Problem{Rule: rule, Text: text, Path: p})
}

func (r *reader) convert(y *yaml.Node, p Path, depth int) *Node {
	if depth > 64 {
		r.problem("read.depth", p.Place(), p)
		return &Node{Kind: Null, Path: p, File: r.file, Line: y.Line, Col: y.Column}
	}
	if y.Kind == yaml.AliasNode {
		return r.convert(y.Alias, p, depth+1)
	}
	n := &Node{Path: p, File: r.file, Line: y.Line, Col: y.Column}
	switch y.Kind {
	case yaml.MappingNode:
		n.Kind = Map
		seen := map[string]bool{}
		for i := 0; i+1 < len(y.Content); i += 2 {
			ky, vy := y.Content[i], y.Content[i+1]
			if ky.Kind == yaml.ScalarNode && ky.Tag == "!!merge" {
				r.problem("read.merge", p.Place(), p)
				continue
			}
			if ky.Kind != yaml.ScalarNode {
				r.problem("read.key", p.Place(), p)
				continue
			}
			k := r.scalar(ky, p, true)
			if seen[k.Text] {
				r.problems = append(r.problems, Problem{Rule: "read.duplicate", Text: p.Child(k.Text).String(), Path: p.Child(k.Text), Line: ky.Line})
				continue
			}
			seen[k.Text] = true
			v := r.convert(vy, p.Child(k.Text), depth+1)
			// A block map or list starts on the line after its key; a message
			// about it points at the key.
			if (v.Kind == Map || v.Kind == Seq) && vy.Style&yaml.FlowStyle == 0 && vy.Kind != yaml.AliasNode {
				v.Line, v.Col = ky.Line, ky.Column
			}
			n.Keys = append(n.Keys, k)
			n.Vals = append(n.Vals, v)
		}
	case yaml.SequenceNode:
		n.Kind = Seq
		for i, it := range y.Content {
			n.Items = append(n.Items, r.convert(it, p.Child(strconv.Itoa(i)), depth+1))
		}
	case yaml.ScalarNode:
		s := r.scalar(y, p, false)
		s.Path = p
		return s
	}
	return n
}

// YAML 1.2 core schema.
var (
	reNull  = regexp.MustCompile(`^(~|null|Null|NULL|)$`)
	reBool  = regexp.MustCompile(`^(true|True|TRUE|false|False|FALSE)$`)
	reInt   = regexp.MustCompile(`^([-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)$`)
	reFloat = regexp.MustCompile(`^([-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?|[-+]?\.(inf|Inf|INF)|\.(nan|NaN|NAN))$`)
)

// What a reader by YAML 1.1 (Ansible, PyYAML, OpenTofu's yamldecode) takes for
// something else than YAML 1.2 does: booleans by word, octal by a leading
// zero, numbers with underscores, sexagesimal numbers, binary and 1.2 octal.
// Dates are left out: the kit reads them as text either way. Floats are
// compared with reFloat11 below.
var reAmbiguous = regexp.MustCompile(`^(y|Y|yes|Yes|YES|n|N|no|No|NO|on|On|ON|off|Off|OFF|[-+]?0[0-9_]+(\.[0-9_]*)?|[-+]?[0-9][0-9_]*_[0-9_]*(\.[0-9_]*)?|[-+]?[0-9][0-9_]*(:[0-5]?[0-9])+(\.[0-9_]*)?|[-+]?0b[01_]+|0o[0-7]+)$`)

// A float as YAML 1.1 readers take it (PyYAML's resolver): a dot is needed,
// an exponent has a sign. YAML 1.2 also reads 1e3, 1.5e3 and -.5 as numbers,
// which those readers keep as text.
var reFloat11 = regexp.MustCompile(`^([-+]?[0-9][0-9_]*\.[0-9_]*([eE][-+][0-9]+)?|\.[0-9_]+([eE][-+][0-9]+)?|[-+]?\.(inf|Inf|INF)|\.(nan|NaN|NAN))$`)

func (r *reader) scalar(y *yaml.Node, p Path, isKey bool) *Node {
	n := &Node{Text: y.Value, File: r.file, Line: y.Line, Col: y.Column}
	explicit := y.Style&yaml.TaggedStyle != 0
	quoted := y.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0
	n.Quoted = quoted
	switch {
	case explicit:
		switch y.Tag {
		case "!!str":
			n.Kind = String
		case "!!null":
			n.Kind = Null
		case "!!bool":
			n.Kind = Bool
		case "!!int":
			n.Kind = Int
		case "!!float":
			n.Kind = Float
		default:
			r.problem("read.tag", p.Place()+" ("+y.Tag+")", p)
			n.Kind = String
		}
	case quoted:
		n.Kind = String
	default:
		v := y.Value
		switch {
		case reNull.MatchString(v):
			n.Kind = Null
		case reBool.MatchString(v):
			n.Kind = Bool
		case reInt.MatchString(v) && !reAmbiguous.MatchString(v):
			n.Kind = Int
		case reFloat.MatchString(v) && !reAmbiguous.MatchString(v):
			n.Kind = Float
		default:
			n.Kind = String
		}
		if reAmbiguous.MatchString(v) || (n.Kind == Float && !reFloat11.MatchString(v)) {
			where := p
			if isKey {
				where = p.Child(v)
			}
			text := where.Place() + " (" + v + ")"
			if isKey {
				text = where.String() + " (the key)"
			}
			r.problem("read.ambiguous", text, where)
		}
	}
	if isKey && n.Kind == Null {
		n.Kind = String
	}
	return n
}

func sortStrings(s []string) { slices.Sort(s) }
