// Package rule holds what every check of the kit has in common: a rule with an
// id and one message, the findings it makes, and the registry of all rules.
//
// A finding names every place that breaks its rule, in one message, as the
// OpenTofu modules did: "unknown keys: apps.wiki.upstrem, site.dsn."
package rule

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/Radiant-Garden/iac-kit/internal/source"
)

// Rule is one check. Lead is the message up to the list of places.
type Rule struct {
	ID   string
	Lead string
	// Sep joins the items of a finding; ", " unless a rule says otherwise.
	Sep string
	// Bare: the message is the lead alone, it names no items.
	Bare bool
}

var registry = map[string]*Rule{}

// Define registers a rule. Ids are unique; a second definition panics.
func Define(id, lead string) *Rule {
	if _, dup := registry[id]; dup {
		panic("rule defined twice: " + id)
	}
	r := &Rule{ID: id, Lead: lead, Sep: ", "}
	registry[id] = r
	return r
}

// Joined sets the separator between items.
func (r *Rule) Joined(sep string) *Rule { r.Sep = sep; return r }

// Alone marks a rule whose message names no items.
func (r *Rule) Alone() *Rule { r.Bare = true; return r }

// All returns every registered rule, sorted by id.
func All() []*Rule {
	out := make([]*Rule, 0, len(registry))
	for _, r := range registry {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Item is one place a finding names: the text the message shows, and where in
// the file it is.
type Item struct {
	Text string
	Path source.Path
	Line int // 0: the line of Path in the file
}

// At is an item for a place.
func At(text string, p source.Path) Item { return Item{Text: text, Path: p} }

// Finding is one broken rule with every place that breaks it.
type Finding struct {
	Rule    string        `json:"rule"`
	Message string        `json:"message"`
	Places  []Place       `json:"places"`
	paths   []source.Path // for overlap with the schema
}

// Place is where a finding points.
type Place struct {
	Path string `json:"path"`
	File string `json:"file"`
	Line int    `json:"line"`
}

// Set collects the findings of one file.
type Set struct {
	// Prefix starts every message: "Catalog: ".
	Prefix string
	// Root finds lines for paths.
	Root     *source.Node
	File     string
	Findings []*Finding
}

// Report adds a finding when there are items; it returns whether it did.
// Items repeated with the same text are named once.
func (s *Set) Report(r *Rule, items ...Item) bool {
	if len(items) == 0 {
		return false
	}
	texts := make([]string, 0, len(items))
	seen := map[string]bool{}
	f := &Finding{Rule: r.ID}
	for _, it := range items {
		if !seen[it.Text] {
			seen[it.Text] = true
			texts = append(texts, it.Text)
		}
		f.addPlace(s, it.Path, it.Line)
	}
	if r.Bare {
		f.Message = s.Prefix + r.Lead + "."
	} else {
		f.Message = s.Prefix + r.Lead + ": " + strings.Join(texts, r.Sep) + "."
	}
	s.Findings = append(s.Findings, f)
	return true
}

// ReportLead is Report with a lead that depends on the file (a convention's
// own description).
func (s *Set) ReportLead(r *Rule, lead string, items ...Item) bool {
	saved := r.Lead
	r.Lead = lead
	defer func() { r.Lead = saved }()
	return s.Report(r, items...)
}

// Fail adds a finding of a rule whose message names no items.
func (s *Set) Fail(r *Rule, paths ...source.Path) {
	f := &Finding{Rule: r.ID, Message: s.Prefix + r.Lead + "."}
	if len(paths) == 0 {
		paths = []source.Path{{}}
	}
	for _, p := range paths {
		f.addPlace(s, p, 0)
	}
	s.Findings = append(s.Findings, f)
}

// Add takes a finding made elsewhere (by reading or by the schema).
func (s *Set) Add(rule, message string, paths ...source.Path) {
	f := &Finding{Rule: rule, Message: s.Prefix + message}
	for _, p := range paths {
		f.addPlace(s, p, 0)
	}
	s.Findings = append(s.Findings, f)
}

func (f *Finding) addPlace(s *Set, p source.Path, line int) {
	for _, q := range f.paths {
		if slices.Equal(q, p) {
			return
		}
	}
	f.paths = append(f.paths, p)
	// The nearest written ancestor gives the line of something absent.
	for q := p; line == 0 && s.Root != nil; q = q[:len(q)-1] {
		if n := s.Root.At(q); n != nil {
			line = n.Line
			break
		}
		if len(q) == 0 {
			break
		}
	}
	f.Places = append(f.Places, Place{Path: p.String(), File: s.File, Line: line})
}

// Paths are the places of a finding as paths.
func (f *Finding) Paths() []source.Path { return f.paths }

// Covers says whether a rule already reported a place at or below p, or, with
// above, also a place above it.
func (s *Set) Covers(p source.Path, above bool) bool {
	return s.covers(p, true, above)
}

func (s *Set) covers(p source.Path, below, above bool) bool {
	for _, f := range s.Findings {
		for _, q := range f.paths {
			if len(q) == 0 {
				continue
			}
			if slices.Equal(q, p) || (below && q.Within(p)) || (above && p.Within(q)) {
				return true
			}
		}
	}
	return false
}

// SortFrom puts the findings from index start on in the order of the rules
// given; a finding of a rule not given goes last. Findings of the same rule
// keep their order. It lets the parts of a check report when they check and
// the set still read in one stated order.
func (s *Set) SortFrom(start int, order []*Rule) {
	pos := map[string]int{}
	for i, r := range order {
		pos[r.ID] = i
	}
	rank := func(f *Finding) int {
		if i, ok := pos[f.Rule]; ok {
			return i
		}
		return len(order)
	}
	slices.SortStableFunc(s.Findings[start:], func(a, b *Finding) int { return rank(a) - rank(b) })
}

// Line is the first line a finding points at, 0 when none.
func (f *Finding) Line() int {
	for _, p := range f.Places {
		if p.Line > 0 {
			return p.Line
		}
	}
	return 0
}

// String is the finding as printed: the message, then where.
func (f *Finding) String() string {
	if l := f.Line(); l > 0 {
		return fmt.Sprintf("%s (%s:%d)", f.Message, f.Places[0].File, l)
	}
	return f.Message
}

// Rules of reading, the same for every file.
var (
	readFile      = Define("read", "can't be read").Joined("; ")
	readDuplicate = Define("read.duplicate", "a key is stated twice")
	readAmbiguous = Define("read.ambiguous", "YAML readers disagree on what these bare values mean (yes, no, on, off, a number with a leading zero or an underscore and the like); write them in quotes")
	readMerge     = Define("read.merge", "merge keys (<<) are not supported")
	readKey       = Define("read.key", "a key must be a plain value")
	readTag       = Define("read.tag", "only the tags !!str, !!int, !!float, !!bool and !!null are supported")
	readDepth     = Define("read.depth", "the file nests too deep")
	readDocuments = Define("read.documents", "a file holds one YAML document (nothing after a second ---)")
)

// Describe is one problem of reading as a message names it, without prefix:
// "a key is stated twice: db_password".
func Describe(p source.Problem) string {
	r, ok := registry[p.Rule]
	if !ok || r.Bare {
		return p.Text
	}
	return r.Lead + ": " + p.Text
}

// FromRead turns the problems of reading into findings, one per rule.
func (s *Set) FromRead(problems []source.Problem) {
	byRule := map[string][]Item{}
	var order []string
	for _, p := range problems {
		if _, ok := byRule[p.Rule]; !ok {
			order = append(order, p.Rule)
		}
		byRule[p.Rule] = append(byRule[p.Rule], Item{Text: p.Text, Path: p.Path, Line: p.Line})
	}
	for _, id := range order {
		s.Report(registry[id], byRule[id]...)
	}
}

// Rules of the schema as a net.
var (
	netUnknown = Define(source.NetUnknown, "unknown keys")
	netMissing = Define(source.NetMissing, "missing required keys")
	netOther   = Define(source.NetOther, "the schema rejects").Joined("; ")
)

// FromSchema adds what the schema rejects where no rule spoke, so one mistake
// gives one message. A problem is dropped where a finding names the same
// place or one below it; a problem other than an unknown or a missing key is
// also dropped below a place a finding names (a null in a list a rule
// reported, a wrong value inside a map a rule says is no map). A problem of
// shape (a text where a map belongs) is dropped only where a finding names
// the same place or one above it: that site is no map is the cause of what
// rules say about site.environments, and the message has to say it.
func (s *Set) FromSchema(problems []source.Problem) {
	var keep []source.Problem
	for _, p := range problems {
		structural := p.Rule == source.NetUnknown || p.Rule == source.NetMissing
		if !s.covers(p.Path, !p.Shape, !structural) {
			keep = append(keep, p)
		}
	}
	s.FromRead(keep)
}
