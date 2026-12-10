package rule

import (
	"strings"
	"testing"

	"github.com/Radiant-Garden/iac-kit/internal/source"
)

var (
	testItems = Define("test.items", "names must be short").Joined("; ")
	testAlone = Define("test.alone", "`schema` must be 1").Alone()
)

func tree(t *testing.T, src string) *source.Node {
	t.Helper()
	root, problems := source.Parse("t.yml", []byte(src))
	if root == nil || len(problems) > 0 {
		t.Fatalf("%v", problems)
	}
	return root
}

func path(s string) source.Path {
	if s == "" {
		return source.Path{}
	}
	return source.Path(strings.Split(s, "."))
}

// One finding per rule, every place in it, a text repeated named once; the
// line is that of the place, or of the nearest written place above it.
func TestReport(t *testing.T) {
	root := tree(t, "schema: 2\napps:\n  wiki:\n    x: 1\n  tracker: {}\n")
	s := &Set{Prefix: "Catalog: ", Root: root, File: "c.yml"}
	if s.Report(testItems) {
		t.Error("no items, no finding")
	}
	s.Report(testItems, At("wiki", path("apps.wiki")), At("tracker", path("apps.tracker.missing")), At("wiki", path("apps.wiki.x")))
	s.Fail(testAlone, path("schema"))
	if len(s.Findings) != 2 {
		t.Fatalf("got %d findings", len(s.Findings))
	}
	f := s.Findings[0]
	if f.Message != "Catalog: names must be short: wiki; tracker." {
		t.Errorf("message: %s", f.Message)
	}
	var lines []int
	for _, p := range f.Places {
		lines = append(lines, p.Line)
	}
	if len(lines) != 3 || lines[0] != 3 || lines[1] != 5 || lines[2] != 4 {
		t.Errorf("lines: %v", lines)
	}
	if got := s.Findings[1].String(); got != "Catalog: `schema` must be 1. (c.yml:1)" {
		t.Errorf("alone: %s", got)
	}
}

// The schema net speaks where no rule did: a problem at or below a place a
// rule named is dropped (and a wrong value also below it), an unknown key
// below a place a rule named is kept, and a problem of shape is kept when
// rules speak only below it.
func TestFromSchema(t *testing.T) {
	root := tree(t, "site: x\napps:\n  wiki: {}\n")
	s := &Set{Root: root}
	s.Report(testItems, At("site.environments", path("site.environments")), At("wiki", path("apps.wiki")))
	s.FromSchema([]source.Problem{
		{Rule: source.NetOther, Text: "site: is a text, must be a map", Path: path("site"), Shape: true},
		{Rule: source.NetOther, Text: "site.environments: wrong", Path: path("site.environments")},
		{Rule: source.NetOther, Text: "apps.wiki.port: wrong", Path: path("apps.wiki.port")},
		{Rule: source.NetUnknown, Text: "apps.wiki.prot", Path: path("apps.wiki.prot")},
		{Rule: source.NetOther, Text: "apps: wrong", Path: path("apps")},
	})
	var got []string
	for _, f := range s.Findings[1:] {
		got = append(got, f.Rule+": "+f.Message)
	}
	want := []string{
		"schema.other: the schema rejects: site: is a text, must be a map.",
		"schema.unknown: unknown keys: apps.wiki.prot.",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Problems of reading become one finding per rule, in the order first met.
func TestFromRead(t *testing.T) {
	s := &Set{Prefix: "DNS: "}
	s.FromRead([]source.Problem{
		{Rule: "read.ambiguous", Text: "a (yes)", Path: path("a")},
		{Rule: "read.duplicate", Text: "b", Path: path("b"), Line: 7},
		{Rule: "read.ambiguous", Text: "c (no)", Path: path("c")},
	})
	if len(s.Findings) != 2 || s.Findings[0].Rule != "read.ambiguous" || !strings.HasSuffix(s.Findings[0].Message, ": a (yes), c (no).") {
		t.Fatalf("got %v", s.Findings)
	}
	if s.Findings[1].Line() != 7 {
		t.Errorf("the line of the second key: %d", s.Findings[1].Line())
	}
	if got := Describe(source.Problem{Rule: "read.duplicate", Text: "b"}); got != "a key is stated twice: b" {
		t.Errorf("describe: %s", got)
	}
}

func TestDefineTwice(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("a second definition of an id must panic")
		}
	}()
	Define("test.items", "again")
}

// ReportLead leaves the rule's own lead as it was.
func TestReportLead(t *testing.T) {
	s := &Set{}
	s.ReportLead(testItems, "own words", At("x", path("x")))
	if s.Findings[0].Message != "own words: x." || testItems.Lead != "names must be short" {
		t.Errorf("got %q, lead now %q", s.Findings[0].Message, testItems.Lead)
	}
}

// SortFrom orders the findings after start by the rules given, keeps those
// before start where they are, and puts a rule not given last.
func TestSortFrom(t *testing.T) {
	other := Define("test.other", "other").Alone()
	s := &Set{}
	s.Fail(testAlone)                       // before start: stays first
	s.Fail(other)                           // not in the order: goes last
	s.Report(testItems, At("b", path("b"))) // second in the order
	s.Fail(testAlone)                       // first in the order
	s.SortFrom(1, []*Rule{testAlone, testItems})
	var got []string
	for _, f := range s.Findings {
		got = append(got, f.Rule)
	}
	if strings.Join(got, " ") != "test.alone test.alone test.items test.other" {
		t.Errorf("got %v", got)
	}
}
