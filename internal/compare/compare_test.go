package compare

import (
	"strconv"
	"testing"
)

// Every key of either side once, sorted, with each result kind; the values
// of a key on both sides are compared by the function given.
func TestSets(t *testing.T) {
	declared := map[string]int{"same": 1, "different": 2, "skipped": -1, "declared": 4}
	observed := map[string]string{"same": "1", "different": "3", "skipped": "?", "observed": "5"}
	values := func(d int, o string) (State, string) {
		switch {
		case d < 0:
			return NotCompared, "not known here"
		case strconv.Itoa(d) != o:
			return Different, "code: " + strconv.Itoa(d) + "  observed: " + o
		}
		return Same, ""
	}
	got := Sets(declared, observed, values)
	want := []struct {
		key   string
		state State
		why   string
	}{
		{"declared", OnlyDeclared, ""},
		{"different", Different, "code: 2  observed: 3"},
		{"observed", OnlyObserved, ""},
		{"same", Same, ""},
		{"skipped", NotCompared, "not known here"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d entries: %+v", len(got), got)
	}
	for i, w := range want {
		g := got[i]
		if g.Key != w.key || g.State != w.state || g.Why != w.why {
			t.Errorf("entry %d: got %+v, want %+v", i, g, w)
		}
	}
	if got[0].Declared != 4 || got[0].Observed != "" {
		t.Errorf("only declared: the observed side is its zero value: %+v", got[0])
	}
	if got[2].Declared != 0 || got[2].Observed != "5" {
		t.Errorf("only observed: the declared side is its zero value: %+v", got[2])
	}
	if ByKey(got)["skipped"].Why != "not known here" {
		t.Error("ByKey finds an entry by its key")
	}
}

func TestKeys(t *testing.T) {
	got := ByKey(Keys([]string{"a", "b", "b"}, []string{"b", "c"}))
	if len(got) != 3 || got["a"].State != OnlyDeclared || got["b"].State != Same || got["c"].State != OnlyObserved {
		t.Errorf("got %+v", got)
	}
}

// A host is a full name with or without its final dot, in any case; an IPv6
// address in any case; every other value as written; the order of values
// does not count.
func TestRecordValues(t *testing.T) {
	for _, c := range []struct {
		typ  string
		a, b []string
		same bool
	}{
		{"CNAME", []string{"host.example.net"}, []string{"Host.Example.NET."}, true},
		{"MX", []string{"10 mail.example.net"}, []string{"10 mail.example.net."}, true},
		{"MX", []string{"0 ."}, []string{"0 ."}, true},
		{"AAAA", []string{"2001:db8::5"}, []string{"2001:DB8::5"}, true},
		{"A", []string{"192.0.2.1", "192.0.2.2"}, []string{"192.0.2.2", "192.0.2.1"}, true},
		{"TXT", []string{"v=spf1 -all"}, []string{"V=SPF1 -all"}, false},
		{"CAA", []string{`0 issue "ca.example.net."`}, []string{`0 issue "ca.example.net"`}, false},
		{"A", []string{"192.0.2.1"}, []string{"192.0.2.1", "192.0.2.2"}, false},
	} {
		if got := SameRecordValues(c.typ, c.a, c.b); got != c.same {
			t.Errorf("%s %v and %v: same is %v, want %v", c.typ, c.a, c.b, got, c.same)
		}
	}
}

// Expiries: the same text, both absent, or dates within the tolerance.
func TestSameExpiry(t *testing.T) {
	p := func(s string) *string { return &s }
	for _, c := range []struct {
		a, b *string
		same bool
	}{
		{nil, nil, true},
		{p("never"), p("never"), true},
		{p("2027-06-01"), p("2027-06-01"), true},
		{p("2027-06-01"), p("2027-06-02"), true},
		{p("2027-06-02"), p("2027-06-01"), true},
		{p("2027-06-01"), p("2027-06-03"), false},
		{p("2026-12-31"), p("2027-01-01"), true},
		{p("never"), p("2027-06-01"), false},
		{p("2027-06-01"), nil, false},
		{nil, p("never"), false},
		{p("next year"), p("next year"), true},
		{p("next year"), p("2027-06-01"), false},
	} {
		if got := SameExpiry(c.a, c.b, 1); got != c.same {
			t.Errorf("%v and %v: same is %v, want %v", deref(c.a), deref(c.b), got, c.same)
		}
	}
}

func deref(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}
