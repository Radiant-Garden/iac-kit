// Package compare is the kit's one comparison of what the files declare with
// what a source observed: a DNS zone's listing, the state OpenTofu keeps, an
// issuer's listing of credentials. Both sides are sets of entries with a
// key; per key the result is the same, only declared, only observed,
// different, or not compared and why.
//
// What makes two values of one kind comparable (a final dot, the case of an
// IPv6 address, a day of tolerance in an expiry) is here too, beside the
// comparison; reading a source and printing a result are the commands'.
package compare

import (
	"regexp"
	"slices"
	"strings"
	"time"
)

// State is what a key's comparison found.
type State string

const (
	Same         State = "same"
	OnlyDeclared State = "only declared"
	OnlyObserved State = "only observed"
	Different    State = "different"
	NotCompared  State = "not compared"
)

// Entry is the result for one key. Declared and Observed are the zero value
// where that side has no entry. Why says what differs, or why the values
// were not compared.
type Entry[D, O any] struct {
	Key      string
	State    State
	Declared D
	Observed O
	Why      string
}

// Values compares the two entries of one key: Same, Different or
// NotCompared, with what differs or why it was not compared.
type Values[D, O any] func(declared D, observed O) (State, string)

// Sets compares two sets of entries by key. The result holds every key of
// either side once, sorted.
func Sets[D, O any](declared map[string]D, observed map[string]O, values Values[D, O]) []Entry[D, O] {
	keys := make([]string, 0, len(declared)+len(observed))
	for k := range declared {
		keys = append(keys, k)
	}
	for k := range observed {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	out := make([]Entry[D, O], 0, len(keys))
	for _, k := range keys {
		d, inD := declared[k]
		o, inO := observed[k]
		e := Entry[D, O]{Key: k, Declared: d, Observed: o}
		switch {
		case !inO:
			e.State = OnlyDeclared
		case !inD:
			e.State = OnlyObserved
		default:
			e.State, e.Why = values(d, o)
		}
		out = append(out, e)
	}
	return out
}

// ByKey indexes a result, for a command that prints in an order of its own.
func ByKey[D, O any](entries []Entry[D, O]) map[string]Entry[D, O] {
	out := make(map[string]Entry[D, O], len(entries))
	for _, e := range entries {
		out[e.Key] = e
	}
	return out
}

// Keys compares two sets of keys alone (zones, files): Same or only on one
// side.
func Keys(declared, observed []string) []Entry[struct{}, struct{}] {
	d := map[string]struct{}{}
	for _, k := range declared {
		d[k] = struct{}{}
	}
	o := map[string]struct{}{}
	for _, k := range observed {
		o[k] = struct{}{}
	}
	return Sets(d, o, func(struct{}, struct{}) (State, string) { return Same, "" })
}

// ── DNS record values ───────────────────────────────────────────────────────

var hostDot = regexp.MustCompile(`([^ .])\.$`)

// RecordValue makes a value of a DNS record comparable: the host of a CNAME
// or MX is a full name, without the final dot in the kit's list and with it
// in a zone, in any case; an IPv6 address may differ in case. Every other
// value has to match as written: under `other` the file holds what the zone
// holds.
func RecordValue(typ, v string) string {
	switch typ {
	case "CNAME", "MX":
		return hostDot.ReplaceAllString(strings.ToLower(v), "$1")
	case "AAAA":
		return strings.ToLower(v)
	}
	return v
}

// SameRecordValues says whether two record sets of one type hold the same
// values, in any order.
func SameRecordValues(typ string, a, b []string) bool {
	return slices.Equal(recordValues(typ, a), recordValues(typ, b))
}

func recordValues(typ string, vs []string) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = RecordValue(typ, v)
	}
	slices.Sort(out)
	return out
}

// ── Expiries ────────────────────────────────────────────────────────────────

// SameExpiry says whether two expiries are the same: the same text (also
// `never`), both absent, or two dates (YYYY-MM-DD) at most tolerance days
// apart, since an issuer and the register may count in different time zones.
func SameExpiry(a, b *string, tolerance int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if *a == *b {
		return true
	}
	ta, errA := time.Parse(time.DateOnly, *a)
	tb, errB := time.Parse(time.DateOnly, *b)
	if errA != nil || errB != nil {
		return false
	}
	days := int(ta.Sub(tb).Hours() / 24)
	return days >= -tolerance && days <= tolerance
}
