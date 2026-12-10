package records

import "testing"

// endsAt follows a CNAME to the instance its chain ends at, in the same
// horizon only, with the target compared without a final dot and in lower
// case; a loop ends nowhere and does not hang. An instance name has no type:
// it is found by its kind.
func TestEndsAt(t *testing.T) {
	peer := func(h, fqdn, inst string) Record {
		return Record{Horizon: h, FQDN: fqdn, Kind: "peer", Peer: &inst}
	}
	cname := func(h, fqdn, target string) Record {
		return Record{Horizon: h, FQDN: fqdn, Type: strp("CNAME"), Kind: "stated", Values: &[]string{target}}
	}
	recs := map[string]Record{
		"i":     peer("internal", "app-01-prod.svc.example.org", "app-01-prod"),
		"alias": cname("internal", "app.svc.example.org", "app-01-prod.svc.example.org"),
		"dot":   cname("internal", "x.lab.example.org", "APP.svc.example.org."),
		"pub":   cname("public", "app.example.org", "app.svc.example.org"),
		"loopa": cname("internal", "a.svc.example.org", "b.svc.example.org"),
		"loopb": cname("internal", "b.svc.example.org", "a.svc.example.org"),
		"addr":  {Horizon: "internal", FQDN: "nas.svc.example.org", Type: strp("A"), Kind: "address"},
		"to":    cname("internal", "files.svc.example.org", "nas.svc.example.org"),
	}
	endsAt(recs)
	want := map[string]string{"i": "app-01-prod", "alias": "app-01-prod", "dot": "app-01-prod", "pub": "", "loopa": "", "loopb": "", "addr": "", "to": ""}
	for k, w := range want {
		got := ""
		if recs[k].EndsAt != nil {
			got = *recs[k].EndsAt
		}
		if got != w {
			t.Errorf("%s: ends at %q, want %q", k, got, w)
		}
	}
}
