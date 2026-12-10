// Package acme is the catalog's feature of certificates: site.acme, the
// challenge names delegated to the challenge zone, and its rules.
package acme

import (
	"strings"

	"github.com/Radiant-Garden/iac-kit/internal/rule"
	"github.com/Radiant-Garden/iac-kit/internal/source"
	"github.com/Radiant-Garden/iac-kit/internal/tree"
)

// The rules of the feature. Their place in the catalog's report is in
// internal/catalog/rules.go.
var (
	RuleUpstreamNoAcme = rule.Define("catalog.upstream-without-acme", "an instance with an upstream needs site.acme (certificates are always delegated)")
	RuleLongLabels     = rule.Define("catalog.label-length", "the challenge label (the FQDN with dots replaced by dashes) must be at most 63 characters")
)

// Site is site.acme.
type Site struct {
	Provider      *string `json:"provider"`
	ChallengeZone *string `json:"challenge_zone"`
}

// Name is the challenge name of one service name.
type Name struct {
	Name   string `json:"name"`
	Label  string `json:"label"`
	Target string `json:"target"`
}

// ReadSite reads site.acme; nil when it is not set.
func ReadSite(n *source.Node) *Site {
	if n.IsNull() {
		return nil
	}
	return &Site{Provider: n.Get("provider").Str(), ChallengeZone: n.Get("challenge_zone").Str()}
}

// Provider is the item of the rule on providers when site.acme names one the
// kit has no driver for.
func Provider(sch *source.Schema, site *Site) *rule.Item {
	if site == nil {
		return nil
	}
	return tree.Provider(sch, "acme", site.Provider)
}

// Named is a name with its place in the file.
type Named struct {
	Name string
	Path source.Path
}

// CheckUpstreams: an instance with an upstream gets a certificate, which is
// always delegated, so it needs site.acme. upstreams are the instances that
// have one, each at its upstream.
func CheckUpstreams(set *rule.Set, site *Site, upstreams []Named) {
	var items []rule.Item
	if site == nil {
		for _, u := range upstreams {
			items = append(items, tree.At(u.Name, u.Path))
		}
	}
	set.Report(RuleUpstreamNoAcme, items...)
}

// CheckLabels: the challenge label of every FQDN fits a DNS label. fqdns are
// the names of instances and aliases, each at its place, in the order of the
// file.
func CheckLabels(set *rule.Set, fqdns []Named) {
	var items []rule.Item
	for _, f := range fqdns {
		if len(strings.ReplaceAll(f.Name, ".", "-")) > 63 {
			items = append(items, tree.At(f.Name, f.Path))
		}
	}
	set.Report(RuleLongLabels, items...)
}

// Names is the only formula for challenge names: Caddy's override domain and
// the _acme-challenge CNAME both take `target` from here. names maps the FQDN
// of each name that belongs to an instance to the name; a routed device asks
// for no certificate.
func Names(site *Site, names map[string]string) map[string]Name {
	out := map[string]Name{}
	if site == nil {
		return out
	}
	for fqdn, name := range names {
		label := strings.ReplaceAll(fqdn, ".", "-")
		out[fqdn] = Name{Name: name, Label: label, Target: label + "." + tree.OrNull(site.ChallengeZone)}
	}
	return out
}
