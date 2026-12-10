// Package dns is the catalog's feature of internal DNS: site.dns, which says
// who writes the internal zones and which general groups resolve them. The
// names themselves follow from the core (instances, aliases, routed
// resources); dns/records.yml is internal/records.
package dns

import (
	"github.com/Radiant-Garden/iac-kit/internal/rule"
	"github.com/Radiant-Garden/iac-kit/internal/source"
	"github.com/Radiant-Garden/iac-kit/internal/tree"
)

// Site is site.dns.
type Site struct {
	Provider           *string  `json:"provider"`
	DistributionGroups []string `json:"distribution_groups"`
}

// ReadSite reads site.dns; nil when it is not set.
func ReadSite(n *source.Node) *Site {
	if n.IsNull() {
		return nil
	}
	return &Site{Provider: n.Get("provider").Str(), DistributionGroups: tree.Texts(tree.StrList(n.Get("distribution_groups")))}
}

// Provider is the item of the rule on providers when site.dns names one the
// kit has no driver for.
func Provider(sch *source.Schema, site *Site) *rule.Item {
	if site == nil {
		return nil
	}
	return tree.Provider(sch, "dns", site.Provider)
}

// GroupUses are the general groups site.dns names, with their places: a use
// of a group, as a role's groups are.
func GroupUses(site *Site, n *source.Node) []tree.Item {
	if site == nil {
		return nil
	}
	return tree.StrList(n.Get("distribution_groups"))
}
