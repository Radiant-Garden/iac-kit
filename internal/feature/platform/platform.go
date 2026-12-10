// Package platform is the catalog's feature of guests: an instance that is a
// virtual machine or container on a platform (guest), the app's size and start
// order, and their rules.
package platform

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Radiant-Garden/iac-kit/internal/rule"
	"github.com/Radiant-Garden/iac-kit/internal/source"
	"github.com/Radiant-Garden/iac-kit/internal/tree"
)

// The rules of the feature. Their place in the catalog's report is in
// internal/catalog/rules.go.
var (
	RuleBadIPs         = rule.Define("catalog.guest-ip", "guest.ip must be an IPv4 address")
	RuleDuplicateVMIDs = rule.Define("catalog.vm-id-duplicate", "vm_id must be unique per platform")
	RuleDuplicateIPs   = rule.Define("catalog.ip-duplicate", "guest.ip must be unique per platform")
	RulePlatforms      = rule.Define("catalog.guest-platform", "unsupported guest.platform")
	RuleVMIDs          = rule.Define("catalog.vm-id", "vm_id must be an integer of at least 100")
	RuleGuestSizes     = rule.Define("catalog.guest-size", "an app with guests must state its size")
	RuleStartOrders    = rule.Define("catalog.start-order", "start_order applies to an app with at least one guest")
)

// Fields are an instance's guest block.
type Fields struct {
	Platform *string  `json:"platform"`
	Node     *string  `json:"node"`
	VMID     *float64 `json:"vm_id"`
	IP       *string  `json:"ip"`
	Storage  *string  `json:"storage"`
}

// Size is an app's size, which its guests are made with.
type Size struct {
	Cores  *float64 `json:"cores"`
	Memory *float64 `json:"memory"`
	Disk   *float64 `json:"disk"`
}

// Guest is one guest of the model. Storage is null where the platform
// module's default applies; StartOrder is the app's, null when not stated.
type Guest struct {
	App        string   `json:"app"`
	Platform   *string  `json:"platform"`
	Node       *string  `json:"node"`
	VMID       *float64 `json:"vm_id"`
	IP         *string  `json:"ip"`
	Storage    *string  `json:"storage"`
	Size       *Size    `json:"size"`
	StartOrder *float64 `json:"start_order"`
}

// ReadFields reads an instance's guest block; nil when it has none.
func ReadFields(n *source.Node) *Fields {
	if n.IsNull() {
		return nil
	}
	return &Fields{Platform: n.Get("platform").Str(), Node: n.Get("node").Str(), VMID: tree.Num(n.Get("vm_id")), IP: n.Get("ip").Str(), Storage: n.Get("storage").Str()}
}

// ReadSize reads an app's size; nil when it has none.
func ReadSize(n *source.Node) *Size {
	if n.IsNull() {
		return nil
	}
	return &Size{Cores: tree.Num(n.Get("cores")), Memory: tree.Num(n.Get("memory")), Disk: tree.Num(n.Get("disk"))}
}

// ReadStartOrder reads an app's start_order; nil when it has none.
func ReadStartOrder(n *source.Node) *float64 { return tree.Num(n) }

// App is an app as the feature sees it: what its guests are made with.
type App struct {
	Size       *Size
	StartOrder *float64
	Path       source.Path // the app
}

// Instance is an instance with a guest block, as the core read it.
type Instance struct {
	Name, App string
	Fields    *Fields
	Node      *source.Node // the guest block
	Path      source.Path  // the instance
}

type row struct {
	name, platform, vmIDs, ip string
	vmID                      *float64
	path                      source.Path
}

// Guests derives the guests and checks them: a supported platform, a vm_id of
// at least 100, an IPv4 address, both unique per platform; an app with guests
// states its size, and only such an app states a start order. apps are by
// name, appNames in the order of the file; instances come in the order of the
// file, and the first of two with the same name is the guest.
func Guests(set *rule.Set, sch *source.Schema, appNames []string, apps map[string]App, instances []Instance) map[string]Guest {
	var rows []row
	guests := map[string]Guest{}
	hasGuests := map[string]bool{}
	for _, i := range instances {
		hasGuests[i.App] = true
		vmIDs := tree.Null
		if v := i.Node.Get("vm_id"); v != nil && i.Fields.VMID != nil {
			vmIDs = tree.FormatNumber(*i.Fields.VMID)
		}
		rows = append(rows, row{name: i.Name, platform: tree.OrNull(i.Fields.Platform), vmID: i.Fields.VMID, vmIDs: vmIDs, ip: tree.OrNull(i.Fields.IP), path: i.Path.Child("guest")})
		if _, ok := guests[i.Name]; !ok {
			a := apps[i.App]
			guests[i.Name] = Guest{App: i.App, Platform: i.Fields.Platform, Node: i.Fields.Node, VMID: i.Fields.VMID, IP: i.Fields.IP, Storage: i.Fields.Storage, Size: a.Size, StartOrder: a.StartOrder}
		}
	}
	supported := tree.Enum(sch, "/$defs/guest/properties/platform/enum")
	ipv4Re := tree.Pattern(sch, "/$defs/ipv4/pattern")
	var badPlatforms, badVMIDs, dupVMIDs, dupIPs, badIPs []rule.Item
	for _, g := range rows {
		if !slices.Contains(supported, g.platform) {
			badPlatforms = append(badPlatforms, tree.At(fmt.Sprintf("%s: %s (supported: %s)", g.name, g.platform, strings.Join(supported, ", ")), g.path.Child("platform")))
		}
		if g.vmID == nil || *g.vmID < 100 || *g.vmID != float64(int64(*g.vmID)) {
			badVMIDs = append(badVMIDs, tree.At(g.name+": "+g.vmIDs, g.path.Child("vm_id")))
		}
		if !tree.IPv4OK(ipv4Re, g.ip) {
			badIPs = append(badIPs, tree.At(g.name+": "+g.ip, g.path.Child("ip")))
		}
	}
	var dv, dip tree.Grouped[row]
	for _, g := range rows {
		dv.Add(g.platform+"/"+g.vmIDs, g)
		dip.Add(g.platform+"/"+g.ip, g)
	}
	for _, pair := range []struct {
		g   *tree.Grouped[row]
		out *[]rule.Item
		f   string
	}{{&dv, &dupVMIDs, "vm_id"}, {&dip, &dupIPs, "ip"}} {
		for _, k := range pair.g.Sorted() {
			if g := pair.g.By[k]; len(g) > 1 {
				names := make([]string, len(g))
				for j, x := range g {
					names[j] = x.name
				}
				text := fmt.Sprintf("%s (%s)", k, strings.Join(names, ", "))
				for _, x := range g {
					*pair.out = append(*pair.out, tree.At(text, x.path.Child(pair.f)))
				}
			}
		}
	}
	set.Report(RuleBadIPs, badIPs...)
	set.Report(RuleDuplicateVMIDs, dupVMIDs...)
	set.Report(RuleDuplicateIPs, dupIPs...)
	set.Report(RulePlatforms, badPlatforms...)
	set.Report(RuleVMIDs, badVMIDs...)

	var noSize, needlessOrder []rule.Item
	for _, name := range appNames {
		a := apps[name]
		if hasGuests[name] && a.Size == nil {
			noSize = append(noSize, tree.At(name, a.Path))
		}
		if !hasGuests[name] && a.StartOrder != nil {
			needlessOrder = append(needlessOrder, tree.At(name, a.Path.Child("start_order")))
		}
	}
	set.Report(RuleGuestSizes, noSize...)
	set.Report(RuleStartOrders, needlessOrder...)
	return guests
}
