// Package records checks dns/records.yml and derives the one list of every
// DNS record: what the catalog derives (service names, routed devices,
// challenge names), what `mail: none` states, and what the file states.
package records

// Model is the one list. Its JSON is what the dns module's outputs were, key
// for key, before the root's addresses are bound.
type Model struct {
	Zones     Zones              `json:"zones"`
	Addresses map[string]Address `json:"addresses"`
	Records   map[string]Record  `json:"records"`
}

type Zones struct {
	Public   map[string]PublicZone   `json:"public"`
	Internal map[string]InternalZone `json:"internal"`
}

type PublicZone struct {
	Mail *string `json:"mail"`
}

type InternalZone struct {
	Provider *string `json:"provider"`
	Catalog  bool    `json:"catalog"`
}

// Address is a named address. A and AAAA are null where it has none of that
// family or the value is not known here (marked tofu, no root to say).
type Address struct {
	A    *[]string `json:"a"`
	AAAA *[]string `json:"aaaa"`
	Tofu []string  `json:"tofu"`
}

// Record is one record set, keyed <horizon>/<zone>/<name>/<type>. An
// instance name is keyed <horizon>/<zone>/<name>/peer and has no type: what
// it is written as is the driver's (a CNAME to the peer in NetBird, an
// address record in PowerDNS).
type Record struct {
	Horizon string  `json:"horizon"`
	Zone    string  `json:"zone"`
	Name    string  `json:"name"`
	FQDN    string  `json:"fqdn"`
	Type    *string `json:"type"`
	// Values is null where the value is not known here: an instance name (it
	// points at its peer) or an address the root supplies (To names it).
	Values *[]string `json:"values"`
	// Kind says what the value is: "stated" (values, from the file, the
	// catalog or mail: none), "peer" (an instance name: it points at the
	// peer of the instance Peer names) or "address" (it points at the
	// address To names).
	Kind string  `json:"kind"`
	Peer *string `json:"peer"`
	To   *string `json:"to"`
	// EndsAt is the instance whose peer the name finally depends on,
	// following CNAMEs through the list in the same horizon: an instance
	// name ends at itself, an alias at its instance, a CNAME at whatever its
	// target ends at. Null where the chain ends at a value, an address or a
	// name outside the list.
	EndsAt  *string  `json:"ends_at"`
	TTL     *float64 `json:"ttl"`
	Source  string   `json:"source"`
	Detail  string   `json:"detail"`
	Note    *string  `json:"note"`
	Protect bool     `json:"protect"`
}

// RootAddress is what a root gives for an address marked tofu.
type RootAddress struct {
	A    []string `json:"a"`
	AAAA []string `json:"aaaa"`
}

// PeerKey is the key of an instance name in the list.
func PeerKey(horizon, zone, name string) string {
	return horizon + "/" + zone + "/" + name + "/peer"
}

// TypeIs says whether the record set has the type t; an instance name has
// none.
func (r Record) TypeIs(t string) bool { return r.Type != nil && *r.Type == t }

// TypeText is the type, or "peer" for an instance name.
func (r Record) TypeText() string {
	if r.Type == nil {
		return "peer"
	}
	return *r.Type
}
