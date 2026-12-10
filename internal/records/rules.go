package records

import "github.com/Radiant-Garden/iac-kit/internal/rule"

// The rules of the records file, each with its message, in the order they
// are reported.
var (
	ruleSchemaVersion     = rule.Define("dns.schema-version", "`schema` must be 1").Alone()
	ruleNotMaps           = rule.Define("dns.maps", "must be a map")
	ruleBadNames          = rule.Define("dns.names", "a zone is a domain name, and a record's name is relative to its zone (@ for the zone itself), in lowercase")
	ruleUnsupportedMail   = rule.Define("dns.mail", "mail can only be none (the domain sends and receives no mail); state other mail records one by one")
	ruleInternalNoDNS     = rule.Define("dns.internal-without-dns", "internal zones need site.dns in the catalog, which says who writes them")
	ruleChallengeZones    = rule.Define("dns.challenge-zones", "the catalog has challenge names; the services domain and the challenge zone must be declared public zones")
	ruleEmptyAddresses    = rule.Define("dns.address-empty", "an address needs a, aaaa or both")
	ruleBadAddressValues  = rule.Define("dns.address-values", "a is an IPv4 address and aaaa an IPv6 address (or tofu)")
	ruleUndeclared        = rule.Define("dns.address-undeclared", "`to` must name a declared address")
	ruleUnused            = rule.Define("dns.address-unused", "a declared address must be used by a record")
	ruleRootAddresses     = rule.Define("dns.root-addresses", "the root must give exactly the addresses marked tofu")
	ruleEmptyRecords      = rule.Define("dns.record-empty", "a record needs at least one value")
	ruleBadRecordValues   = rule.Define("dns.record-values", "a record's a is an IPv4 address and its aaaa an IPv6 address")
	ruleBadMX             = rule.Define("dns.mx", "an mx is <priority> <host> with the host as a full name, or 0 . for a domain without mail")
	ruleAcmeOwned         = rule.Define("dns.acme-token", "an ACME client writes and removes these TXT records itself; they are not stated")
	ruleTxtASCII          = rule.Define("dns.txt-ascii", "a TXT value is printable ASCII (the driver splits it into strings of 255 characters, which must be 255 bytes too)")
	ruleNetworkAddresses  = rule.Define("dns.aaaa-network", "an aaaa that ends in :: is a network, not a host; give the address the server answers on")
	ruleBadOtherTypes     = rule.Define("dns.other-types", "a type under `other` is written in capitals and is none of the types that have a field of their own, nor NS or SOA of the zone itself")
	ruleBadNotes          = rule.Define("dns.notes", "a note is one line of at most 255 characters")
	ruleBadTTLs           = rule.Define("dns.ttls", "a ttl is stated per type the record has, as whole seconds of at least 60")
	ruleDuplicateSets     = rule.Define("dns.duplicate-sets", "the same name and type is stated twice")
	ruleCnameAndOther     = rule.Define("dns.cname-and-other", "a name with a CNAME has no other record")
	ruleCatalogNames      = rule.Define("dns.catalog-names", "a name the catalog derives (a service name, a routed device, a challenge name) gets no record from the file")
	rulePublicShadows     = rule.Define("dns.public-shadows", "a public record of the services domain must not have a name the catalog uses inside")
	ruleMailContradiction = rule.Define("dns.mail-none", "mail: none already states the zone's MX, SPF, DMARC and DKIM records")
	ruleCnameTargets      = rule.Define("dns.cname-targets", "a CNAME without a dot points at a name of the same zone, which must exist")
	ruleRoutedAddresses   = rule.Define("dns.routed-addresses", "this is the address of a routed device in the catalog; point at the device's name instead")
)
