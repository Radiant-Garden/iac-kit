package catalog

import (
	"github.com/Radiant-Garden/iac-kit/internal/feature/acme"
	"github.com/Radiant-Garden/iac-kit/internal/feature/identity"
	"github.com/Radiant-Garden/iac-kit/internal/feature/platform"
	"github.com/Radiant-Garden/iac-kit/internal/rule"
)

// The rules of the core, each with its message. A feature's rules are in its
// package under internal/feature/.
var (
	ruleSchemaVersion      = rule.Define("catalog.schema-version", "`schema` must be 1").Alone()
	ruleEnvironments       = rule.Define("catalog.environments", "site.environments must list at least one environment").Alone()
	ruleNullEntries        = rule.Define("catalog.null-entries", "list entries must not be empty (null)")
	ruleEnvironmentNames   = rule.Define("catalog.environment-names", "environment names must be lowercase letters and digits, starting with a letter")
	ruleProviders          = rule.Define("catalog.providers", "unsupported provider")
	ruleAppNames           = rule.Define("catalog.app-names", "app names must be DNS labels (lowercase letters, digits, single dashes, starting with a letter)")
	ruleGroupsNotMap       = rule.Define("catalog.groups-map", "groups must be a map of group name to directory or local").Alone()
	ruleGroupOrigins       = rule.Define("catalog.group-origins", "a general group comes from the directory or is local")
	ruleUndeclaredGroups   = rule.Define("catalog.undeclared-groups", "general groups must be declared under groups")
	ruleUnusedGroups       = rule.Define("catalog.unused-groups", "a declared group must be named by a role or by site.dns.distribution_groups")
	ruleGroupCollisions    = rule.Define("catalog.group-collisions", "two groups would get the same name")
	ruleRoutedNotMaps      = rule.Define("catalog.routed-maps", "routed, its networks and their resources must be maps")
	ruleRoutedNames        = rule.Define("catalog.routed-names", "networks, routers and resources must have DNS labels as names (lowercase letters, digits, dashes)")
	ruleEmptyRouted        = rule.Define("catalog.routed-empty", "a routed network needs at least one router and one resource")
	ruleRepeatedRouters    = rule.Define("catalog.routers-repeat", "routers must not repeat an entry")
	ruleAddressXorRange    = rule.Define("catalog.address-or-range", "a routed resource needs exactly one of address and range")
	ruleBadAddresses       = rule.Define("catalog.addresses", "address must be an IPv4 address")
	ruleBadRanges          = rule.Define("catalog.ranges", "range must be an IPv4 network in CIDR form, written as its network address")
	ruleDuplicateResources = rule.Define("catalog.resource-duplicate", "resource names must be unique across networks")
	ruleResourceNameTaken  = rule.Define("catalog.resource-name-taken", "a routed resource must not have the name of an app, an instance or an alias")
	ruleDuplicateAddresses = rule.Define("catalog.address-duplicate", "an address or range must not be stated twice")
	ruleInstanceNames      = rule.Define("catalog.instance-names", "instance names must be <app>-<nn>-<env> with <env> from site.environments")
	ruleDuplicateInstances = rule.Define("catalog.instance-duplicate", "instance names must be unique across apps")
	ruleHostXorGuest       = rule.Define("catalog.host-or-guest", "an instance needs exactly one of host and guest")
	ruleUpstreams          = rule.Define("catalog.upstreams", "upstream must be <name>:<port>, 127.0.0.1:<port> or unix//<path>")
	ruleGuestHostFields    = rule.Define("catalog.guest-host-fields", "compose_project and networks apply to host instances only")
	ruleDuplicateCompose   = rule.Define("catalog.compose-project-duplicate", "compose_project must be unique per host")
	ruleNotMaps            = rule.Define("catalog.instances-aliases-maps", "instances and aliases must be maps (catalog v1; v0 listed instances)")
	ruleComposeProjects    = rule.Define("catalog.compose-projects", "compose_project must be lowercase letters, digits, - and _")
	ruleAliasTargets       = rule.Define("catalog.alias-targets", "an alias must point at an instance of its own app")
	ruleAliasIsInstance    = rule.Define("catalog.alias-is-instance", "an alias must not equal an instance name")
	ruleDuplicateAliases   = rule.Define("catalog.alias-duplicate", "alias names must be unique across apps")
	ruleAliasNames         = rule.Define("catalog.alias-names", "alias names must be DNS labels (lowercase letters, digits, dashes)")
	ruleAccessNotMaps      = rule.Define("catalog.access-map", "access must be a map of roles, each with its ports (catalog 0.1.0 listed groups there)")
	ruleNoRoles            = rule.Define("catalog.access-empty", "access must have at least one role")
	ruleRoleNames          = rule.Define("catalog.role-names", "role names must be lowercase letters and digits, starting with a letter")
	ruleEmptyPorts         = rule.Define("catalog.ports-empty", "ports must list at least one port")
	ruleBadPorts           = rule.Define("catalog.ports", "ports must be tcp/<port> or udp/<port> with a port from 1 to 65535")
	ruleAllNotAlone        = rule.Define("catalog.ports-all-mixed", "a role lists its ports or says all, not both")
	ruleAllOnApp           = rule.Define("catalog.ports-all-app", "ports: [all] is for routed resources; a role of an app lists its ports")
	ruleRepeatedEntries    = rule.Define("catalog.repeated-entries", "ports and groups must not repeat an entry")
	ruleConventionKeys     = rule.Define("catalog.convention-environments", "conventions name environments that are not in site.environments")
	ruleAliasConvention    = rule.Define("catalog.convention-alias-names", "convention alias_names").Joined("; ")
)

// reportOrder is the order in which the findings of the core and of the
// features are reported, the order the OpenTofu modules had. Each part
// reports when it checks; the findings are put in this order afterwards.
var reportOrder = []*rule.Rule{
	ruleSchemaVersion, ruleNullEntries, ruleEnvironments, ruleEnvironmentNames,
	ruleProviders, identity.RuleRoleNamespace,
	ruleAppNames, ruleGroupsNotMap, ruleGroupOrigins, ruleUndeclaredGroups,
	ruleUnusedGroups, ruleGroupCollisions,
	ruleRoutedNotMaps, ruleRoutedNames, ruleEmptyRouted, ruleRepeatedRouters,
	ruleAddressXorRange, ruleBadAddresses, ruleBadRanges, ruleDuplicateResources,
	ruleResourceNameTaken, ruleDuplicateAddresses,
	ruleInstanceNames, ruleDuplicateInstances, ruleHostXorGuest, ruleUpstreams,
	ruleGuestHostFields, ruleDuplicateCompose, ruleNotMaps, acme.RuleUpstreamNoAcme,
	ruleComposeProjects, ruleAliasTargets, ruleAliasIsInstance, ruleDuplicateAliases,
	acme.RuleLongLabels, ruleAliasNames,
	ruleAccessNotMaps, ruleNoRoles, ruleRoleNames, ruleEmptyPorts, ruleBadPorts,
	ruleAllNotAlone, ruleAllOnApp, ruleRepeatedEntries,
	platform.RuleBadIPs, platform.RuleDuplicateVMIDs, platform.RuleDuplicateIPs,
	platform.RulePlatforms, platform.RuleVMIDs, platform.RuleGuestSizes,
	platform.RuleStartOrders,
	identity.RuleDuplicateRegs, identity.RuleSignInNoIdentity, identity.RuleRedirectPaths,
	ruleConventionKeys, ruleAliasConvention,
}
