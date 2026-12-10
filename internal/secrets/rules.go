package secrets

import "github.com/Radiant-Garden/iac-kit/internal/rule"

// The rules of the register and of `also`, each with its message, in the
// order they are reported.
var (
	ruleSchemaVersion   = rule.Define("secrets.schema-version", "`schema` must be 1").Alone()
	ruleNotMaps         = rule.Define("secrets.not-maps", "must be a map")
	ruleBadTexts        = rule.Define("secrets.texts", "a name or a text must be a string, not empty, and on one line (quote a number; only renew may have several lines)")
	ruleRepeatedPeople  = rule.Define("secrets.people-repeat", "people must not repeat a name")
	ruleBadKinds        = rule.Define("secrets.account-kind", "an account's kind is user or service")
	ruleEmptyAccounts   = rule.Define("secrets.accounts-empty", "accounts must not be empty (leave it out for an issuer without accounts)")
	rulePersons         = rule.Define("secrets.persons", "a user account names a person from people, a service account names none").Joined("; ")
	ruleIssuerExpires   = rule.Define("secrets.issuer-expires", "an issuer's expires can only be never (a date belongs on the credential)")
	rulePlaceholders    = rule.Define("secrets.renew-placeholders", "renew knows {account}, {label}, {name} and {keys}, without {account} and {label} for an issuer without accounts")
	ruleUnused          = rule.Define("secrets.unused", "no credential uses")
	ruleUnknownIssuers  = rule.Define("secrets.issuer-unknown", "a credential's issuer must be declared under issuers")
	ruleAlso            = rule.Define("secrets.also", "credentials kept elsewhere (also)").Joined("; ")
	ruleUnknownAccounts = rule.Define("secrets.account-unknown", "a credential's account must be declared under its issuer")
	ruleIncomplete      = rule.Define("secrets.incomplete", "a credential of an issuer with accounts needs account, label, scope and checked")
	ruleNoAccounts      = rule.Define("secrets.no-accounts", "a credential of an issuer without accounts has no account, label or checked")
	ruleDuplicateLabels = rule.Define("secrets.label-duplicate", "a label must be unique on its account")
	ruleExpires         = rule.Define("secrets.expires", "expires must be set exactly once, on the credential or on its issuer").Joined("; ")
	ruleBadDates        = rule.Define("secrets.dates", "expires is a date (YYYY-MM-DD) or never, checked is a date")
	ruleBadKeys         = rule.Define("secrets.keys", "keys must list at least one key, without repeats")
	ruleSharedKeys      = rule.Define("secrets.key-shared", "a key belongs to exactly one credential")
	ruleManyLocations   = rule.Define("secrets.key-places", "a key is stored in exactly one place")
	ruleNotStored       = rule.Define("secrets.key-not-stored", "the register names keys that are not stored anywhere")
	ruleNotRegistered   = rule.Define("secrets.key-not-registered", "these stored keys have no credential in the register")
	ruleStale           = rule.Define("secrets.checked-stale", "the value changed after the credential was last checked; update expires and label, then checked")
	ruleSopsConfig      = rule.Define("sops.config", ".sops.yaml can't be read").Joined("; ")
	ruleSopsUnsupported = rule.Define("sops.unsupported", "only dotenv, YAML and JSON SOPS files are supported")
	ruleSopsUnreadable  = rule.Define("sops.unreadable", "these files can't be read as dotenv, YAML or JSON")
	ruleSopsUnencrypted = rule.Define("sops.unencrypted", "a rule in .sops.yaml covers these files, but they are not encrypted")
	ruleSopsNoRule      = rule.Define("sops.no-rule", "these files are encrypted, but no rule in .sops.yaml covers them")
	ruleSopsRecipients  = rule.Define("sops.recipients", "the age recipients of these files differ from their rule in .sops.yaml (run sops updatekeys)")
	ruleSopsPlain       = rule.Define("sops.plain", "these values in encrypted files are plain text")
)
