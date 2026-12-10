// Package secrets checks a register of credentials (secrets/register.yml)
// against what the store holds, and derives the model the `kit secrets`
// commands answer from.
//
// The register says what can't be derived: who issued a credential, on which
// account, what it is called there, what it may do and when it expires. Where
// a key is stored and when its value last changed come from an inventory,
// which Sops reads from SOPS files without decrypting them. Credentials that
// OpenTofu makes itself (also) join the same model.
package secrets

// Model is what follows from the register, the store and `also`. Its JSON is
// what bin/secrets printed up to 0.6.0 for `json`, key for key.
type Model struct {
	People      []string              `json:"people"`
	Issuers     map[string]Issuer     `json:"issuers"`
	Credentials map[string]Credential `json:"credentials"`
	Files       map[string]File       `json:"files"`
}

type Issuer struct {
	URL      *string            `json:"url"`
	Renew    *string            `json:"renew"`
	Expires  *string            `json:"expires"`
	Accounts map[string]Account `json:"accounts"`
}

type Account struct {
	Kind   *string `json:"kind"`
	Person *string `json:"person"`
}

// Credential is one of the register or one kept elsewhere (from also), which
// has no keys and no `checked`.
type Credential struct {
	Issuer    string   `json:"issuer"`
	Account   *string  `json:"account"`
	Kind      *string  `json:"kind"`
	Person    *string  `json:"person"`
	Label     *string  `json:"label"`
	Scope     *string  `json:"scope"`
	Expires   *string  `json:"expires"`
	Checked   *string  `json:"checked"`
	Keys      []string `json:"keys"`
	URL       *string  `json:"url"`
	Renew     *string  `json:"renew"`
	Stored    []Stored `json:"stored"`
	Changed   *string  `json:"changed"`
	Automatic bool     `json:"automatic"`
}

// Stored is where one key of a credential is.
type Stored struct {
	Key      string  `json:"key"`
	Location string  `json:"location"`
	Changed  *string `json:"changed"`
	Update   *string `json:"update"`
}

// Entry is one key the store holds: the inventory the register is checked
// against.
type Entry struct {
	Key      string  `json:"key"`
	Location string  `json:"location"`
	Changed  *string `json:"changed"`
	Update   *string `json:"update"`
}

// File is a SOPS file: its format, the top-level keys that hold secrets, those
// left plain on purpose, and its age recipients.
type File struct {
	Format     string   `json:"format"`
	Keys       []string `json:"keys"`
	Plain      []string `json:"plain"`
	Recipients []string `json:"recipients"`
}
