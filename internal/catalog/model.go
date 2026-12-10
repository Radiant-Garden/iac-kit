// Package catalog is the core of the kit: it checks catalog.yml and derives the
// model from it (things, roles, groups, instances, names).
package catalog

// Form is the number of the model's form. A program that reads a model it
// was handed (the dns module hands on the catalog's) refuses another form.
const Form = 1

// Model is everything that follows from catalog.yml alone. Its JSON is what
// the catalog module's outputs were, key for key.
type Model struct {
	Site         Site                   `json:"site"`
	Apps         map[string]App         `json:"apps"`
	Instances    map[string]Instance    `json:"instances"`
	ServiceNames map[string]ServiceName `json:"service_names"`
	AcmeNames    map[string]AcmeName    `json:"acme_names"`
	Policies     map[string]Policy      `json:"policies"`
	Groups       Groups                 `json:"groups"`
	Routed       Routed                 `json:"routed"`
	Guests       map[string]Guest       `json:"guests"`
	SignIn       map[string]SignIn      `json:"sign_in"`
	Conventions  Conventions            `json:"conventions"`
}

type Site struct {
	Domains      Domains   `json:"domains"`
	Environments []string  `json:"environments"`
	DNS          *DNS      `json:"dns"`
	Acme         *Acme     `json:"acme"`
	AllowFrom    []string  `json:"allow_from"`
	Identity     *Identity `json:"identity"`
}

type Domains struct {
	Services *string `json:"services"`
}

type DNS struct {
	Provider           *string  `json:"provider"`
	DistributionGroups []string `json:"distribution_groups"`
}

type Acme struct {
	Provider      *string `json:"provider"`
	ChallengeZone *string `json:"challenge_zone"`
}

type Identity struct {
	Provider      *string `json:"provider"`
	RoleNamespace *string `json:"role_namespace"`
}

type App struct {
	Description string            `json:"description"`
	Access      map[string]Role   `json:"access"`
	Role        string            `json:"role"`
	Group       string            `json:"group"`
	Size        *Size             `json:"size"`
	SignIn      *AppSignIn        `json:"sign_in"`
	Instances   []string          `json:"instances"`
	Aliases     map[string]string `json:"aliases"`
}

// Role is a role of a thing: the ports it opens, the general groups that hold
// it, and its own user group.
type Role struct {
	Ports  []string `json:"ports"`
	Groups []string `json:"groups"`
	Group  string   `json:"group"`
}

type Size struct {
	Cores  *float64 `json:"cores"`
	Memory *float64 `json:"memory"`
	Disk   *float64 `json:"disk"`
}

type AppSignIn struct {
	RedirectPaths []string           `json:"redirect_paths"`
	Roles         map[string]*string `json:"roles"`
	Local         *string            `json:"local"`
	RefreshTokens bool               `json:"refresh_tokens"`
	IDTokenClaims []string           `json:"id_token_claims"`
}

type Instance struct {
	Name           string       `json:"name"`
	App            string       `json:"app"`
	Env            *string      `json:"env"`
	Host           *string      `json:"host"`
	Guest          *GuestFields `json:"guest"`
	Upstream       *string      `json:"upstream"`
	Networks       []string     `json:"networks"`
	ComposeProject *string      `json:"compose_project"`
	FQDN           string       `json:"fqdn"`
	Aliases        []string     `json:"aliases"`
	Hostnames      []string     `json:"hostnames"`
}

type GuestFields struct {
	Platform *string  `json:"platform"`
	Node     *string  `json:"node"`
	VMID     *float64 `json:"vm_id"`
	IP       *string  `json:"ip"`
}

type ServiceName struct {
	Type     string  `json:"type"`
	Name     string  `json:"name"`
	Instance *string `json:"instance"`
	Resource *string `json:"resource"`
	Target   *string `json:"target"`
}

type AcmeName struct {
	Name   string `json:"name"`
	Label  string `json:"label"`
	Target string `json:"target"`
}

type Policy struct {
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`
	Thing       string   `json:"thing"`
	Role        string   `json:"role"`
	Sources     []string `json:"sources"`
	Destination string   `json:"destination"`
	Protocol    string   `json:"protocol"`
	Ports       []string `json:"ports"`
}

type Groups struct {
	General map[string]string    `json:"general"`
	Roles   map[string]RoleGroup `json:"roles"`
}

type RoleGroup struct {
	Kind  string `json:"kind"`
	Thing string `json:"thing"`
	Role  string `json:"role"`
}

type Routed struct {
	Networks  map[string]Network  `json:"networks"`
	Resources map[string]Resource `json:"resources"`
}

type Network struct {
	Routers   []string `json:"routers"`
	Resources []string `json:"resources"`
}

type Resource struct {
	Name        string          `json:"name"`
	Network     string          `json:"network"`
	Description string          `json:"description"`
	Address     *string         `json:"address"`
	Range       *string         `json:"range"`
	Group       string          `json:"group"`
	FQDN        *string         `json:"fqdn"`
	Access      map[string]Role `json:"access"`
}

type Guest struct {
	App      string   `json:"app"`
	Platform *string  `json:"platform"`
	Node     *string  `json:"node"`
	VMID     *float64 `json:"vm_id"`
	IP       *string  `json:"ip"`
	Size     *Size    `json:"size"`
}

type SignIn struct {
	App           string             `json:"app"`
	Env           *string            `json:"env"`
	Local         bool               `json:"local"`
	URLs          []string           `json:"urls"`
	RedirectURIs  []string           `json:"redirect_uris"`
	Roles         map[string]*string `json:"roles"`
	RefreshTokens bool               `json:"refresh_tokens"`
	IDTokenClaims []string           `json:"id_token_claims"`
}

type Conventions struct {
	AliasNames *AliasNames `json:"alias_names"`
}

type AliasNames struct {
	Description string            `json:"description"`
	Patterns    map[string]string `json:"patterns"`
}
