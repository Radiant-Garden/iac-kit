// Package identity is the catalog's feature of sign-in: site.identity, an
// app's sign_in, the registrations derived from them, and their rules.
package identity

import (
	"fmt"
	"strings"

	"github.com/Radiant-Garden/iac-kit/internal/rule"
	"github.com/Radiant-Garden/iac-kit/internal/source"
	"github.com/Radiant-Garden/iac-kit/internal/tree"
)

// The rules of the feature. Their place in the catalog's report is in
// internal/catalog/rules.go.
var (
	RuleRoleNamespace    = rule.Define("catalog.role-namespace", "site.identity.role_namespace must be an https:// URL without a trailing slash (app-role IDs are derived from it)").Alone()
	RuleDuplicateRegs    = rule.Define("catalog.sign-in-duplicate", "sign-in registration names must be unique")
	RuleSignInNoIdentity = rule.Define("catalog.sign-in-without-identity", "sign_in needs site.identity")
	RuleRedirectPaths    = rule.Define("catalog.redirect-paths", "redirect_paths must list at least one path, each starting with /")
)

// Site is site.identity.
type Site struct {
	Provider      *string `json:"provider"`
	RoleNamespace *string `json:"role_namespace"`
}

// App is an app's sign_in.
type App struct {
	RedirectPaths []string           `json:"redirect_paths"`
	Roles         map[string]*string `json:"roles"`
	Local         *string            `json:"local"`
	RefreshTokens bool               `json:"refresh_tokens"`
	IDTokenClaims []string           `json:"id_token_claims"`
}

// Registration is one sign-in registration: an app in one environment, or
// its local one.
type Registration struct {
	App           string             `json:"app"`
	Env           *string            `json:"env"`
	Local         bool               `json:"local"`
	URLs          []string           `json:"urls"`
	RedirectURIs  []string           `json:"redirect_uris"`
	Roles         map[string]*string `json:"roles"`
	RefreshTokens bool               `json:"refresh_tokens"`
	IDTokenClaims []string           `json:"id_token_claims"`
}

// ReadSite reads site.identity; nil when it is not set.
func ReadSite(n *source.Node) *Site {
	if n.IsNull() {
		return nil
	}
	return &Site{Provider: n.Get("provider").Str(), RoleNamespace: n.Get("role_namespace").Str()}
}

// Provider is the item of the rule on providers when site.identity names one
// the kit has no driver for.
func Provider(sch *source.Schema, site *Site) *rule.Item {
	if site == nil {
		return nil
	}
	return tree.Provider(sch, "identity", site.Provider)
}

// CheckSite: app-role IDs are derived from role_namespace.
func CheckSite(set *rule.Set, sch *source.Schema, site *Site) {
	if site != nil && !tree.Pattern(sch, "/$defs/site/properties/identity/properties/role_namespace/pattern").MatchString(tree.OrNull(site.RoleNamespace)) {
		set.Fail(RuleRoleNamespace, tree.P("site", "identity", "role_namespace"))
	}
}

// ReadApp reads an app's sign_in; nil when it has none.
func ReadApp(n *source.Node) *App {
	if n.IsNull() {
		return nil
	}
	s := &App{
		RedirectPaths: tree.Texts(tree.StrList(n.Get("redirect_paths"))),
		Roles:         map[string]*string{},
		Local:         n.Get("local").Str(),
		IDTokenClaims: tree.Texts(tree.StrList(n.Get("id_token_claims"))),
	}
	for _, v := range n.Get("roles").KeyNames() {
		s.Roles[v] = n.Get("roles").Get(v).Str()
	}
	if b, ok := n.Get("refresh_tokens").BoolVal(); ok {
		s.RefreshTokens = b
	}
	return s
}

// Signing is an app with sign_in, as the core read it.
type Signing struct {
	App    string
	SignIn *App
	Node   *source.Node // its sign_in block
}

// Name is an instance's or an alias's name, with its app and the
// environment of its instance (nil when the instance has none).
type Name struct {
	Name, App string
	Env       *string
}

type regRow struct {
	key, app string
	env      *string
	local    bool
	urls     []string
}

// Registrations derives one registration per app and environment, with every
// name of that environment's instances and the aliases pointing at them,
// plus <app>-local when sign_in.local is set; and checks them. apps are the
// apps with sign_in, instances and aliases the names, all in the order of
// the file; suffix is the services domain.
func Registrations(set *rule.Set, site *Site, apps []Signing, instances, aliases []Name, suffix string) map[string]Registration {
	var rows []regRow
	for _, a := range apps {
		var envs []string
		for _, i := range instances {
			if i.App == a.App && i.Env != nil {
				envs = append(envs, *i.Env)
			}
		}
		for _, env := range tree.Distinct(envs) {
			urls := []string{}
			for _, i := range instances {
				if i.App == a.App && i.Env != nil && *i.Env == env {
					urls = append(urls, "https://"+i.Name+"."+suffix)
				}
			}
			for _, al := range aliases {
				if al.App == a.App && al.Env != nil && *al.Env == env {
					urls = append(urls, "https://"+al.Name+"."+suffix)
				}
			}
			rows = append(rows, regRow{key: a.App + "-" + env, app: a.App, env: tree.Strp(env), urls: urls})
		}
	}
	signIn := map[string]*App{}
	for _, a := range apps {
		signIn[a.App] = a.SignIn
		if a.SignIn.Local != nil {
			rows = append(rows, regRow{key: a.App + "-local", app: a.App, local: true, urls: []string{*a.SignIn.Local}})
		}
	}
	out := map[string]Registration{}
	var dr tree.Grouped[regRow]
	for _, r := range rows {
		dr.Add(r.key, r)
		if _, ok := out[r.key]; ok {
			continue
		}
		si := signIn[r.app]
		reg := Registration{App: r.app, Env: r.env, Local: r.local, URLs: r.urls, RedirectURIs: []string{}, Roles: si.Roles, RefreshTokens: si.RefreshTokens, IDTokenClaims: si.IDTokenClaims}
		for _, u := range r.urls {
			for _, pth := range si.RedirectPaths {
				reg.RedirectURIs = append(reg.RedirectURIs, u+pth)
			}
		}
		out[r.key] = reg
	}

	var dupRegs, noIdentity, badRedirects []rule.Item
	for _, k := range dr.Sorted() {
		if g := dr.By[k]; len(g) > 1 {
			names := make([]string, len(g))
			for j, x := range g {
				names[j] = x.app
			}
			text := fmt.Sprintf("%s (%s)", k, strings.Join(names, ", "))
			for _, x := range g {
				dupRegs = append(dupRegs, tree.At(text, tree.P("apps", x.app, "sign_in")))
			}
		}
	}
	for _, a := range apps {
		if site == nil {
			noIdentity = append(noIdentity, tree.At(a.App, tree.P("apps", a.App, "sign_in")))
		}
		rp := tree.StrList(a.Node.Get("redirect_paths"))
		if len(rp) == 0 {
			badRedirects = append(badRedirects, tree.At(a.App+": (none)", tree.P("apps", a.App, "sign_in", "redirect_paths")))
		}
		for _, x := range rp {
			if !strings.HasPrefix(x.Text, "/") {
				badRedirects = append(badRedirects, tree.At(a.App+": "+x.Text, x.Path))
			}
		}
	}
	set.Report(RuleDuplicateRegs, dupRegs...)
	set.Report(RuleSignInNoIdentity, noIdentity...)
	set.Report(RuleRedirectPaths, badRedirects...)
	return out
}
