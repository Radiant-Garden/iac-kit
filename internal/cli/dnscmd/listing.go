package dnscmd

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Radiant-Garden/iac-kit/internal/cli"
)

const listingHelp = `dns listing hetzner – what public zones at Hetzner really hold, as a listing
for ` + "`kit dns audit`" + `.

  kit dns listing hetzner <zone>... > listing.json
  kit dns listing hetzner --token-env T1 <zone>... --token-env T2 <zone>... > listing.json
  kit dns audit listing.json

Reads every record set of each zone from the Hetzner Cloud API and prints
{"public": {"<zone>": [{"name", "type", "ttl", "values"}]}}. TXT values are
printed as plain text: the API gives them quoted and, when long, in pieces.
Reads only; it changes nothing.

The API token comes from the environment and never appears in the
arguments of a process: from HCLOUD_TOKEN, or from the variable --token-env
names. A token reads one project, so zones in several projects are listed
in one call by naming a variable before each project's zones. A read-only
token is enough.
Exit status: 0 fine, 2 wrong use or the API could not be read.
`

var (
	envNameRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	zoneNameRe = regexp.MustCompile(`^[a-z0-9.-]+$`)
	quotedRe   = regexp.MustCompile(`^\s*"`)
	pieceRe    = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)
	escapeRe   = regexp.MustCompile(`\\(.)`)
)

// listedSet is one record set of a listing.
type listedSet struct {
	Name   string   `json:"name"`
	Type   string   `json:"type"`
	TTL    *float64 `json:"ttl"`
	Values []string `json:"values"`
}

// plainTXT turns `"one" "two"` into onetwo, with \" and \\ read back.
func plainTXT(v string) string {
	if !quotedRe.MatchString(v) {
		return v
	}
	var b strings.Builder
	for _, m := range pieceRe.FindAllStringSubmatch(v, -1) {
		b.WriteString(m[1])
	}
	return escapeRe.ReplaceAllString(b.String(), "$1")
}

// listing is `kit dns listing <provider>`: hetzner (public zones) or
// powerdns (internal zones).
func listing(o *cli.Options) error {
	args := o.Rest
	if len(args) > 0 && args[0] == "powerdns" {
		return listingPowerDNS(args[1:])
	}
	if len(args) == 0 || args[0] != "hetzner" {
		if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
			fmt.Fprint(cli.Stdout, listingHelp+"\n"+listingPowerDNSHelp)
			return nil
		}
		return cli.Fail(2, "dns listing: needs the provider to list: hetzner or powerdns")
	}
	args = args[1:]
	api := os.Getenv("HCLOUD_API")
	if api == "" {
		api = "https://api.hetzner.cloud/v1"
	}
	type zoneToken struct{ zone, env string }
	var zones []zoneToken
	env := "HCLOUD_TOKEN"
	for len(args) > 0 {
		a := args[0]
		switch {
		case a == "-h" || a == "--help":
			fmt.Fprint(cli.Stdout, listingHelp)
			return nil
		case a == "--token-env":
			if len(args) < 2 || !envNameRe.MatchString(args[1]) {
				return cli.Fail(2, "dns listing hetzner: --token-env needs the name of a variable")
			}
			env = args[1]
			args = args[2:]
		case strings.HasPrefix(a, "-"):
			fmt.Fprint(os.Stderr, listingHelp)
			return cli.Fail(2, "dns listing hetzner: unknown option %s", a)
		default:
			if !zoneNameRe.MatchString(a) {
				return cli.Fail(2, "dns listing hetzner: %q is not a zone name", a)
			}
			if os.Getenv(env) == "" {
				return cli.Fail(2, "dns listing hetzner: %s is not set", env)
			}
			zones = append(zones, zoneToken{a, env})
			args = args[1:]
		}
	}
	if len(zones) == 0 {
		fmt.Fprint(os.Stderr, listingHelp)
		return &cli.ExitError{Code: 2}
	}
	client := &http.Client{Timeout: 30 * time.Second}
	public := map[string][]listedSet{}
	for _, zt := range zones {
		sets := []listedSet{}
		for page := "1"; page != ""; {
			req, err := http.NewRequest("GET", fmt.Sprintf("%s/zones/%s/rrsets?per_page=100&page=%s", api, zt.zone, page), nil)
			if err != nil {
				return cli.Fail(2, "dns listing hetzner: %v", err)
			}
			req.Header.Set("Authorization", "Bearer "+os.Getenv(zt.env))
			resp, err := client.Do(req)
			if err != nil {
				return cli.Fail(2, "dns listing hetzner: cannot read zone %s:\n  %v", zt.zone, err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			var answer struct {
				RRSets *[]struct {
					Name    string   `json:"name"`
					Type    string   `json:"type"`
					TTL     *float64 `json:"ttl"`
					Records []struct {
						Value string `json:"value"`
					} `json:"records"`
				} `json:"rrsets"`
				Meta struct {
					Pagination struct {
						NextPage *int `json:"next_page"`
					} `json:"pagination"`
				} `json:"meta"`
				Error *struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			jerr := json.Unmarshal(body, &answer)
			if resp.StatusCode >= 400 {
				var b strings.Builder
				fmt.Fprintf(&b, "dns listing hetzner: cannot read zone %s:\n  the API answered %s", zt.zone, resp.Status)
				if jerr == nil && answer.Error != nil {
					if answer.Error.Message != "" {
						b.WriteString("\n  " + answer.Error.Message)
					}
					// The usual cause with more than one project.
					if answer.Error.Code == "not_found" {
						b.WriteString("\n  (a token reads one project only: is the zone in another one? --token-env names the variable for a project)")
					}
				}
				return &cli.ExitError{Code: 2, Msg: b.String()}
			}
			if jerr != nil || answer.RRSets == nil {
				return cli.Fail(2, "dns listing hetzner: unexpected answer for zone %s", zt.zone)
			}
			for _, s := range *answer.RRSets {
				ls := listedSet{Name: s.Name, Type: s.Type, TTL: s.TTL, Values: []string{}}
				for _, rec := range s.Records {
					v := rec.Value
					if s.Type == "TXT" {
						v = plainTXT(v)
					}
					ls.Values = append(ls.Values, v)
				}
				sets = append(sets, ls)
			}
			page = ""
			if n := answer.Meta.Pagination.NextPage; n != nil {
				page = strconv.Itoa(*n)
			}
		}
		public[zt.zone] = sets
	}
	cli.PrintJSON(map[string]any{"public": public})
	return nil
}
