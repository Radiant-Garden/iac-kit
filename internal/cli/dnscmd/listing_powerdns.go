package dnscmd

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Radiant-Garden/iac-kit/internal/cli"
)

const listingPowerDNSHelp = `dns listing powerdns – what internal zones on a PowerDNS server really hold,
as a listing for ` + "`kit dns audit`" + `.

  kit dns listing powerdns --url http://100.64.0.21:8081 <zone>... > listing.json
  kit dns audit listing.json

Reads every record set of each zone through the server's API and prints
{"internal": {"<zone>": [{"name", "type", "ttl", "values"}]}}, names relative
to the zone (@ for the zone itself). TXT values are printed as plain text.
A record set whose TTL is --default-ttl (300, what dns-powerdns writes where
the list states none) is printed without one. Disabled records are left out:
the server does not answer them. Reads only; it changes nothing.

Two servers that stand alone are two listings, each audited by itself.

The API key comes from the environment and never appears in the arguments
of a process: from PDNS_API_KEY, or from the variable --key-env names.
Exit status: 0 fine, 2 wrong use or the API could not be read.
`

func listingPowerDNS(args []string) error {
	server, env, defaultTTL := "", "PDNS_API_KEY", 300.0
	var zones []string
	for len(args) > 0 {
		a := args[0]
		switch {
		case a == "-h" || a == "--help":
			fmt.Fprint(cli.Stdout, listingPowerDNSHelp)
			return nil
		case a == "--url" || a == "--key-env" || a == "--default-ttl":
			if len(args) < 2 {
				return cli.Fail(2, "dns listing powerdns: %s needs a value", a)
			}
			v := args[1]
			switch a {
			case "--url":
				u, err := url.Parse(v)
				if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
					return cli.Fail(2, "dns listing powerdns: --url needs the API's address, e.g. http://100.64.0.21:8081")
				}
				server = strings.TrimSuffix(v, "/")
			case "--key-env":
				if !envNameRe.MatchString(v) {
					return cli.Fail(2, "dns listing powerdns: --key-env needs the name of a variable")
				}
				env = v
			default:
				f, err := strconv.ParseFloat(v, 64)
				if err != nil || f < 0 {
					return cli.Fail(2, "dns listing powerdns: --default-ttl needs a number of seconds")
				}
				defaultTTL = f
			}
			args = args[2:]
		case strings.HasPrefix(a, "-"):
			fmt.Fprint(os.Stderr, listingPowerDNSHelp)
			return cli.Fail(2, "dns listing powerdns: unknown option %s", a)
		default:
			if !zoneNameRe.MatchString(a) {
				return cli.Fail(2, "dns listing powerdns: %q is not a zone name", a)
			}
			zones = append(zones, strings.TrimSuffix(a, "."))
			args = args[1:]
		}
	}
	if server == "" || len(zones) == 0 {
		fmt.Fprint(os.Stderr, listingPowerDNSHelp)
		return cli.Fail(2, "dns listing powerdns: needs --url and at least one zone")
	}
	key := os.Getenv(env)
	if key == "" {
		return cli.Fail(2, "dns listing powerdns: %s is not set", env)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	internal := map[string][]listedSet{}
	for _, zone := range zones {
		req, err := http.NewRequest("GET", server+"/api/v1/servers/localhost/zones/"+zone+".", nil)
		if err != nil {
			return cli.Fail(2, "dns listing powerdns: %v", err)
		}
		req.Header.Set("X-API-Key", key)
		resp, err := client.Do(req)
		if err != nil {
			return cli.Fail(2, "dns listing powerdns: cannot read zone %s:\n  %v", zone, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var answer struct {
			RRSets *[]struct {
				Name    string   `json:"name"`
				Type    string   `json:"type"`
				TTL     *float64 `json:"ttl"`
				Records []struct {
					Content  string `json:"content"`
					Disabled bool   `json:"disabled"`
				} `json:"records"`
			} `json:"rrsets"`
			Error string `json:"error"`
		}
		jerr := json.Unmarshal(body, &answer)
		if resp.StatusCode >= 400 {
			msg := fmt.Sprintf("dns listing powerdns: cannot read zone %s:\n  the API answered %s", zone, resp.Status)
			if jerr == nil && answer.Error != "" {
				msg += "\n  " + answer.Error
			}
			if resp.StatusCode == 401 {
				msg += "\n  (the key in " + env + " is not this server's)"
			}
			return &cli.ExitError{Code: 2, Msg: msg}
		}
		if jerr != nil || answer.RRSets == nil {
			return cli.Fail(2, "dns listing powerdns: unexpected answer for zone %s", zone)
		}
		sets := []listedSet{}
		apex := zone + "."
		for _, s := range *answer.RRSets {
			name := "@"
			if s.Name != apex {
				name = strings.TrimSuffix(s.Name, "."+apex)
			}
			ls := listedSet{Name: name, Type: s.Type, TTL: s.TTL, Values: []string{}}
			if s.TTL != nil && *s.TTL == defaultTTL {
				ls.TTL = nil
			}
			for _, rec := range s.Records {
				if rec.Disabled {
					continue
				}
				v := rec.Content
				if s.Type == "TXT" {
					v = plainTXT(v)
				}
				ls.Values = append(ls.Values, v)
			}
			if len(ls.Values) > 0 {
				sets = append(sets, ls)
			}
		}
		internal[zone] = sets
	}
	cli.PrintJSON(map[string]any{"internal": internal})
	return nil
}
