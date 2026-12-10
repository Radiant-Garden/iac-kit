package dnscmd

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Radiant-Garden/iac-kit/internal/cli"
	"github.com/Radiant-Garden/iac-kit/internal/kittest"
)

var examples = filepath.Join(kittest.Repo(), "examples")

// The printed answer of each command on the examples. The text was compared
// with the last bash release's output (equal, JSON with sorted keys).
func TestCommands(t *testing.T) {
	td, _ := filepath.Abs("testdata")
	kittest.Golden(t, examples, filepath.Join(td, "calls.txt"), filepath.Join(td, "example.golden"),
		"dns", []string{"-c", "catalog/catalog.yml", "-f", "dns/records.yml"}, Main)
}

// run runs kit dns in examples/ and returns what it printed and its code.
func runDNS(t *testing.T, args ...string) (string, int) {
	t.Helper()
	wd, _ := os.Getwd()
	os.Chdir(examples)
	defer os.Chdir(wd)
	var out bytes.Buffer
	saved := cli.Stdout
	cli.Stdout = &out
	defer func() { cli.Stdout = saved }()
	err := Main(append([]string{"-c", "catalog/catalog.yml"}, args...))
	code := 0
	if e, ok := err.(*cli.ExitError); ok {
		code = e.Code
		out.WriteString(e.Msg)
	} else if err != nil {
		t.Fatal(err)
	}
	return out.String(), code
}

// init writes a file that passes every rule, and audit finds no difference
// between it and the listing it came from.
func TestInitRoundTrip(t *testing.T) {
	out, code := runDNS(t, "init", "dns/listings/public.json")
	if code != 0 {
		t.Fatalf("init: %d %s", code, out)
	}
	f := filepath.Join(t.TempDir(), "records.yml")
	os.WriteFile(f, []byte(out), 0o644)
	if got, code := runDNS(t, "-f", f, "check"); code != 0 {
		t.Fatalf("the file init writes breaks a rule: %s", got)
	}
	got, code := runDNS(t, "-f", f, "audit", "dns/listings/public.json")
	if code != 0 || !strings.Contains(got, "audit: 28 records match, 0 differences") {
		t.Fatalf("audit after init: %d %s", code, got)
	}
}

// A stand-in for the network, as ci/check-dns.sh had for dig and curl. One
// target is gone, one host exists without an address, the target of a DKIM
// CNAME exists and has no address either (it holds a TXT record); one name
// answers on 443 with a certificate that is not its own, one answers nothing.
type fakeNet struct{ fetched []string }

func (f *fakeNet) ask(name, t string) string {
	switch name {
	case "gone.example.net":
		return "nxdomain"
	case "autodiscover.example.net", "selector1-example-org._domainkey.example.net":
		return "nodata"
	}
	return "exists"
}

func (f *fakeNet) fetch(scheme, port, name, target string) int {
	f.fetched = append(f.fetched, strings.Join([]string{scheme, port, name, target}, " "))
	switch {
	case name == "old.example.org" && port == "443":
		return 60
	case name == "host.example.com":
		return 7
	case strings.Contains(name, "erp.example.org"):
		return 6
	}
	return 0
}

func probe(t *testing.T, n network, records string, args ...string) (string, int) {
	t.Helper()
	wd, _ := os.Getwd()
	os.Chdir(examples)
	defer os.Chdir(wd)
	o, err := cli.ParseOptions("dns", append([]string{"probe"}, args...), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	r := &run{o: o, catalog: "catalog/catalog.yml", file: records}
	if err := r.load(nil); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	saved := cli.Stdout
	cli.Stdout = &out
	defer func() { cli.Stdout = saved }()
	code := 0
	if e, ok := r.probe(n).(*cli.ExitError); ok {
		code = e.Code
		out.WriteString(e.Msg)
	}
	return out.String(), code
}

func TestProbe(t *testing.T) {
	for _, c := range []struct {
		what, file string
		args       []string
		code       int
		want, not  []string
	}{
		{"a name that is gone is found", "dns/lint/records.yml", nil, 1, []string{"gone.example.net does not exist", "probe: 2 asked, 1 findings"}, nil},
		{"a host that exists without an address is found; a DKIM target needs none", "dns/records.yml", nil, 1, []string{"autodiscover.example.net exists but has no address"}, []string{"selector1"}},
		{"--connect finds a certificate that is not the name's, and gives a hint for no answer", "dns/lint/records.yml", []string{"--connect"}, 1,
			[]string{"203.0.113.9 answers https://old.example.org with a certificate that is not for this name", "probe: 5 asked, 2 findings, 1 hints", "a service on another port looks the same"}, nil},
		{"nothing to ask is fine", "dns/dns-off.yml", nil, 0, []string{"probe: 0 asked, 0 findings"}, nil},
	} {
		n := &fakeNet{}
		out, code := probe(t, n, c.file, c.args...)
		if code != c.code {
			t.Errorf("%s: code %d, want %d: %s", c.what, code, c.code, out)
		}
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: %q not in %s", c.what, w, out)
			}
		}
		for _, w := range c.not {
			if strings.Contains(out, w) {
				t.Errorf("%s: %q in %s", c.what, w, out)
			}
		}
		if len(c.args) > 0 {
			all := strings.Join(n.fetched, "\n")
			if strings.Contains(all, "100.64.0.5") {
				t.Errorf("probe connects to a private address: %s", all)
			}
			if !strings.Contains(all, "https 443 old.example.org 203.0.113.9") {
				t.Errorf("probe does not ask the address the file states, under the name: %s", all)
			}
		}
	}
	if _, code := probe(t, &fakeNet{}, "dns/records.yml", "--nope"); code != 2 {
		t.Errorf("an unknown option of probe is wrong use, got %d", code)
	}
}

// The DNS client against a stand-in server: a name that does not exist, a
// name without a record of the type, a name with one, a CNAME.
func TestQuery(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no UDP on localhost:", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			name := qname(q)
			resp := append([]byte{}, q...)
			resp[2] |= 0x80
			switch name {
			case "gone.example.net":
				resp[3] = 3
			case "has.example.net", "alias.example.net":
				typ := binary.BigEndian.Uint16(q[n-4 : n-2])
				if name == "alias.example.net" {
					typ = 5
				}
				resp[7] = 1
				resp = append(resp, 0xc0, 12, byte(typ>>8), byte(typ), 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 1)
			}
			pc.WriteTo(resp, addr)
		}
	}()
	server := pc.LocalAddr().String()
	for name, want := range map[string]string{"gone.example.net": "nxdomain", "empty.example.net": "nodata", "has.example.net": "exists", "alias.example.net": "exists"} {
		if got := query(server, name, "A", 2*time.Second); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

func qname(q []byte) string {
	var labels []string
	for off := 12; off < len(q) && q[off] != 0; {
		l := int(q[off])
		labels = append(labels, string(q[off+1:off+1+l]))
		off += 1 + l
	}
	return strings.Join(labels, ".")
}

// What a connection says, as curl's exit status did.
func TestFetch(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	// The test server's certificate is for example.com, from no authority
	// this machine trusts: a certificate that is not for the name.
	if got := (defaultNetwork{}).fetch("https", port, "old.example.org", host); got != 60 {
		t.Errorf("a foreign certificate: %d, want 60", got)
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "www.example.org" {
			t.Errorf("asked as %q, not as the name", r.Host)
		}
	}))
	defer plain.Close()
	host, port, _ = net.SplitHostPort(strings.TrimPrefix(plain.URL, "http://"))
	if got := (defaultNetwork{}).fetch("http", port, "www.example.org", host); got != 0 {
		t.Errorf("an answer: %d, want 0", got)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	_, port, _ = net.SplitHostPort(l.Addr().String())
	l.Close()
	if got := (defaultNetwork{}).fetch("http", port, "www.example.org", "127.0.0.1"); got != 7 {
		t.Errorf("nothing listening: %d, want 7", got)
	}
	_ = tls.VersionTLS12
}

// The listing from Hetzner, against a stand-in API.
func TestListingHetzner(t *testing.T) {
	var asked []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path+" "+r.Header.Get("Authorization"))
		switch {
		case strings.Contains(r.URL.Path, "/zones/gone.example.org/"):
			w.WriteHeader(404)
			fmt.Fprint(w, `{"error":{"code":"not_found","message":"zone not found"}}`)
		case r.URL.Query().Get("page") == "1" && strings.Contains(r.URL.Path, "example.org"):
			fmt.Fprint(w, `{"rrsets":[{"name":"@","type":"TXT","ttl":3600,"records":[{"value":"\"v=spf1 include:spf.example.net -all\""},{"value":"\"site-\" \"verification=\\\"4f1c2a\\\"\""}]},
			  {"name":"@","type":"NS","ttl":null,"records":[{"value":"ns1.example.net."}]}],"meta":{"pagination":{"page":1,"next_page":2}}}`)
		default:
			fmt.Fprint(w, `{"rrsets":[{"name":"www","type":"A","ttl":null,"records":[{"value":"203.0.113.5"}]}],"meta":{"pagination":{"page":2,"next_page":null}}}`)
		}
	}))
	defer api.Close()
	t.Setenv("HCLOUD_API", api.URL)
	t.Setenv("HCLOUD_TOKEN", "token-for-the-test")
	list := func(args ...string) (string, int) {
		var out bytes.Buffer
		saved := cli.Stdout
		cli.Stdout = &out
		defer func() { cli.Stdout = saved }()
		err := Main(append([]string{"listing", "hetzner"}, args...))
		if e, ok := err.(*cli.ExitError); ok {
			return out.String() + e.Msg, e.Code
		}
		return out.String(), 0
	}
	out, code := list("example.org")
	if code != 0 {
		t.Fatalf("listing: %d %s", code, out)
	}
	v, _ := parseJSON([]byte(out))
	sets := listedSets(v.get("public").get("example.org"))
	if len(sets) != 3 || sets[0].typ != "TXT" || sets[2].name != "www" {
		t.Errorf("the listing follows the pages of the API: %s", out)
	}
	if got := strings.Join(sets[0].values, "|"); got != `v=spf1 include:spf.example.net -all|site-verification="4f1c2a"` {
		t.Errorf("TXT values come out as plain text, pieces joined: %s", got)
	}
	if !strings.Contains(asked[0], "Bearer token-for-the-test") {
		t.Errorf("the token is sent: %v", asked)
	}
	out, code = list("gone.example.org")
	if code != 2 || !strings.Contains(out, "zone not found") || !strings.Contains(out, "is the zone in another one?") {
		t.Errorf("an unknown zone: %d %s", code, out)
	}
	asked = nil
	t.Setenv("MAIN", "token-main")
	t.Setenv("ACME", "token-acme")
	out, code = list("--token-env", "MAIN", "example.org", "--token-env", "ACME", "acme.example.com")
	if code != 0 || !strings.Contains(strings.Join(asked, "\n"), "/zones/acme.example.com/rrsets Bearer token-acme") || !strings.Contains(strings.Join(asked, "\n"), "/zones/example.org/rrsets Bearer token-main") {
		t.Errorf("zones of two projects, each with its own token: %d %v %s", code, asked, out)
	}
	os.Unsetenv("NOPE")
	if out, code = list("--token-env", "NOPE", "example.org"); code != 2 || !strings.Contains(out, "NOPE is not set") {
		t.Errorf("an unset variable is named: %d %s", code, out)
	}
	os.Unsetenv("HCLOUD_TOKEN")
	if out, code = list("example.org"); code != 2 || !strings.Contains(out, "HCLOUD_TOKEN is not set") {
		t.Errorf("a missing token is named: %d %s", code, out)
	}
}

// The listing from PowerDNS, against a stand-in API.
func TestListingPowerDNS(t *testing.T) {
	var asked []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path+" "+r.Header.Get("X-API-Key"))
		switch {
		case r.Header.Get("X-API-Key") != "key-for-the-test":
			w.WriteHeader(401)
		case strings.HasSuffix(r.URL.Path, "/zones/gone.example.org."):
			w.WriteHeader(404)
			fmt.Fprint(w, `{"error":"Could not find domain 'gone.example.org.'"}`)
		default:
			fmt.Fprint(w, `{"name":"svc.example.org.","rrsets":[
			  {"name":"svc.example.org.","type":"NS","ttl":3600,"records":[{"content":"resolver-01-prod.svc.example.org.","disabled":false}]},
			  {"name":"wiki-01-prod.svc.example.org.","type":"LUA","ttl":300,"records":[{"content":"A \"';if netmask({'100.64.0.0/10'}) then return '100.64.0.11' end return '192.0.2.11'\"","disabled":false}]},
			  {"name":"note.svc.example.org.","type":"TXT","ttl":60,"records":[{"content":"\"one \" \"two\"","disabled":false}]},
			  {"name":"off.svc.example.org.","type":"A","ttl":300,"records":[{"content":"192.0.2.9","disabled":true}]}]}`)
		}
	}))
	defer api.Close()
	t.Setenv("PDNS_API_KEY", "key-for-the-test")
	list := func(args ...string) (string, int) {
		var out bytes.Buffer
		saved := cli.Stdout
		cli.Stdout = &out
		defer func() { cli.Stdout = saved }()
		err := Main(append([]string{"listing", "powerdns"}, args...))
		if e, ok := err.(*cli.ExitError); ok {
			return out.String() + e.Msg, e.Code
		}
		return out.String(), 0
	}
	out, code := list("--url", api.URL+"/", "svc.example.org")
	if code != 0 {
		t.Fatalf("listing: %d %s", code, out)
	}
	if !strings.Contains(asked[0], "/api/v1/servers/localhost/zones/svc.example.org. key-for-the-test") {
		t.Errorf("the zone is asked for with the key: %v", asked)
	}
	v, _ := parseJSON([]byte(out))
	sets := listedSets(v.get("internal").get("svc.example.org"))
	if len(sets) != 3 || sets[0].name != "@" || sets[1].name != "wiki-01-prod" || sets[1].typ != "LUA" {
		t.Errorf("names relative to the zone, disabled records left out: %s", out)
	}
	if !sets[1].ttl.isNull() || sets[2].ttl.isNull() {
		t.Errorf("the default ttl is printed as none, another one as it is: %s", out)
	}
	if got := strings.Join(sets[2].values, "|"); got != "one two" {
		t.Errorf("TXT values come out as plain text: %s", got)
	}
	if out, code = list("--url", api.URL, "gone.example.org"); code != 2 || !strings.Contains(out, "Could not find domain") {
		t.Errorf("an unknown zone: %d %s", code, out)
	}
	t.Setenv("OTHER", "wrong")
	if out, code = list("--url", api.URL, "--key-env", "OTHER", "svc.example.org"); code != 2 || !strings.Contains(out, "is not this server's") {
		t.Errorf("a wrong key is said so: %d %s", code, out)
	}
	if out, code = list("--url", "100.64.0.21:8081", "svc.example.org"); code != 2 || !strings.Contains(out, "--url needs") {
		t.Errorf("an address without scheme: %d %s", code, out)
	}
	os.Unsetenv("PDNS_API_KEY")
	if out, code = list("--url", api.URL, "svc.example.org"); code != 2 || !strings.Contains(out, "PDNS_API_KEY is not set") {
		t.Errorf("a missing key is named: %d %s", code, out)
	}
}
