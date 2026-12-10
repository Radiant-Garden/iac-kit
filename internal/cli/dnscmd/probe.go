package dnscmd

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Radiant-Garden/iac-kit/internal/cli"
)

// network is what probe asks; tests give a stand-in.
type network interface {
	// ask says whether name has a record of type t: exists, nodata,
	// nxdomain or unknown.
	ask(name, t string) string
	// fetch asks target as if it were name (scheme://name/ on port) and says
	// what curl's exit status would have said: 0 an answer, 60 a
	// certificate that is not the name's, 6 the target does not resolve, 7
	// nothing listens, 28 no answer in time, 1 anything else.
	fetch(scheme, port, name, target string) int
}

type probeRow struct {
	Level   string `json:"level"`
	Zone    string `json:"zone"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Finding string `json:"finding"`
}

type probeAsk struct {
	what, zone, name, typ, kind, target string
}

func (a probeAsk) line() string {
	return strings.Join([]string{a.what, a.zone, a.name, a.typ, a.kind, a.target}, "\t")
}

// probe asks the network about what the file points at outside itself. What
// the answer is depends on where it is asked from; never part of a plan.
func (r *run) probe(net network) error {
	connect := false
	for _, o := range r.o.Rest {
		if o == "--connect" {
			connect = true
			continue
		}
		return cli.Fail(2, "dns probe: unknown option %s", o)
	}
	asks := probeAsks(r)
	var found []probeRow
	add := func(level string, a probeAsk, text string) {
		found = append(found, probeRow{Level: level, Zone: a.zone, Name: a.name, Type: a.typ, Finding: text})
	}
	asked := 0
	for _, a := range asks {
		switch a.what {
		case "resolve":
			asked++
			first, second := "A", "AAAA"
			switch a.kind {
			case "name":
				// Only that the name is there: it holds a TXT record or none we know of.
				first, second = "TXT", ""
			case "mail":
				first, second = "MX", "A"
			}
			answer := net.ask(a.target, first)
			if answer == "exists" {
				continue
			}
			if answer == "nodata" && second != "" {
				answer = net.ask(a.target, second)
			}
			switch answer {
			case "exists":
			case "nxdomain":
				add("finding", a, a.target+" does not exist")
			case "nodata":
				switch a.kind {
				case "name":
				case "mail":
					add("finding", a, a.target+" exists but has neither a mail server nor an address")
				default:
					add("finding", a, a.target+" exists but has no address")
				}
			default:
				add("finding", a, a.target+": the resolver gave no answer")
			}
		case "connect":
			if !connect {
				continue
			}
			asked++
			// kind holds the name here, target what the file points it at.
			fqdn := a.kind
			switch net.fetch("https", "443", fqdn, a.target) {
			case 60, 51:
				add("finding", a, fmt.Sprintf("%s answers https://%s with a certificate that is not for this name", a.target, fqdn))
			case 6:
				// The target of a CNAME is gone; the resolve step has said so.
			case 7, 28:
				// Nothing on 443. On 80 neither: a hint, not a finding.
				if s := net.fetch("http", "80", fqdn, a.target); s == 7 || s == 28 {
					add("hint", a, fmt.Sprintf("%s answers on neither 443 nor 80: is what %s points at still yours? (a service on another port looks the same)", a.target, fqdn))
				}
			}
		}
	}
	findings, hints := 0, 0
	for _, f := range found {
		if f.Level == "finding" {
			findings++
		} else {
			hints++
		}
	}
	if r.o.JSON {
		cli.PrintJSON(cli.NonNil(found))
	} else {
		var rows [][]string
		for _, f := range found {
			rows = append(rows, []string{f.Zone, f.Name, f.Type, f.Finding})
		}
		table("ZONE\tNAME\tTYPE\tFINDING", rows)
		line := fmt.Sprintf("probe: %d asked, %d findings", asked, findings)
		if hints > 0 {
			line += fmt.Sprintf(", %d hints", hints)
		}
		fmt.Fprintln(cli.Stdout, line)
	}
	if findings > 0 {
		return &cli.ExitError{Code: 1}
	}
	return nil
}

// probeAsks is what to ask, sorted and without repeats:
//
//	resolve  a name outside the file's public zones that a public record
//	         points at. kind: address (a host: a CNAME target, an MX host),
//	         name (the target of a CNAME at an _underscore name, which holds
//	         a TXT record and never an address), mail (the domain of a DMARC
//	         report address).
//	connect  with --connect, what a public name points at when that is
//	         outside the root: the target of a CNAME, or a fixed address.
//	         Not a private address: it answers nobody from outside.
func probeAsks(r *run) []probeAsk {
	zones := cli.Sorted(r.m.Zones.Public)
	outside := func(n string) bool { return zoneOf(zones, n) == "" }
	var recs []struct {
		zone, name, typ, fqdn string
		vals                  []string
		to                    *string
	}
	for _, rec := range sortedRecs(r.m) {
		if rec.Horizon == "public" && rec.Values != nil {
			recs = append(recs, struct {
				zone, name, typ, fqdn string
				vals                  []string
				to                    *string
			}{rec.Zone, rec.Name, rec.TypeText(), rec.FQDN, *rec.Values, rec.To})
		}
	}
	var lines []string
	byLine := map[string]probeAsk{}
	put := func(a probeAsk) {
		l := a.line()
		if _, ok := byLine[l]; !ok {
			byLine[l] = a
			lines = append(lines, l)
		}
	}
	for _, rec := range recs {
		z := "public/" + rec.zone
		if rec.typ == "CNAME" {
			kind := "address"
			if underRe.MatchString(rec.name) {
				kind = "name"
			}
			for _, v := range rec.vals {
				if h := host(v); outside(h) {
					put(probeAsk{"resolve", z, rec.name, rec.typ, kind, h})
				}
			}
		}
		if rec.typ == "MX" {
			for _, v := range rec.vals {
				if v == "0 ." {
					continue
				}
				f := strings.Split(v, " ")
				if h := host(f[len(f)-1]); outside(h) {
					put(probeAsk{"resolve", z, rec.name, rec.typ, "address", h})
				}
			}
		}
		if rec.name == "_dmarc" && rec.typ == "TXT" {
			for _, v := range rec.vals {
				var hosts []string
				for _, mm := range mailtoRe.FindAllStringSubmatch(v, -1) {
					hosts = append(hosts, host(mm[1]))
				}
				for _, h := range uniqueSorted(hosts) {
					if outside(h) {
						put(probeAsk{"resolve", z, rec.name, rec.typ, "mail", h})
					}
				}
			}
		}
	}
	for _, rec := range recs {
		if underRe.MatchString(rec.name) || len(rec.vals) == 0 {
			continue
		}
		z := "public/" + rec.zone
		if rec.typ == "CNAME" {
			if h := host(rec.vals[0]); outside(h) {
				put(probeAsk{"connect", z, rec.name, rec.typ, rec.fqdn, h})
			}
		}
		if rec.typ == "A" && rec.to == nil && !private4(rec.vals[0]) {
			put(probeAsk{"connect", z, rec.name, rec.typ, rec.fqdn, rec.vals[0]})
		}
	}
	slices.Sort(lines)
	out := make([]probeAsk, len(lines))
	for i, l := range lines {
		out[i] = byLine[l]
	}
	return out
}

// defaultNetwork asks the resolver of the machine and connects from here.
type defaultNetwork struct{}

var qtypes = map[string]uint16{"A": 1, "MX": 15, "TXT": 16, "AAAA": 28}

// ask sends one query (no retry, three seconds) to the first nameserver of
// /etc/resolv.conf, as `dig +time=3 +tries=1` did: Go's own resolver does not
// tell a name that does not exist from one without that type.
func (defaultNetwork) ask(name, t string) string {
	server := nameserver()
	if server == "" {
		return "unknown"
	}
	return query(server, name, t, 3*time.Second)
}

func nameserver() string {
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(data), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "nameserver" {
			return net.JoinHostPort(strings.SplitN(f[1], "%", 2)[0], "53")
		}
	}
	return ""
}

// query asks server for name and type t: exists when the answer holds a
// record of that type or a CNAME, nodata for NOERROR without one, nxdomain,
// or unknown.
func query(server, name, t string, timeout time.Duration) string {
	qt, ok := qtypes[t]
	if !ok {
		return "unknown"
	}
	msg, id, err := buildQuery(name, qt)
	if err != nil {
		return "unknown"
	}
	conn, err := net.DialTimeout("udp", server, timeout)
	if err != nil {
		return "unknown"
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(msg); err != nil {
		return "unknown"
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return "unknown"
		}
		if n < 12 || binary.BigEndian.Uint16(buf[0:2]) != id {
			continue
		}
		return readAnswer(buf[:n], qt)
	}
}

func buildQuery(name string, qt uint16) ([]byte, uint16, error) {
	var idb [2]byte
	rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	msg := []byte{idb[0], idb[1], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, 0, errors.New("bad name")
		}
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0, byte(qt>>8), byte(qt), 0, 1)
	return msg, id, nil
}

func readAnswer(b []byte, qt uint16) string {
	switch b[3] & 0x0f {
	case 0:
	case 3:
		return "nxdomain"
	default:
		return "unknown"
	}
	qd := int(binary.BigEndian.Uint16(b[4:6]))
	an := int(binary.BigEndian.Uint16(b[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		var ok bool
		if off, ok = skipName(b, off); !ok || off+4 > len(b) {
			return "unknown"
		}
		off += 4
	}
	for i := 0; i < an; i++ {
		var ok bool
		if off, ok = skipName(b, off); !ok || off+10 > len(b) {
			return "unknown"
		}
		t := binary.BigEndian.Uint16(b[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(b[off+8 : off+10]))
		off += 10 + rdlen
		if t == qt || t == 5 {
			return "exists"
		}
	}
	return "nodata"
}

func skipName(b []byte, off int) (int, bool) {
	for off < len(b) {
		l := int(b[off])
		switch {
		case l == 0:
			return off + 1, true
		case l&0xc0 == 0xc0:
			return off + 2, off+2 <= len(b)
		default:
			off += 1 + l
		}
	}
	return off, false
}

// fetch asks target as if it were name, so that what is tested is what the
// file says, also when the public zone says something else or nothing yet.
func (defaultNetwork) fetch(scheme, port, name, target string) int {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, net.JoinHostPort(target, port))
		},
		TLSClientConfig: &tls.Config{ServerName: name},
		Proxy:           nil,
	}
	client := &http.Client{
		Transport:     tr,
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Get(scheme + "://" + name + "/")
	if err == nil {
		resp.Body.Close()
		return 0
	}
	return curlStatus(err)
}

func curlStatus(err error) int {
	var hostErr x509.HostnameError
	var authErr x509.UnknownAuthorityError
	var certErr x509.CertificateInvalidError
	var tlsErr *tls.CertificateVerificationError
	var dnsErr *net.DNSError
	var netErr net.Error
	switch {
	case errors.As(err, &hostErr), errors.As(err, &authErr), errors.As(err, &certErr), errors.As(err, &tlsErr):
		return 60
	case errors.As(err, &dnsErr):
		return 6
	case errors.As(err, &netErr) && netErr.Timeout():
		return 28
	case strings.Contains(err.Error(), "connect: connection refused"), strings.Contains(err.Error(), "no route to host"), strings.Contains(err.Error(), "network is unreachable"):
		return 7
	}
	return 1
}
