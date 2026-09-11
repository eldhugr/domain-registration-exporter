package prober

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/common/promslog"
)

const whoisSE = `# Copyright (c) 1997- The Example Internet Foundation.
# All rights reserved.
# This whois printout is printed with UTF-8 encoding.
#
state:            active
domain:           example.se
holder:           ABC1234-5678
created:          2020-01-02
modified:         2025-06-07
expires:          2030-01-02
transferred:      2024-05-06
nserver:          ns1.example-dns.com
nserver:          ns2.example-dns.net
nserver:          ns3.example-dns.org
nserver:          ns4.example-dns.co.uk
dnssec:           unsigned delegation
registry-lock:    unlocked
status:           ok
registrar:        Example Registrar AB
`

const whoisGTLD = `Domain Name: EXAMPLE.COM
Registry Domain ID: 1234567_DOMAIN_COM-EXAMPLE
Registrar WHOIS Server: whois.registrar.example
Updated Date: 2025-06-07T08:09:10Z
Creation Date: 2020-01-02T03:04:05Z
Registry Expiry Date: 2030-01-02T03:04:05Z
Registrar: Example Registrar, Inc.
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited
Name Server: NS1.EXAMPLE-DNS.COM
Name Server: NS2.EXAMPLE-DNS.NET
DNSSEC: unsigned
`

const whoisSENotFound = `# Copyright (c) 1997- The Example Internet Foundation.
# All rights reserved.
domain "not-registered.se" not found.
`

const whoisNominet = `
    Domain name:
        example.co.uk

    Data validation:
        Nominet was able to match the registrant's name and address against a 3rd party source on 10-Dec-2024

    Registrar:
        Example Registrar Ltd [Tag = EXAMPLE]
        URL: https://registrar.example

    Relevant dates:
        Registered on: 02-Sep-2024
        Expiry date:  02-Sep-2027
        Last updated:  12-Mar-2025

    Registration status:
        Registered until expiry date.

    Name servers:
        ns1.example-dns.net
        ns2.example-dns.org
        ns3.example-dns.com
        ns4.example-dns.co.uk   192.0.2.53

    WHOIS lookup made at 14:51:54 14-Apr-2025
`

const whoisNominetSuspended = `
    Domain name:
        example.co.uk

    Data validation:
        Nominet was not able to match the registrant's name and/or address against a 3rd party source on 07-Mar-2025

    Registrar:
        Example Registrar Ltd [Tag = EXAMPLE]
        URL: https://registrar.example

    Relevant dates:
        Registered on: 02-Sep-2024
        Expiry date:  02-Sep-2027
        Last updated:  12-Mar-2025

    Registration status:
        Registered until expiry date.
        *** This registration has been SUSPENDED. ***

    Name servers:
        ns1.example-dns.net
        ns2.example-dns.org

    WHOIS lookup made at 14:51:54 14-Apr-2025
`

func TestParseWhoisSE(t *testing.T) {
	res := ParseWhois(whoisSE)
	if !res.Registered {
		t.Fatal("expected domain to be registered")
	}
	wantStatuses := []string{"active", "ok"}
	if len(res.Statuses) != len(wantStatuses) {
		t.Fatalf("statuses = %v, want %v", res.Statuses, wantStatuses)
	}
	for i, s := range wantStatuses {
		if res.Statuses[i] != s {
			t.Fatalf("statuses = %v, want %v", res.Statuses, wantStatuses)
		}
	}
	if res.Registrar != "Example Registrar AB" {
		t.Errorf("registrar = %q, want %q", res.Registrar, "Example Registrar AB")
	}
	wantExpiry := time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)
	if !res.Expiry.Equal(wantExpiry) {
		t.Errorf("expiry = %v, want %v", res.Expiry, wantExpiry)
	}
	wantChanged := time.Date(2025, 6, 7, 0, 0, 0, 0, time.UTC)
	if !res.LastChanged.Equal(wantChanged) {
		t.Errorf("last changed = %v, want %v", res.LastChanged, wantChanged)
	}
	if res.RegistryNSRecords != 4 {
		t.Errorf("registry NS records = %d, want 4", res.RegistryNSRecords)
	}
}

func TestParseWhoisGTLD(t *testing.T) {
	res := ParseWhois(whoisGTLD)
	if !res.Registered {
		t.Fatal("expected domain to be registered")
	}
	wantStatuses := []string{"clientDeleteProhibited", "clientTransferProhibited"}
	if len(res.Statuses) != len(wantStatuses) || res.Statuses[0] != wantStatuses[0] || res.Statuses[1] != wantStatuses[1] {
		t.Fatalf("statuses = %v, want %v", res.Statuses, wantStatuses)
	}
	if res.Registrar != "Example Registrar, Inc." {
		t.Errorf("registrar = %q", res.Registrar)
	}
	wantExpiry := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	if !res.Expiry.Equal(wantExpiry) {
		t.Errorf("expiry = %v, want %v", res.Expiry, wantExpiry)
	}
	if res.RegistryNSRecords != 2 {
		t.Errorf("registry NS records = %d, want 2", res.RegistryNSRecords)
	}
}

func TestParseWhoisNominet(t *testing.T) {
	res := ParseWhois(whoisNominet)
	if !res.Registered {
		t.Fatal("expected domain to be registered")
	}
	wantStatuses := []string{"registered"}
	if len(res.Statuses) != 1 || res.Statuses[0] != wantStatuses[0] {
		t.Fatalf("statuses = %v, want %v", res.Statuses, wantStatuses)
	}
	if want := "Example Registrar Ltd [Tag = EXAMPLE]"; res.Registrar != want {
		t.Errorf("registrar = %q, want %q", res.Registrar, want)
	}
	if res.RegistryNSRecords != 4 {
		t.Errorf("registry NS records = %d, want 4", res.RegistryNSRecords)
	}
	wantExpiry := time.Date(2027, 9, 2, 0, 0, 0, 0, time.UTC)
	if !res.Expiry.Equal(wantExpiry) {
		t.Errorf("expiry = %v, want %v", res.Expiry, wantExpiry)
	}
	wantChanged := time.Date(2025, 3, 12, 0, 0, 0, 0, time.UTC)
	if !res.LastChanged.Equal(wantChanged) {
		t.Errorf("last changed = %v, want %v", res.LastChanged, wantChanged)
	}
}

func TestParseWhoisNominetSuspended(t *testing.T) {
	res := ParseWhois(whoisNominetSuspended)
	if !res.Registered {
		t.Fatal("expected domain to be registered")
	}
	wantStatuses := []string{"dataValidationFailed", "registered", "suspended"}
	if len(res.Statuses) != len(wantStatuses) {
		t.Fatalf("statuses = %v, want %v", res.Statuses, wantStatuses)
	}
	for i, s := range wantStatuses {
		if res.Statuses[i] != s {
			t.Fatalf("statuses = %v, want %v", res.Statuses, wantStatuses)
		}
	}
	if res.RegistryNSRecords != 2 {
		t.Errorf("registry NS records = %d, want 2", res.RegistryNSRecords)
	}
}

func TestParseWhoisNotFound(t *testing.T) {
	for name, text := range map[string]string{
		"se":      whoisSENotFound,
		"gtld":    "No match for domain \"NOT-REGISTERED.COM\".\n",
		"nominet": "    No match for \"not-registered.co.uk\".\n\n    This domain name has not been registered.\n",
	} {
		res := ParseWhois(text)
		if res.Registered {
			t.Errorf("%s: expected not registered", name)
		}
	}
}

func TestParseWhoisDate(t *testing.T) {
	cases := map[string]time.Time{
		"2030-01-02T03:04:05Z":  time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC),
		"2030-01-02":            time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC),
		"02-Aug-2030":           time.Date(2030, 8, 2, 0, 0, 0, 0, time.UTC),
		"2030.09.02":            time.Date(2030, 9, 2, 0, 0, 0, 0, time.UTC),
		"2030-01-02 03:04:05":   time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC),
		"2030-01-02T03:04:05":   time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC),
		"2030-01-02 (approx.)":  time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC),
		"definitely not a date": {},
	}
	for in, want := range cases {
		if got := parseWhoisDate(in); !got.Equal(want) {
			t.Errorf("parseWhoisDate(%q) = %v, want %v", in, got, want)
		}
	}
}

// startWhois runs a WHOIS server on a random loopback port and returns its
// address. respond receives the queried string.
func startWhois(t *testing.T, respond func(query string) string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				line, err := bufio.NewReader(conn).ReadString('\n')
				if err != nil {
					return
				}
				_, _ = io.WriteString(conn, respond(strings.TrimSpace(line)))
			}()
		}
	}()
	return ln.Addr().String()
}

func TestWhoisServerFor(t *testing.T) {
	var queries atomic.Int64
	addr := startWhois(t, func(query string) string {
		queries.Add(1)
		if query != "se" {
			return "This query returned 0 objects.\n"
		}
		return "domain:       se\norganisation: The Example Registry\nwhois:        whois.iis.se\n"
	})

	c := NewWhoisClient(promslog.NewNopLogger())
	c.ianaServer = addr

	for range 2 {
		server, err := c.ServerFor(context.Background(), "SE")
		if err != nil {
			t.Fatal(err)
		}
		if server != "whois.iis.se" {
			t.Fatalf("ServerFor(se) = %q, want whois.iis.se", server)
		}
	}
	if got := queries.Load(); got != 1 {
		t.Errorf("IANA was queried %d times, want 1: the TLD cache did not hold", got)
	}

	if _, err := c.ServerFor(context.Background(), "invalidtld"); err == nil {
		t.Error("expected an error for a TLD with no published WHOIS server")
	}
}

func TestWhoisDomain(t *testing.T) {
	addr := startWhois(t, func(query string) string {
		if query != "example.se" {
			return "no entries found\n"
		}
		return whoisSE
	})

	c := NewWhoisClient(promslog.NewNopLogger())
	res, err := c.Domain(context.Background(), addr, "example.se")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Registered {
		t.Error("expected the domain to be registered")
	}
	if res.Method != "whois" {
		t.Errorf("Method = %q, want whois", res.Method)
	}
	if res.Server != addr {
		t.Errorf("Server = %q, want %q", res.Server, addr)
	}
	if res.RegistryNSRecords != 4 {
		t.Errorf("RegistryNSRecords = %d, want 4", res.RegistryNSRecords)
	}
}

func TestWhoisDomainUnreachable(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := NewWhoisClient(promslog.NewNopLogger())
	if _, err := c.Domain(ctx, "127.0.0.1:1", "example.se"); err == nil {
		t.Error("expected an error from an unreachable WHOIS server")
	}
}

// TestParseWhoisMarkerInBoilerplate is the regression: a registered domain
// whose registrar appends legal boilerplate containing "NOT FOUND." must not
// be reported as unregistered, or DomainNotRegistered pages at critical for a
// perfectly healthy domain.
func TestParseWhoisMarkerInBoilerplate(t *testing.T) {
	raw := `Domain Name: EXAMPLE.COM
Registrar: Example Registrar Ltd
Registry Expiry Date: 2030-01-02T03:04:05Z
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Name Server: NS1.EXAMPLE.NET
Name Server: NS2.EXAMPLE.NET

>>> Last update of whois database: 2026-09-11T00:00:00Z <<<

TERMS OF USE: If the registry database contains no matching record, the
response is "NOT FOUND." and the name is available for registration.
Nothing found in this database may be used for mass solicitation.
`
	res := ParseWhois(raw)
	if !res.Registered {
		t.Fatal("a registered domain was flipped to unregistered by registrar boilerplate")
	}
	if res.RegistryNSRecords != 2 {
		t.Errorf("RegistryNSRecords = %d, want 2", res.RegistryNSRecords)
	}
	if res.Registrar != "Example Registrar Ltd" {
		t.Errorf("Registrar = %q, want Example Registrar Ltd", res.Registrar)
	}
}

// TestParseWhoisNotFoundBehindBanner checks the other half: a not-found marker
// must still be seen behind a long comment banner, which does not consume the
// scan budget.
func TestParseWhoisNotFoundBehindBanner(t *testing.T) {
	var b strings.Builder
	for range 40 {
		b.WriteString("% This registry is operated under the terms of the example policy.\n")
	}
	b.WriteString("\nNo match for \"not-registered.com\".\n")
	if res := ParseWhois(b.String()); res.Registered {
		t.Error("a not-found response behind a long banner was reported as registered")
	}
}

func TestParseWhoisCommentMarker(t *testing.T) {
	if res := ParseWhois("%ERROR:101: no entries found\n%\n% No entries found for the selected source(s).\n"); res.Registered {
		t.Error("a marker inside a comment line was not recognized")
	}
}
