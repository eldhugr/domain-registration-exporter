package prober

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"
	"github.com/prometheus/common/promslog"

	"github.com/eldhugr/domain-registration-exporter/internal/config"
)

func nsRR(t *testing.T, owner, target string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(owner + " 172800 IN NS " + target)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

// startDNS runs a DNS server on a random loopback port and returns its
// address. Both UDP and TCP are served, so a truncated answer can be retried.
func startDNS(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	udp := &dns.Server{PacketConn: pc, Handler: handler}
	tcp := &dns.Server{Listener: ln, Handler: handler}
	go func() { _ = udp.ActivateAndServe() }()
	go func() { _ = tcp.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = udp.Shutdown()
		_ = tcp.Shutdown()
	})
	return addr
}

// zoneHandler answers the three queries a delegation check makes: the NS set
// of the parent zone, the addresses of those nameservers, and the delegation
// the parent serves for the probed domain.
func zoneHandler(t *testing.T, delegated []string) dns.HandlerFunc {
	t.Helper()
	return func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		switch {
		case q.Name == "example.test." && q.Qtype == dns.TypeNS:
			m.Answer = []dns.RR{nsRR(t, "example.test.", "ns1.example.test.")}
		case q.Name == "ns1.example.test." && q.Qtype == dns.TypeA:
			rr, err := dns.NewRR("ns1.example.test. 3600 IN A 127.0.0.1")
			if err != nil {
				t.Error(err)
				return
			}
			m.Answer = []dns.RR{rr}
		case q.Name == "foo.example.test." && q.Qtype == dns.TypeNS:
			for _, ns := range delegated {
				m.Ns = append(m.Ns, nsRR(t, "foo.example.test.", ns))
			}
			if len(delegated) == 0 {
				soa, err := dns.NewRR("example.test. 3600 IN SOA ns1.example.test. hostmaster.example.test. 1 1 1 1 1")
				if err != nil {
					t.Error(err)
					return
				}
				m.Ns = []dns.RR{soa}
			}
		}
		_ = w.WriteMsg(m)
	}
}

func newTestChecker(t *testing.T, addr string) *DelegationChecker {
	t.Helper()
	d := NewDelegationChecker(promslog.NewNopLogger())
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	d.nsPort = port
	return d
}

func TestCollectNS(t *testing.T) {
	in := new(dns.Msg)
	in.Ns = []dns.RR{
		nsRR(t, "example.co.uk.", "ns1.example-dns.org."),
		nsRR(t, "EXAMPLE.co.uk.", "NS2.EXAMPLE-DNS.COM."),
		nsRR(t, "example.co.uk.", "ns1.example-dns.org."),
		nsRR(t, "unrelated.co.uk.", "ns.elsewhere.example."),
	}
	in.Answer = []dns.RR{
		nsRR(t, "example.co.uk.", "ns3.example-dns.net."),
	}

	got := collectNS(in, "example.co.uk")
	want := []string{"ns1.example-dns.org", "ns2.example-dns.com", "ns3.example-dns.net"}
	if len(got) != len(want) {
		t.Fatalf("collectNS = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("collectNS = %v, want %v", got, want)
		}
	}
}

func TestCollectNSEmpty(t *testing.T) {
	in := new(dns.Msg)
	soa, err := dns.NewRR("co.uk. 3600 IN SOA ns0.registry.example. hostmaster.registry.example. 1 1 1 1 1")
	if err != nil {
		t.Fatal(err)
	}
	in.Ns = []dns.RR{soa}
	if got := collectNS(in, "suspended.co.uk"); len(got) != 0 {
		t.Fatalf("collectNS = %v, want empty", got)
	}
}

func TestWithDefaultPort(t *testing.T) {
	cases := []struct{ in, port, want string }{
		{"8.8.8.8", "53", "8.8.8.8:53"},
		{"8.8.8.8:5353", "53", "8.8.8.8:5353"},
		// A bare IPv6 literal is full of colons, so "contains a colon" cannot
		// decide whether the port is already there.
		{"2001:4860:4860::8888", "53", "[2001:4860:4860::8888]:53"},
		{"[2001:4860:4860::8888]", "53", "[2001:4860:4860::8888]:53"},
		{"[2001:4860:4860::8888]:53", "53", "[2001:4860:4860::8888]:53"},
		{"::1", "53", "[::1]:53"},
		{"whois.iis.se", "43", "whois.iis.se:43"},
		{"whois.iis.se:43", "43", "whois.iis.se:43"},
	}
	for _, c := range cases {
		if got := withDefaultPort(c.in, c.port); got != c.want {
			t.Errorf("withDefaultPort(%q, %q) = %q, want %q", c.in, c.port, got, c.want)
		}
	}
}

// TestWithDefaultPortIsDialable guards the actual regression: an IPv6 resolver
// used to be passed through untouched and every dial failed with "too many
// colons in address".
func TestWithDefaultPortIsDialable(t *testing.T) {
	for _, in := range []string{"2001:4860:4860::8888", "8.8.8.8", "[::1]"} {
		addr := withDefaultPort(in, "53")
		if _, _, err := net.SplitHostPort(addr); err != nil {
			t.Errorf("withDefaultPort(%q) = %q, which does not parse as an address: %v", in, addr, err)
		}
	}
}

func TestCheck(t *testing.T) {
	addr := startDNS(t, zoneHandler(t, []string{"ns1.provider.test.", "ns2.provider.test."}))
	d := newTestChecker(t, addr)

	res, err := d.Check(context.Background(), "foo.example.test", config.DelegationCheck{Resolver: addr})
	if err != nil {
		t.Fatal(err)
	}
	if res.ParentZone != "example.test" {
		t.Errorf("ParentZone = %q, want example.test", res.ParentZone)
	}
	want := []string{"ns1.provider.test", "ns2.provider.test"}
	if len(res.NSRecords) != len(want) {
		t.Fatalf("NSRecords = %v, want %v", res.NSRecords, want)
	}
	for i := range want {
		if res.NSRecords[i] != want[i] {
			t.Fatalf("NSRecords = %v, want %v", res.NSRecords, want)
		}
	}
	if res.ExpectedMatch != nil {
		t.Errorf("ExpectedMatch = %v, want nil without expected_ns_regexp", *res.ExpectedMatch)
	}
}

func TestCheckDelegationGone(t *testing.T) {
	addr := startDNS(t, zoneHandler(t, nil))
	d := newTestChecker(t, addr)

	res, err := d.Check(context.Background(), "foo.example.test", config.DelegationCheck{Resolver: addr})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.NSRecords) != 0 {
		t.Errorf("NSRecords = %v, want empty when the parent serves no delegation", res.NSRecords)
	}
}

func TestCheckExpectedNS(t *testing.T) {
	addr := startDNS(t, zoneHandler(t, []string{"ns1.provider.test."}))
	d := newTestChecker(t, addr)

	for _, c := range []struct {
		regexp string
		want   bool
	}{
		{`\.provider\.test$`, true},
		{`\.awsdns-\d+\.com$`, false},
	} {
		cfg := loadDelegationCheck(t, addr, c.regexp)
		res, err := d.Check(context.Background(), "foo.example.test", cfg)
		if err != nil {
			t.Fatal(err)
		}
		if res.ExpectedMatch == nil {
			t.Fatalf("ExpectedMatch is nil for %q", c.regexp)
		}
		if *res.ExpectedMatch != c.want {
			t.Errorf("ExpectedMatch for %q = %v, want %v", c.regexp, *res.ExpectedMatch, c.want)
		}
	}
}

// loadDelegationCheck builds a DelegationCheck with its expected_ns_regexp
// compiled, which only config.Load does.
func loadDelegationCheck(t *testing.T, resolver, expected string) config.DelegationCheck {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yml")
	body := "modules:\n  m:\n    delegation:\n      resolver: " + resolver +
		"\n      expected_ns_regexp: '" + expected + "'\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg.Modules["m"].Delegation
}

// TestParentCacheIsResolverScoped guards against two modules with different
// resolvers sharing one parent-zone cache entry.
func TestParentCacheIsResolverScoped(t *testing.T) {
	first := startDNS(t, zoneHandler(t, []string{"ns1.provider.test."}))
	second := startDNS(t, zoneHandler(t, []string{"ns9.other.test."}))
	d := newTestChecker(t, first)

	if _, err := d.Check(context.Background(), "foo.example.test", config.DelegationCheck{Resolver: first}); err != nil {
		t.Fatal(err)
	}
	// The second resolver's port differs, so a shared cache entry would send
	// this query back to the first server and report its delegation.
	d.nsPort = mustPort(t, second)
	res, err := d.Check(context.Background(), "foo.example.test", config.DelegationCheck{Resolver: second})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.NSRecords) != 1 || res.NSRecords[0] != "ns9.other.test" {
		t.Errorf("NSRecords = %v, want [ns9.other.test]: the parent cache leaked across resolvers", res.NSRecords)
	}
}

func TestLookupHostVia(t *testing.T) {
	addr := startDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		var text string
		switch q.Qtype {
		case dns.TypeA:
			text = "dual.example.test. 3600 IN A 192.0.2.1"
		case dns.TypeAAAA:
			text = "dual.example.test. 3600 IN AAAA 2001:db8::1"
		}
		if text != "" {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Error(err)
				return
			}
			m.Answer = []dns.RR{rr}
		}
		_ = w.WriteMsg(m)
	})

	v4, v6 := lookupHostVia(context.Background(), addr, "dual.example.test")
	if v4 != "192.0.2.1" {
		t.Errorf("v4 = %q, want 192.0.2.1", v4)
	}
	if v6 != "2001:db8::1" {
		t.Errorf("v6 = %q, want 2001:db8::1", v6)
	}
}

func TestParentServersUnresolvable(t *testing.T) {
	// The zone has NS records, but none of them resolve.
	addr := startDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if r.Question[0].Qtype == dns.TypeNS && r.Question[0].Name == "example.test." {
			m.Answer = []dns.RR{nsRR(t, "example.test.", "ns1.example.test.")}
		}
		_ = w.WriteMsg(m)
	})
	d := newTestChecker(t, addr)

	if _, err := d.Check(context.Background(), "foo.example.test", config.DelegationCheck{Resolver: addr}); err == nil {
		t.Fatal("expected an error when no parent nameserver resolves")
	}
}

func mustPort(t *testing.T, addr string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return port
}
