package prober

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/eldhugr/domain-registration-exporter/internal/config"
)

const (
	fallbackResolver = "8.8.8.8:53"
	parentCacheTTL   = 6 * time.Hour
	// maxParentServers caps the parent server addresses queried per check.
	// The list holds at most one IPv4 and one IPv6 address for each of up to
	// 4 hosts, IPv4 first, so a budget of 6 always reaches the IPv6 entries
	// on an IPv6-only host (where the IPv4 dials fail immediately).
	maxParentServers = 6
)

// DelegationChecker verifies that a domain is still delegated by querying
// the authoritative servers of its parent zone directly (recursion
// disabled), so resolver caching cannot mask a pulled delegation.
type DelegationChecker struct {
	logger *slog.Logger
	// nsPort is the port parent-zone nameservers are queried on. Always 53 in
	// production; tests point it at a local server.
	nsPort string

	mu      sync.Mutex
	parents map[string]parentEntry
}

type parentEntry struct {
	zone string
	ips  []string
	at   time.Time
}

// NewDelegationChecker returns a checker with an empty parent-zone cache.
func NewDelegationChecker(logger *slog.Logger) *DelegationChecker {
	return &DelegationChecker{logger: logger, nsPort: "53", parents: make(map[string]parentEntry)}
}

// Check looks up the NS records the parent zone serves for the domain.
func (d *DelegationChecker) Check(ctx context.Context, domain string, cfg config.DelegationCheck) (*DelegationResult, error) {
	resolver := cfg.Resolver
	if resolver == "" {
		resolver = systemResolver()
	}
	resolver = withDefaultPort(resolver, "53")
	zone, servers, err := d.parentServers(ctx, resolver, domain)
	if err != nil {
		return nil, err
	}

	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(domain), dns.TypeNS)
	q.RecursionDesired = false
	q.SetEdns0(1232, false)

	var lastErr error
	for i, server := range servers {
		if i >= maxParentServers {
			break
		}
		in, err := exchange(ctx, server, q)
		if err != nil {
			lastErr = fmt.Errorf("querying parent server %s: %w", server, err)
			continue
		}
		switch in.Rcode {
		case dns.RcodeSuccess, dns.RcodeNameError:
			res := &DelegationResult{ParentZone: zone, NSRecords: collectNS(in, domain)}
			if re := cfg.ExpectedNS(); re != nil {
				match := slices.ContainsFunc(res.NSRecords, re.MatchString)
				res.ExpectedMatch = &match
			}
			return res, nil
		default:
			lastErr = fmt.Errorf("parent server %s answered %s", server, dns.RcodeToString[in.Rcode])
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no parent zone servers reachable for %s", domain)
	}
	return nil, lastErr
}

// collectNS returns the NS record targets for the domain from the answer and
// authority sections. Parent zones answer delegation queries with a referral,
// which places the NS set in the authority section.
func collectNS(in *dns.Msg, domain string) []string {
	want := dns.Fqdn(strings.ToLower(domain))
	var out []string
	for _, rr := range append(append([]dns.RR{}, in.Answer...), in.Ns...) {
		ns, ok := rr.(*dns.NS)
		if !ok || strings.ToLower(rr.Header().Name) != want {
			continue
		}
		out = append(out, strings.TrimSuffix(strings.ToLower(ns.Ns), "."))
	}
	return dedupeSorted(out)
}

// parentServers walks up the domain's ancestor zones until one has NS
// records, then resolves those server names to addresses. Results are cached
// per resolver and zone.
func (d *DelegationChecker) parentServers(ctx context.Context, resolver, domain string) (string, []string, error) {
	labels := strings.Split(domain, ".")
	var lastErr error
	for i := 1; i < len(labels); i++ {
		zone := strings.Join(labels[i:], ".")
		// Key on the resolver too: two modules pointing at different
		// resolvers (a split-horizon one and a public one) can legitimately
		// get different parent servers for the same zone.
		key := resolver + "\x00" + zone
		d.mu.Lock()
		entry, ok := d.parents[key]
		d.mu.Unlock()
		if ok && time.Since(entry.at) < parentCacheTTL {
			return entry.zone, entry.ips, nil
		}
		hosts, err := lookupNS(ctx, resolver, zone)
		if err != nil {
			lastErr = err
			continue
		}
		if len(hosts) == 0 {
			continue
		}
		var v4, v6 []string
		for j, host := range hosts {
			if j >= 4 {
				break
			}
			// Resolve through the module's resolver, not the system one: a
			// module configured with a private resolver must not silently
			// fall back to whatever /etc/resolv.conf points at.
			a4, a6 := lookupHostVia(ctx, resolver, host)
			if a4 != "" {
				v4 = append(v4, net.JoinHostPort(a4, d.nsPort))
			}
			if a6 != "" {
				v6 = append(v6, net.JoinHostPort(a6, d.nsPort))
			}
		}
		// IPv4 before IPv6: the resolver may order IPv6 addresses first
		// (RFC 6724) while this host has no IPv6 route, and relying on the
		// resolver's first choice alone would make every parent server look
		// unreachable.
		ips := append(v4, v6...)
		if len(ips) == 0 {
			return "", nil, fmt.Errorf("could not resolve any nameserver of parent zone %s", zone)
		}
		d.mu.Lock()
		d.parents[key] = parentEntry{zone: zone, ips: ips, at: time.Now()}
		d.mu.Unlock()
		return zone, ips, nil
	}
	if lastErr != nil {
		return "", nil, fmt.Errorf("finding parent zone of %s: %w", domain, lastErr)
	}
	return "", nil, fmt.Errorf("no parent zone with NS records found for %s", domain)
}

func lookupNS(ctx context.Context, resolver, zone string) ([]string, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(zone), dns.TypeNS)
	q.RecursionDesired = true
	q.SetEdns0(1232, false)
	in, err := exchange(ctx, resolver, q)
	if err != nil {
		return nil, fmt.Errorf("resolving NS of %s via %s: %w", zone, resolver, err)
	}
	if in.Rcode != dns.RcodeSuccess {
		return nil, nil
	}
	return collectNS(in, zone), nil
}

func exchange(ctx context.Context, server string, q *dns.Msg) (*dns.Msg, error) {
	c := &dns.Client{}
	in, _, err := c.ExchangeContext(ctx, q, server)
	if err != nil {
		return nil, err
	}
	if in.Truncated {
		tcp := &dns.Client{Net: "tcp"}
		in, _, err = tcp.ExchangeContext(ctx, q, server)
		if err != nil {
			return nil, err
		}
	}
	return in, nil
}

// lookupHostVia resolves a nameserver hostname through the given resolver,
// returning the first address of each family ("" when a family is absent).
func lookupHostVia(ctx context.Context, resolver, host string) (v4, v6 string) {
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(host), qtype)
		q.RecursionDesired = true
		q.SetEdns0(1232, false)
		in, err := exchange(ctx, resolver, q)
		if err != nil || in.Rcode != dns.RcodeSuccess {
			continue
		}
		for _, rr := range in.Answer {
			switch a := rr.(type) {
			case *dns.A:
				if v4 == "" {
					v4 = a.A.String()
				}
			case *dns.AAAA:
				if v6 == "" {
					v6 = a.AAAA.String()
				}
			}
		}
	}
	return v4, v6
}

// withDefaultPort appends port to addr when addr carries none. The presence
// of a colon cannot decide this, because a bare IPv6 literal is full of them;
// net.SplitHostPort failing is the signal that the port is missing.
func withDefaultPort(addr, port string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		addr = addr[1 : len(addr)-1]
	}
	return net.JoinHostPort(addr, port)
}

// systemResolver reads the first nameserver from /etc/resolv.conf. The file
// is read once: it does not change under a running exporter, and this sits on
// the path of every probe.
var systemResolver = sync.OnceValue(func() string {
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || len(cfg.Servers) == 0 {
		return fallbackResolver
	}
	return net.JoinHostPort(cfg.Servers[0], cfg.Port)
})
