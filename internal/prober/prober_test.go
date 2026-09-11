package prober

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/common/promslog"

	"github.com/eldhugr/domain-registration-exporter/internal/config"
)

func TestCleanTarget(t *testing.T) {
	ok := map[string]string{
		"example.com":       "example.com",
		"EXAMPLE.COM":       "example.com",
		"  example.com  ":   "example.com",
		"example.com.":      "example.com",
		"sub.example.co.uk": "sub.example.co.uk",
		"bücher.de":         "xn--bcher-kva.de",
	}
	for in, want := range ok {
		got, err := cleanTarget(in)
		if err != nil {
			t.Errorf("cleanTarget(%q) returned %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("cleanTarget(%q) = %q, want %q", in, got, want)
		}
	}

	bad := []string{
		"",
		"   ",
		"localhost",
		"https://example.com",
		"example.com/path",
		"user@example.com",
		"example.com:43",
		"exa mple.com",
		"a?b.com",
		strings.Repeat("a", 250) + ".com",
	}
	for _, in := range bad {
		if got, err := cleanTarget(in); err == nil {
			t.Errorf("cleanTarget(%q) = %q, want an error", in, got)
		}
	}
}

// rdapModule builds a config whose registration check talks to base and whose
// delegation check is off, so a probe needs nothing but the test server.
func rdapModule(t *testing.T, base string) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yml")
	body := "modules:\n  default:\n    timeout: 10s\n    registration:\n      method: rdap\n" +
		"      rdap_base_url: " + base + "\n    delegation:\n      enabled: false\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func newTestProber(t *testing.T, cfg *config.Config, cacheTTL time.Duration) *Prober {
	t.Helper()
	return New(cfg, "test", 0.5, cacheTTL, promslog.NewNopLogger(), prometheus.NewRegistry())
}

const rdapBody = `{"status": ["client transfer prohibited"], "events": [{"eventAction": "expiration", "eventDate": "2030-01-02T03:04:05Z"}], "nameservers": [{"ldhName": "ns1.example.net"}]}`

func TestProbeCachesSuccess(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(rdapBody))
	}))
	defer server.Close()

	cfg := rdapModule(t, server.URL)
	p := newTestProber(t, cfg, time.Minute)

	for range 3 {
		res := p.probe(context.Background(), "default", cfg.Modules["default"], "example.com")
		if res.RegistrationErr != nil {
			t.Fatal(res.RegistrationErr)
		}
		if !res.Registration.Registered {
			t.Fatal("expected the domain to be registered")
		}
	}
	if got := requests.Load(); got != 1 {
		t.Errorf("registry was queried %d times, want 1: the cache did not hold", got)
	}
}

func TestProbeDoesNotCacheFailures(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer server.Close()

	cfg := rdapModule(t, server.URL)
	p := newTestProber(t, cfg, time.Minute)

	for range 2 {
		if res := p.probe(context.Background(), "default", cfg.Modules["default"], "example.com"); res.RegistrationErr == nil {
			t.Fatal("expected a registration error")
		}
	}
	if got := requests.Load(); got != 2 {
		t.Errorf("registry was queried %d times, want 2: a failed probe must not be cached", got)
	}
}

// TestProbeSingleFlight checks that concurrent probes of the same target hit
// the registry once. Caching is disabled so only single-flight can collapse
// them.
func TestProbeSingleFlight(t *testing.T) {
	var requests atomic.Int64
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		_, _ = w.Write([]byte(rdapBody))
	}))
	defer server.Close()

	cfg := rdapModule(t, server.URL)
	p := newTestProber(t, cfg, 0)

	const callers = 8
	var wg sync.WaitGroup
	results := make([]*Result, callers)
	for i := range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = p.probe(context.Background(), "default", cfg.Modules["default"], "example.com")
		}()
	}

	<-entered
	// Any caller that bypassed single-flight would have issued its own request
	// by now, and it would be blocked in the handler with the counter already
	// incremented.
	time.Sleep(200 * time.Millisecond)
	if got := requests.Load(); got != 1 {
		close(release)
		wg.Wait()
		t.Fatalf("registry was queried %d times while one probe was in flight, want 1", got)
	}
	close(release)
	wg.Wait()

	for i, res := range results {
		if res.RegistrationErr != nil {
			t.Errorf("caller %d: %v", i, res.RegistrationErr)
		}
	}
}

// TestProbeAbandonedFlightStillCaches checks that a caller whose deadline
// expires gets an error while the detached flight finishes and fills the cache
// for the next scrape.
func TestProbeAbandonedFlightStillCaches(t *testing.T) {
	release := make(chan struct{})
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		<-release
		_, _ = w.Write([]byte(rdapBody))
	}))
	defer server.Close()

	cfg := rdapModule(t, server.URL)
	p := newTestProber(t, cfg, time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	res := p.probe(ctx, "default", cfg.Modules["default"], "example.com")
	if res.RegistrationErr == nil {
		t.Fatal("expected the abandoned probe to report an error")
	}

	close(release)
	// The flight was detached from the caller's context, so it completes and
	// stores its result.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if cached, ok := p.lookup("default\x00example.com"); ok {
			if cached.RegistrationErr != nil {
				t.Fatalf("cached a failed result: %v", cached.RegistrationErr)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the detached flight never stored its result")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := requests.Load(); got != 1 {
		t.Errorf("registry was queried %d times, want 1", got)
	}
}

func TestEvictLocked(t *testing.T) {
	p := newTestProber(t, config.Default(), time.Hour)
	now := time.Now()
	// Everything is fresh, so an expired-only sweep would delete nothing and
	// leave the map above its cap forever.
	for i := range cacheMaxEntries + 100 {
		p.cache[fmt.Sprintf("k%05d", i)] = cacheEntry{result: &Result{}, at: now.Add(time.Duration(i) * time.Millisecond)}
	}
	p.evictLocked(now.Add(time.Second))

	if len(p.cache) > cacheEvictTo {
		t.Fatalf("cache holds %d entries after eviction, want at most %d", len(p.cache), cacheEvictTo)
	}
	// Eviction drops the oldest entries, so the newest must survive.
	if _, ok := p.cache[fmt.Sprintf("k%05d", cacheMaxEntries+99)]; !ok {
		t.Error("eviction dropped the newest entry")
	}
	if _, ok := p.cache["k00000"]; ok {
		t.Error("eviction kept the oldest entry")
	}
}

func TestStoreEnforcesCap(t *testing.T) {
	p := newTestProber(t, config.Default(), time.Hour)
	now := time.Now()
	for i := range cacheMaxEntries {
		p.cache[fmt.Sprintf("k%05d", i)] = cacheEntry{result: &Result{}, at: now.Add(time.Duration(i) * time.Millisecond)}
	}
	p.store("fresh", &Result{})
	if len(p.cache) > cacheEvictTo+1 {
		t.Fatalf("cache holds %d entries after a store at the cap, want at most %d", len(p.cache), cacheEvictTo+1)
	}
	if _, ok := p.lookup("fresh"); !ok {
		t.Error("the newly stored entry was evicted")
	}
}

func TestHandler(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(rdapBody))
	}))
	defer server.Close()

	cfg := rdapModule(t, server.URL)
	p := newTestProber(t, cfg, 0)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/probe?target=example.com", nil)
	req.Header.Set("X-Prometheus-Scrape-Timeout-Seconds", "5")
	p.Handler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"domain_probe_success 1",
		"domain_registered 1",
		`domain_registration_status{status="clientTransferProhibited"} 1`,
		`domain_check_success{check="registration"} 1`,
		"domain_registration_expiry_timestamp_seconds 1.8935",
		"domain_registration_ns_records 1",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("probe output is missing %q\n%s", want, body)
		}
	}
	if strings.Contains(body, "domain_delegation_ns_records") {
		t.Error("delegation metrics were emitted for a module with delegation disabled")
	}
}

func TestHandlerBadRequests(t *testing.T) {
	cfg := config.Default()
	p := newTestProber(t, cfg, 0)

	for name, url := range map[string]string{
		"missing target": "/probe",
		"bad target":     "/probe?target=not-a-domain",
		"unknown module": "/probe?target=example.com&module=nope",
	} {
		rec := httptest.NewRecorder()
		p.Handler(rec, httptest.NewRequest(http.MethodGet, url, nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", name, rec.Code)
		}
	}
}

func TestHandlerReportsCheckFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer server.Close()

	cfg := rdapModule(t, server.URL)
	p := newTestProber(t, cfg, 0)

	rec := httptest.NewRecorder()
	p.Handler(rec, httptest.NewRequest(http.MethodGet, "/probe?target=example.com", nil))

	body := rec.Body.String()
	if !strings.Contains(body, "domain_probe_success 0") {
		t.Errorf("expected domain_probe_success 0\n%s", body)
	}
	if !strings.Contains(body, `domain_check_success{check="registration"} 0`) {
		t.Errorf("expected a failed registration check\n%s", body)
	}
	if strings.Contains(body, "domain_registered") {
		t.Error("registration metrics were emitted for a failed check")
	}
}

func TestEmitDelegation(t *testing.T) {
	match := false
	module := &config.Module{}
	module.Registration.Enabled = new(bool)
	result := &Result{
		Delegation: &DelegationResult{
			ParentZone:    "co.uk",
			NSRecords:     []string{"ns1.example-dns.org"},
			ExpectedMatch: &match,
		},
		DelDuration: 250 * time.Millisecond,
	}

	body := gather(t, module, result)
	for _, want := range []string{
		"domain_delegation_ns_records 1",
		"domain_delegation_expected_ns_match 0",
		`domain_check_duration_seconds{check="delegation"} 0.25`,
		"domain_probe_success 1",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("emit output is missing %q\n%s", want, body)
		}
	}
}

func TestEmitUnregistered(t *testing.T) {
	module := &config.Module{}
	module.Delegation.Enabled = new(bool)
	result := &Result{Registration: &RegistrationResult{
		Method:     "whois",
		Server:     "whois.iis.se",
		Registered: false,
	}}

	body := gather(t, module, result)
	if !strings.Contains(body, "domain_registered 0") {
		t.Errorf("expected domain_registered 0\n%s", body)
	}
	// Expiry, status and NS counts describe a registration that does not
	// exist, so they must not be exported at all.
	for _, unwanted := range []string{"domain_registration_status", "domain_registration_expiry", "domain_registration_ns_records"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("unregistered domain exported %s\n%s", unwanted, body)
		}
	}
}

// gather renders the metrics emit produces for one result.
func gather(t *testing.T, module *config.Module, result *Result) string {
	t.Helper()
	registry := prometheus.NewRegistry()
	emit(registry, module, result)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	promhttp.HandlerFor(registry, promhttp.HandlerOpts{}).ServeHTTP(rec, req)
	return rec.Body.String()
}
