package prober

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/common/promslog"
)

func TestRDAPDomain(t *testing.T) {
	fixture, err := os.ReadFile("testdata/rdap_domain.json")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/uk/domain/example.co.uk":
			w.Header().Set("Content-Type", "application/rdap+json")
			_, _ = w.Write(fixture)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := NewRDAPClient("test", promslog.NewNopLogger())
	res, err := client.Domain(context.Background(), server.URL+"/uk/", "example.co.uk")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Registered {
		t.Fatal("expected domain to be registered")
	}
	if res.Method != "rdap" {
		t.Errorf("method = %q, want rdap", res.Method)
	}
	if len(res.Statuses) != 1 || res.Statuses[0] != "clientTransferProhibited" {
		t.Errorf("statuses = %v, want [clientTransferProhibited]", res.Statuses)
	}
	if res.Registrar != "Example Registrar Ltd" {
		t.Errorf("registrar = %q, want Example Registrar Ltd", res.Registrar)
	}
	wantExpiry := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	if !res.Expiry.Equal(wantExpiry) {
		t.Errorf("expiry = %v, want %v", res.Expiry, wantExpiry)
	}
	wantChanged := time.Date(2025, 6, 7, 8, 9, 10, 0, time.UTC)
	if !res.LastChanged.Equal(wantChanged) {
		t.Errorf("last changed = %v, want %v", res.LastChanged, wantChanged)
	}
	if res.RegistryNSRecords != 4 {
		t.Errorf("registry NS records = %d, want 4", res.RegistryNSRecords)
	}

	res, err = client.Domain(context.Background(), server.URL+"/uk/", "not-registered.co.uk")
	if err != nil {
		t.Fatal(err)
	}
	if res.Registered {
		t.Error("expected 404 to map to Registered=false")
	}
}

func TestRDAPDomainValidationFailed(t *testing.T) {
	fixture, err := os.ReadFile("testdata/rdap_domain_validation_failed.json")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rdap+json")
		_, _ = w.Write(fixture)
	}))
	defer server.Close()

	client := NewRDAPClient("test", promslog.NewNopLogger())
	res, err := client.Domain(context.Background(), server.URL+"/uk/", "example.co.uk")
	if err != nil {
		t.Fatal(err)
	}
	wantStatuses := []string{"clientTransferProhibited", "dataValidationFailed"}
	if len(res.Statuses) != len(wantStatuses) || res.Statuses[0] != wantStatuses[0] || res.Statuses[1] != wantStatuses[1] {
		t.Errorf("statuses = %v, want %v", res.Statuses, wantStatuses)
	}
}

func TestRDAPBootstrap(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"services": [[["com", "net"], ["https://rdap.example.com/com/v1/"]], [["uk"], ["http://insecure.example/", "https://rdap.example.net/uk/"]]]}`))
	}))
	defer server.Close()

	client := NewRDAPClient("test", promslog.NewNopLogger())
	client.bootstrapURL = server.URL

	base, ok, err := client.BaseFor(context.Background(), "UK")
	if err != nil {
		t.Fatal(err)
	}
	if !ok || base != "https://rdap.example.net/uk/" {
		t.Errorf("BaseFor(uk) = %q, %v", base, ok)
	}
	base, ok, err = client.BaseFor(context.Background(), "com")
	if err != nil {
		t.Fatal(err)
	}
	if !ok || base != "https://rdap.example.com/com/v1/" {
		t.Errorf("BaseFor(com) = %q, %v", base, ok)
	}
	if _, ok, err := client.BaseFor(context.Background(), "se"); err != nil || ok {
		t.Errorf("BaseFor(se) should report no RDAP endpoint without an error, got ok=%v err=%v", ok, err)
	}
}

func TestRDAPBootstrapFailure(t *testing.T) {
	var healthy atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !healthy.Load() {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"services": [[["com"], ["https://rdap.example.com/com/v1/"]]]}`))
	}))
	defer server.Close()

	client := NewRDAPClient("test", promslog.NewNopLogger())
	client.bootstrapURL = server.URL

	if _, _, err := client.BaseFor(context.Background(), "com"); err == nil {
		t.Fatal("expected an error while the bootstrap registry is unavailable")
	}

	// Within the retry interval the failure is served from cache: no new
	// fetch happens even though the registry is healthy again.
	healthy.Store(true)
	if _, _, err := client.BaseFor(context.Background(), "com"); err == nil {
		t.Fatal("expected the cached failure during the retry interval")
	}

	// Once the retry interval has passed, the next probe refreshes.
	client.mu.Lock()
	client.lastAttempt = time.Now().Add(-2 * bootstrapRetryInterval)
	client.mu.Unlock()
	base, ok, err := client.BaseFor(context.Background(), "com")
	if err != nil || !ok || base != "https://rdap.example.com/com/v1/" {
		t.Fatalf("BaseFor(com) after recovery = %q, %v, %v", base, ok, err)
	}

	// A failed refresh falls back to stale data instead of erroring.
	healthy.Store(false)
	client.mu.Lock()
	client.fetchedAt = time.Now().Add(-2 * bootstrapTTL)
	client.lastAttempt = time.Now().Add(-2 * bootstrapRetryInterval)
	client.mu.Unlock()
	base, ok, err = client.BaseFor(context.Background(), "com")
	if err != nil || !ok || base != "https://rdap.example.com/com/v1/" {
		t.Fatalf("BaseFor(com) with stale data = %q, %v, %v", base, ok, err)
	}
}

// TestRDAPBootstrapSurvivesCallerTimeout is the regression: the bootstrap
// fetch used to run on the probe's own request context and record the attempt
// even when the failure was that caller's cancellation. A scrape timeout
// shorter than the fetch then blocked all RDAP probing for the retry interval,
// and an exporter whose scrape timeout was always shorter could never
// bootstrap at all.
func TestRDAPBootstrapSurvivesCallerTimeout(t *testing.T) {
	release := make(chan struct{})
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		<-release
		_, _ = w.Write([]byte(`{"services": [[["com"], ["https://rdap.example.com/com/v1/"]]]}`))
	}))
	defer server.Close()

	client := NewRDAPClient("test", promslog.NewNopLogger())
	client.bootstrapURL = server.URL

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, _, err := client.BaseFor(ctx, "com"); err == nil {
		t.Fatal("expected an error while the first fetch is still running")
	}

	close(release)
	// The fetch was detached from the caller, so it completes and the next
	// probe finds the bootstrap data instead of being locked out.
	deadline := time.Now().Add(5 * time.Second)
	for {
		base, ok, err := client.BaseFor(context.Background(), "com")
		if err == nil && ok && base == "https://rdap.example.com/com/v1/" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("bootstrap never completed: base=%q ok=%v err=%v", base, ok, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := requests.Load(); got != 1 {
		t.Errorf("IANA was fetched %d times, want 1", got)
	}
}

// TestRDAPBootstrapSingleFlight checks that concurrent probes share one fetch
// rather than stampeding IANA.
func TestRDAPBootstrapSingleFlight(t *testing.T) {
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
		_, _ = w.Write([]byte(`{"services": [[["com"], ["https://rdap.example.com/com/v1/"]]]}`))
	}))
	defer server.Close()

	client := NewRDAPClient("test", promslog.NewNopLogger())
	client.bootstrapURL = server.URL

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _ = client.BaseFor(context.Background(), "com")
		}()
	}

	<-entered
	time.Sleep(200 * time.Millisecond)
	got := requests.Load()
	close(release)
	wg.Wait()
	if got != 1 {
		t.Errorf("IANA was fetched %d times concurrently, want 1", got)
	}
}

func TestRDAPDomainNotFound(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	defer server.Close()

	client := NewRDAPClient("test", promslog.NewNopLogger())
	res, err := client.Domain(context.Background(), server.URL, "not-registered.com")
	if err != nil {
		t.Fatal(err)
	}
	if res.Registered {
		t.Error("a 404 must yield Registered=false, not an error")
	}
	if res.Method != "rdap" {
		t.Errorf("Method = %q, want rdap", res.Method)
	}
}

func TestRDAPDomainServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusBadGateway)
	}))
	defer server.Close()

	client := NewRDAPClient("test", promslog.NewNopLogger())
	if _, err := client.Domain(context.Background(), server.URL, "example.com"); err == nil {
		t.Error("expected an error from a 502 response")
	}
}

func TestServerName(t *testing.T) {
	cases := map[string]string{
		"https://rdap.example.net/uk/": "rdap.example.net",
		"rdap.example.net":             "rdap.example.net",
	}
	for in, want := range cases {
		if got := serverName(in); got != want {
			t.Errorf("serverName(%q) = %q, want %q", in, got, want)
		}
	}
}
