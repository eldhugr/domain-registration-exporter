// Package prober implements the multi-target /probe endpoint: registry data
// checks over RDAP/WHOIS and delegation checks against parent-zone
// nameservers, emitted as Prometheus metrics per probed domain.
package prober

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/net/idna"
	"golang.org/x/sync/singleflight"

	"github.com/eldhugr/domain-registration-exporter/internal/config"
)

const (
	// cacheMaxEntries bounds the probe cache. /probe takes its target from the
	// URL, so without a hard cap any caller can grow the map without limit.
	cacheMaxEntries = 16384
	// cacheEvictTo is the low-water mark eviction drops to, so the O(n) sweep
	// amortizes over a quarter of the cache instead of running on every insert
	// once the cap has been reached.
	cacheEvictTo = cacheMaxEntries * 3 / 4
)

// RegistrationResult holds parsed registry data for a domain.
type RegistrationResult struct {
	Method            string
	Server            string
	Registrar         string
	Registered        bool
	Statuses          []string
	Expiry            time.Time
	LastChanged       time.Time
	RegistryNSRecords int
}

// DelegationResult holds the delegation state served by the parent zone.
type DelegationResult struct {
	ParentZone    string
	NSRecords     []string
	ExpectedMatch *bool
}

// Result is the outcome of one probe of one domain.
type Result struct {
	Registration    *RegistrationResult
	RegistrationErr error
	RegDuration     time.Duration

	Delegation    *DelegationResult
	DelegationErr error
	DelDuration   time.Duration
}

type cacheEntry struct {
	result *Result
	at     time.Time
}

// Prober serves /probe requests.
type Prober struct {
	cfg           *config.Config
	rdap          *RDAPClient
	whois         *WhoisClient
	delegation    *DelegationChecker
	logger        *slog.Logger
	timeoutOffset float64
	cacheTTL      time.Duration

	mu    sync.Mutex
	cache map[string]cacheEntry

	// group collapses concurrent probes of the same module and target into a
	// single set of registry and DNS lookups.
	group singleflight.Group

	probesTotal *prometheus.CounterVec
	cacheHits   prometheus.Counter
	cacheMisses prometheus.Counter
}

// New creates a Prober and registers its self-metrics with reg.
func New(cfg *config.Config, userAgent string, timeoutOffset float64, cacheTTL time.Duration, logger *slog.Logger, reg prometheus.Registerer) *Prober {
	factory := promauto.With(reg)
	return &Prober{
		cfg:           cfg,
		rdap:          NewRDAPClient(userAgent, logger),
		whois:         NewWhoisClient(logger),
		delegation:    NewDelegationChecker(logger),
		logger:        logger,
		timeoutOffset: timeoutOffset,
		cacheTTL:      cacheTTL,
		cache:         make(map[string]cacheEntry),
		probesTotal: factory.NewCounterVec(prometheus.CounterOpts{
			Name: "domain_registration_exporter_probes_total",
			Help: "Number of probes served, by module and result.",
		}, []string{"module", "result"}),
		cacheHits: factory.NewCounter(prometheus.CounterOpts{
			Name: "domain_registration_exporter_cache_hits_total",
			Help: "Number of probes answered from the result cache.",
		}),
		cacheMisses: factory.NewCounter(prometheus.CounterOpts{
			Name: "domain_registration_exporter_cache_misses_total",
			Help: "Number of probes that queried registries and nameservers.",
		}),
	}
}

// Handler serves one /probe request.
func (p *Prober) Handler(w http.ResponseWriter, r *http.Request) {
	target, err := cleanTarget(r.URL.Query().Get("target"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	moduleName := r.URL.Query().Get("module")
	if moduleName == "" {
		moduleName = "default"
	}
	module, ok := p.cfg.Modules[moduleName]
	if !ok {
		http.Error(w, fmt.Sprintf("unknown module %q", moduleName), http.StatusBadRequest)
		return
	}

	timeout := time.Duration(module.Timeout)
	if header := r.Header.Get("X-Prometheus-Scrape-Timeout-Seconds"); header != "" {
		if seconds, err := strconv.ParseFloat(header, 64); err == nil {
			if adjusted := time.Duration((seconds - p.timeoutOffset) * float64(time.Second)); adjusted > 0 && adjusted < timeout {
				timeout = adjusted
			}
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	result := p.probe(ctx, moduleName, module, target)
	success := probeSuccess(module, result)
	p.probesTotal.WithLabelValues(moduleName, resultLabel(success)).Inc()
	if !success {
		p.logger.Debug("probe failed", "target", target, "module", moduleName,
			"registration_err", result.RegistrationErr, "delegation_err", result.DelegationErr)
	}

	registry := prometheus.NewRegistry()
	emit(registry, module, result)
	promhttp.HandlerFor(registry, promhttp.HandlerOpts{}).ServeHTTP(w, r)
}

func cleanTarget(target string) (string, error) {
	target = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target)), ".")
	if target == "" {
		return "", fmt.Errorf("target parameter is missing")
	}
	if len(target) > 253 || strings.ContainsAny(target, "/@:?& ") || !strings.Contains(target, ".") {
		return "", fmt.Errorf("target %q is not a valid domain name", target)
	}
	ascii, err := idna.Lookup.ToASCII(target)
	if err != nil {
		return "", fmt.Errorf("target %q is not a valid domain name: %v", target, err)
	}
	return ascii, nil
}

func (p *Prober) probe(ctx context.Context, moduleName string, module *config.Module, target string) *Result {
	key := moduleName + "\x00" + target
	if p.cacheTTL > 0 {
		if result, ok := p.lookup(key); ok {
			p.cacheHits.Inc()
			return result
		}
		p.cacheMisses.Inc()
	}

	// An HA Prometheus pair scrapes the same target at the same moment. Without
	// single-flight both miss the cache and both hit the registry, which halves
	// the point of caching at all. The flight runs on a context detached from
	// whichever caller happened to start it and bounded by the module timeout,
	// so a waiter with a longer deadline is not failed by the starter's shorter
	// one, and a result still reaches the cache when every caller has given up.
	ch := p.group.DoChan(key, func() (any, error) {
		flightCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Duration(module.Timeout))
		defer cancel()
		result := p.runChecks(flightCtx, module, target)
		if p.cacheTTL > 0 && probeSuccess(module, result) {
			p.store(key, result)
		}
		return result, nil
	})
	select {
	case res := <-ch:
		return res.Val.(*Result)
	case <-ctx.Done():
		return abandoned(module, ctx.Err())
	}
}

// runChecks performs the enabled checks for one probe.
func (p *Prober) runChecks(ctx context.Context, module *config.Module, target string) *Result {
	result := &Result{}
	if module.Registration.IsEnabled() {
		start := time.Now()
		result.Registration, result.RegistrationErr = p.probeRegistration(ctx, target, module.Registration)
		result.RegDuration = time.Since(start)
	}
	if module.Delegation.IsEnabled() {
		start := time.Now()
		result.Delegation, result.DelegationErr = p.delegation.Check(ctx, target, module.Delegation)
		result.DelDuration = time.Since(start)
	}
	return result
}

// abandoned is the result reported when the caller's context ends before the
// in-flight lookups finish, attributing the failure to the enabled checks.
func abandoned(module *config.Module, err error) *Result {
	result := &Result{}
	if module.Registration.IsEnabled() {
		result.RegistrationErr = err
	}
	if module.Delegation.IsEnabled() {
		result.DelegationErr = err
	}
	return result
}

// lookup returns a cached result that is still within the TTL.
func (p *Prober) lookup(key string) (*Result, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	entry, ok := p.cache[key]
	if !ok || time.Since(entry.at) >= p.cacheTTL {
		return nil, false
	}
	return entry.result, true
}

// store caches a result, evicting first when the cache is at its cap.
func (p *Prober) store(key string, result *Result) {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.cache) >= cacheMaxEntries {
		p.evictLocked(now)
	}
	p.cache[key] = cacheEntry{result: result, at: now}
}

// evictLocked brings the cache back under cacheEvictTo: expired entries first,
// then the oldest remaining ones. Dropping only expired entries would leave the
// map unbounded whenever everything in it is still fresh. Callers must hold
// p.mu.
func (p *Prober) evictLocked(now time.Time) {
	for k, entry := range p.cache {
		if now.Sub(entry.at) >= p.cacheTTL {
			delete(p.cache, k)
		}
	}
	if len(p.cache) <= cacheEvictTo {
		return
	}
	keys := make([]string, 0, len(p.cache))
	for k := range p.cache {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int { return p.cache[a].at.Compare(p.cache[b].at) })
	for _, k := range keys[:len(p.cache)-cacheEvictTo] {
		delete(p.cache, k)
	}
}

func (p *Prober) probeRegistration(ctx context.Context, target string, cfg config.RegistrationCheck) (*RegistrationResult, error) {
	tld := target[strings.LastIndex(target, ".")+1:]
	method := cfg.Method
	base := cfg.RDAPBaseURL
	if method == "auto" {
		if base == "" {
			// A bootstrap outage must fail the probe: falling back to WHOIS
			// here would silently flip the method (and the metric labels)
			// whenever IANA is unreachable.
			discovered, ok, err := p.rdap.BaseFor(ctx, tld)
			if err != nil {
				return nil, err
			}
			if ok {
				base = discovered
			}
		}
		if base != "" {
			method = "rdap"
		} else {
			method = "whois"
		}
	}
	if method == "rdap" {
		if base == "" {
			discovered, ok, err := p.rdap.BaseFor(ctx, tld)
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, fmt.Errorf("no RDAP endpoint known for TLD %q", tld)
			}
			base = discovered
		}
		return p.rdap.Domain(ctx, base, target)
	}
	server := cfg.WhoisServer
	if server == "" {
		discovered, err := p.whois.ServerFor(ctx, tld)
		if err != nil {
			return nil, err
		}
		server = discovered
	}
	return p.whois.Domain(ctx, server, target)
}

func probeSuccess(module *config.Module, result *Result) bool {
	if module.Registration.IsEnabled() && result.RegistrationErr != nil {
		return false
	}
	if module.Delegation.IsEnabled() && result.DelegationErr != nil {
		return false
	}
	return true
}

func resultLabel(success bool) string {
	if success {
		return "success"
	}
	return "error"
}

func boolValue(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func emit(registry *prometheus.Registry, module *config.Module, result *Result) {
	factory := promauto.With(registry)
	newGauge := func(name, help string) prometheus.Gauge {
		return factory.NewGauge(prometheus.GaugeOpts{Name: name, Help: help})
	}

	newGauge("domain_probe_success", "Whether all enabled checks of the probe succeeded.").
		Set(boolValue(probeSuccess(module, result)))
	newGauge("domain_probe_duration_seconds", "Total time spent probing the domain.").
		Set((result.RegDuration + result.DelDuration).Seconds())

	checkSuccess := factory.NewGaugeVec(prometheus.GaugeOpts{
		Name: "domain_check_success",
		Help: "Whether the individual check succeeded.",
	}, []string{"check"})
	checkDuration := factory.NewGaugeVec(prometheus.GaugeOpts{
		Name: "domain_check_duration_seconds",
		Help: "Time spent on the individual check.",
	}, []string{"check"})

	if module.Registration.IsEnabled() {
		checkSuccess.WithLabelValues("registration").Set(boolValue(result.RegistrationErr == nil))
		checkDuration.WithLabelValues("registration").Set(result.RegDuration.Seconds())
	}
	if reg := result.Registration; reg != nil && result.RegistrationErr == nil {
		newGauge("domain_registered", "Whether the registry has a record for the domain.").
			Set(boolValue(reg.Registered))
		factory.NewGaugeVec(prometheus.GaugeOpts{
			Name: "domain_registration_info",
			Help: "Constant metric carrying registration metadata as labels.",
		}, []string{"method", "server", "registrar"}).
			WithLabelValues(reg.Method, reg.Server, reg.Registrar).Set(1)
		if reg.Registered {
			statuses := factory.NewGaugeVec(prometheus.GaugeOpts{
				Name: "domain_registration_status",
				Help: "Registry (EPP) status codes currently set on the domain, one series per active status.",
			}, []string{"status"})
			for _, status := range reg.Statuses {
				statuses.WithLabelValues(status).Set(1)
			}
			if !reg.Expiry.IsZero() {
				newGauge("domain_registration_expiry_timestamp_seconds", "Time at which the registration expires.").
					Set(float64(reg.Expiry.Unix()))
			}
			if !reg.LastChanged.IsZero() {
				newGauge("domain_registration_last_changed_timestamp_seconds", "Time of the last change to the registry record.").
					Set(float64(reg.LastChanged.Unix()))
			}
			newGauge("domain_registration_ns_records", "Number of nameservers listed in the registry record.").
				Set(float64(reg.RegistryNSRecords))
		}
	}

	if module.Delegation.IsEnabled() {
		checkSuccess.WithLabelValues("delegation").Set(boolValue(result.DelegationErr == nil))
		checkDuration.WithLabelValues("delegation").Set(result.DelDuration.Seconds())
	}
	if del := result.Delegation; del != nil && result.DelegationErr == nil {
		newGauge("domain_delegation_ns_records", "Number of NS records the parent zone serves for the domain (0 means the delegation is gone).").
			Set(float64(len(del.NSRecords)))
		if del.ExpectedMatch != nil {
			newGauge("domain_delegation_expected_ns_match", "Whether any delegated NS matches expected_ns_regexp.").
				Set(boolValue(*del.ExpectedMatch))
		}
	}
}
