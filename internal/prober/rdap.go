package prober

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultBootstrapURL    = "https://data.iana.org/rdap/dns.json"
	bootstrapTTL           = 24 * time.Hour
	bootstrapRetryInterval = time.Minute
	// bootstrapFetchTimeout bounds one bootstrap fetch. It is deliberately
	// independent of the probe timeout: the fetch must be allowed to finish
	// even when the scrape that triggered it has already given up.
	bootstrapFetchTimeout = 30 * time.Second
)

// RDAPClient queries RDAP registries, discovering per-TLD base URLs through
// the IANA bootstrap registry (RFC 7484).
type RDAPClient struct {
	client       *http.Client
	userAgent    string
	bootstrapURL string
	logger       *slog.Logger

	mu          sync.Mutex // guards the fields below
	baseByTLD   map[string]string
	fetchedAt   time.Time
	lastAttempt time.Time
	lastErr     error
	// fetching is non-nil while a fetch is in flight and is closed when it
	// finishes, so concurrent probes wait on that one fetch instead of
	// stampeding IANA.
	fetching chan struct{}
}

// NewRDAPClient returns a client with an empty bootstrap cache.
func NewRDAPClient(userAgent string, logger *slog.Logger) *RDAPClient {
	return &RDAPClient{
		client:       &http.Client{},
		userAgent:    userAgent,
		bootstrapURL: defaultBootstrapURL,
		logger:       logger,
	}
}

// BaseFor returns the RDAP base URL serving the given TLD, refreshing the
// IANA bootstrap data when it is older than bootstrapTTL. A failed refresh
// falls back to stale data when there is any; the error return is non-nil
// only when no bootstrap data is available at all, so callers can tell
// "bootstrap is unavailable" from "TLD has no RDAP".
func (c *RDAPClient) BaseFor(ctx context.Context, tld string) (string, bool, error) {
	c.mu.Lock()
	fresh := c.freshLocked()
	c.mu.Unlock()
	if !fresh {
		c.refresh(ctx)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.baseByTLD == nil {
		err := c.lastErr
		if err == nil {
			// No attempt has failed, so the first fetch is still running and
			// this probe's context ran out while waiting for it.
			err = errors.New("bootstrap fetch still in progress")
		}
		return "", false, fmt.Errorf("RDAP bootstrap registry unavailable: %w", err)
	}
	base, ok := c.baseByTLD[strings.ToLower(tld)]
	return base, ok, nil
}

// freshLocked reports whether the bootstrap data is present and within its
// TTL. Callers must hold c.mu.
func (c *RDAPClient) freshLocked() bool {
	return c.baseByTLD != nil && time.Since(c.fetchedAt) <= bootstrapTTL
}

// refresh waits for a bootstrap fetch, starting one unless a concurrent probe
// already has one in flight, the data was already renewed, or the previous
// attempt was less than bootstrapRetryInterval ago (so an IANA outage does not
// add a fetch to every probe). The caller's context only bounds the wait: the
// fetch itself runs detached, because a scrape timeout shorter than the fetch
// would otherwise cancel it and record the attempt, leaving the exporter
// unable to ever bootstrap.
func (c *RDAPClient) refresh(ctx context.Context) {
	c.mu.Lock()
	if c.freshLocked() || time.Since(c.lastAttempt) < bootstrapRetryInterval {
		c.mu.Unlock()
		return
	}
	done := c.fetching
	if done == nil {
		done = make(chan struct{})
		c.fetching = done
		go c.fetchOnce(context.WithoutCancel(ctx), done)
	}
	c.mu.Unlock()

	select {
	case <-done:
	case <-ctx.Done():
	}
}

// fetchOnce performs one bootstrap fetch and records its outcome. Its context
// is detached from the probe that triggered it, so every error it records is a
// genuine failure rather than the caller's cancellation.
func (c *RDAPClient) fetchOnce(ctx context.Context, done chan struct{}) {
	defer close(done)
	ctx, cancel := context.WithTimeout(ctx, bootstrapFetchTimeout)
	defer cancel()

	baseByTLD, err := c.fetchBootstrap(ctx)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.fetching = nil
	c.lastAttempt = time.Now()
	if err != nil {
		c.lastErr = err
		c.logger.Warn("failed to refresh RDAP bootstrap registry", "err", err)
		return
	}
	c.lastErr = nil
	c.baseByTLD = baseByTLD
	c.fetchedAt = time.Now()
}

func (c *RDAPClient) fetchBootstrap(ctx context.Context) (map[string]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.bootstrapURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.userAgent)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bootstrap fetch: unexpected HTTP status %d", resp.StatusCode)
	}
	var doc struct {
		Services [][][]string `json:"services"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("bootstrap fetch: %w", err)
	}
	baseByTLD := make(map[string]string)
	for _, svc := range doc.Services {
		if len(svc) < 2 {
			continue
		}
		var base string
		for _, u := range svc[1] {
			if strings.HasPrefix(u, "https://") {
				base = u
				break
			}
		}
		if base == "" && len(svc[1]) > 0 {
			base = svc[1][0]
		}
		for _, tld := range svc[0] {
			baseByTLD[strings.ToLower(tld)] = base
		}
	}
	if len(baseByTLD) == 0 {
		return nil, fmt.Errorf("bootstrap fetch: no services in %s", c.bootstrapURL)
	}
	return baseByTLD, nil
}

type rdapRemark struct {
	Title       string   `json:"title"`
	Description []string `json:"description"`
}

type rdapEntity struct {
	Roles      []string     `json:"roles"`
	VCardArray []any        `json:"vcardArray"`
	Remarks    []rdapRemark `json:"remarks"`
	Entities   []rdapEntity `json:"entities"`
}

type rdapDomain struct {
	Status []string `json:"status"`
	Events []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Remarks     []rdapRemark `json:"remarks"`
	Entities    []rdapEntity `json:"entities"`
	Nameservers []struct {
		LDHName string `json:"ldhName"`
	} `json:"nameservers"`
}

// hasValidationFailure reports whether any remark, on the domain or on one of
// its entities, carries Nominet's data-validation failure text. Nominet (.uk)
// announces a failed registrant validation - the usual precursor to a
// suspension that pulls the delegation - only in free-text "Data Quality"
// remarks, so this mirrors the marker the WHOIS parser matches.
func hasValidationFailure(remarks []rdapRemark, entities []rdapEntity) bool {
	for _, r := range remarks {
		for _, line := range r.Description {
			if strings.Contains(strings.ToLower(line), "not able to match") {
				return true
			}
		}
	}
	for _, e := range entities {
		if hasValidationFailure(e.Remarks, e.Entities) {
			return true
		}
	}
	return false
}

// Domain fetches the RDAP record for a domain from the given base URL. A 404
// response is not an error: it yields a result with Registered=false.
func (c *RDAPClient) Domain(ctx context.Context, base, domain string) (*RegistrationResult, error) {
	u := strings.TrimSuffix(base, "/") + "/domain/" + url.PathEscape(domain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "application/rdap+json, application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	res := &RegistrationResult{Method: "rdap", Server: serverName(base)}
	if resp.StatusCode == http.StatusNotFound {
		return res, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("rdap query %s: unexpected HTTP status %d", u, resp.StatusCode)
	}
	var doc rdapDomain
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("rdap query %s: %w", u, err)
	}

	res.Registered = true
	statuses := make([]string, 0, len(doc.Status))
	for _, s := range doc.Status {
		statuses = append(statuses, NormalizeStatus(s))
	}
	if hasValidationFailure(doc.Remarks, doc.Entities) {
		statuses = append(statuses, "dataValidationFailed")
	}
	res.Statuses = dedupeSorted(statuses)
	for _, ev := range doc.Events {
		t, err := time.Parse(time.RFC3339, ev.Date)
		if err != nil {
			continue
		}
		switch ev.Action {
		case "expiration":
			res.Expiry = t
		case "last changed":
			res.LastChanged = t
		}
	}
	res.Registrar = findRegistrar(doc.Entities)
	res.RegistryNSRecords = len(doc.Nameservers)
	return res, nil
}

func findRegistrar(entities []rdapEntity) string {
	for _, e := range entities {
		for _, role := range e.Roles {
			if role == "registrar" {
				if fn := vcardFN(e.VCardArray); fn != "" {
					return fn
				}
			}
		}
		if fn := findRegistrar(e.Entities); fn != "" {
			return fn
		}
	}
	return ""
}

func vcardFN(vcard []any) string {
	if len(vcard) < 2 {
		return ""
	}
	entries, ok := vcard[1].([]any)
	if !ok {
		return ""
	}
	for _, raw := range entries {
		entry, ok := raw.([]any)
		if !ok || len(entry) < 4 {
			continue
		}
		if name, ok := entry[0].(string); !ok || name != "fn" {
			continue
		}
		if value, ok := entry[3].(string); ok {
			return value
		}
	}
	return ""
}

func serverName(base string) string {
	if u, err := url.Parse(base); err == nil && u.Host != "" {
		return u.Host
	}
	return base
}
