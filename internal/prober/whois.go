package prober

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"
)

const ianaWhoisServer = "whois.iana.org:43"

// WhoisClient performs WHOIS queries over TCP port 43, discovering the
// authoritative server for a TLD through whois.iana.org when it is not
// configured explicitly.
type WhoisClient struct {
	ianaServer string
	logger     *slog.Logger

	mu          sync.Mutex
	serverByTLD map[string]string
}

// NewWhoisClient returns a client with an empty server cache.
func NewWhoisClient(logger *slog.Logger) *WhoisClient {
	return &WhoisClient{
		ianaServer:  ianaWhoisServer,
		logger:      logger,
		serverByTLD: make(map[string]string),
	}
}

func (c *WhoisClient) query(ctx context.Context, server, q string) (string, error) {
	server = withDefaultPort(server, "43")
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", server)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return "", err
		}
	}
	if _, err := fmt.Fprintf(conn, "%s\r\n", q); err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(conn, 1<<20))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// ServerFor returns the WHOIS server responsible for a TLD, as published in
// the IANA root database.
func (c *WhoisClient) ServerFor(ctx context.Context, tld string) (string, error) {
	tld = strings.ToLower(tld)
	c.mu.Lock()
	server, ok := c.serverByTLD[tld]
	c.mu.Unlock()
	if ok {
		return server, nil
	}
	out, err := c.query(ctx, c.ianaServer, tld)
	if err != nil {
		return "", fmt.Errorf("querying IANA whois for TLD %q: %w", tld, err)
	}
	for line := range strings.SplitSeq(out, "\n") {
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "whois" || key == "refer" {
			if v := strings.TrimSpace(value); v != "" {
				c.mu.Lock()
				c.serverByTLD[tld] = v
				c.mu.Unlock()
				return v, nil
			}
		}
	}
	return "", fmt.Errorf("no WHOIS server published for TLD %q", tld)
}

// Domain queries a WHOIS server for a domain and parses the response.
func (c *WhoisClient) Domain(ctx context.Context, server, domain string) (*RegistrationResult, error) {
	raw, err := c.query(ctx, server, domain)
	if err != nil {
		return nil, fmt.Errorf("whois query to %s: %w", server, err)
	}
	res := ParseWhois(raw)
	res.Server = strings.TrimSuffix(server, ":43")
	return res, nil
}

// whoisNotFoundScanLines backstops the not-found scan for responses that carry
// no recognizable record key at all. See whoisNotFound.
const whoisNotFoundScanLines = 20

var whoisNotFoundMarkers = []string{
	"no match for",
	"not found.",
	"no entries found",
	"no data found",
	"status: free",
	"object does not exist",
	"the queried object does not exist",
	"domain not found",
	"no object found",
	"no information available about domain",
	"this domain name has not been registered",
	"is available for registration",
	"nothing found",
}

var whoisExpiryKeys = map[string]bool{
	"registry expiry date":                   true,
	"registrar registration expiration date": true,
	"expiry date":                            true,
	"expiration date":                        true,
	"expiration time":                        true,
	"expiration":                             true,
	"expire":                                 true,
	"expire date":                            true,
	"expires":                                true,
	"expires on":                             true,
	"paid-till":                              true,
	"renewal date":                           true,
}

var whoisLastChangedKeys = map[string]bool{
	"modified":     true,
	"last updated": true,
	"updated date": true,
	"last-update":  true,
	"changed":      true,
}

var whoisDateFormats = []string{
	time.RFC3339,
	"2006-01-02T15:04:05",
	"2006-01-02 15:04:05",
	"2006-01-02",
	"02-Jan-2006",
	"2006.01.02",
	"02.01.2006",
	"2006/01/02",
	"January 2 2006",
}

// nominetSections are the section headers of Nominet's .uk WHOIS format,
// where the values follow on more deeply indented lines instead of after the
// colon. A blank or less indented line ends the section.
var nominetSections = map[string]bool{
	"registrar":           true,
	"name servers":        true,
	"registration status": true,
	"data validation":     true,
}

// nominetStatus maps Nominet's sentence-style status lines to compact status
// tokens: the "***" emphasis and trailing period are stripped, the two
// well-known sentences get fixed names, and anything else is camel-cased so
// a novel sentence still trips an unexpected-status alert instead of being
// dropped.
func nominetStatus(line string) string {
	line = strings.TrimSuffix(strings.Trim(line, "* "), ".")
	lower := strings.ToLower(line)
	switch {
	case strings.Contains(lower, "suspended"):
		return "suspended"
	case lower == "registered until expiry date":
		return "registered"
	}
	return NormalizeStatus(line)
}

// ParseWhois extracts registration data from a raw WHOIS response. It
// understands the standardized gTLD key/value format, the common key/value
// dialects used by ccTLD registries, and Nominet's .uk section format.
func ParseWhois(raw string) *RegistrationResult {
	res := &RegistrationResult{Method: "whois", Registered: true}
	if whoisNotFound(raw) {
		res.Registered = false
		return res
	}
	var statuses []string
	section := ""
	sectionIndent := 0
	for rawLine := range strings.SplitSeq(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			section = ""
			continue
		}
		if strings.HasPrefix(line, "%") || strings.HasPrefix(line, "#") {
			continue
		}
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " \t"))
		if section != "" && indent > sectionIndent {
			switch section {
			case "registrar":
				if res.Registrar == "" {
					res.Registrar = line
				}
			case "name servers":
				res.RegistryNSRecords++
			case "registration status":
				statuses = append(statuses, nominetStatus(line))
			case "data validation":
				if strings.Contains(strings.ToLower(line), "not able to match") {
					statuses = append(statuses, "dataValidationFailed")
				}
			}
			continue
		}
		section = ""
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if value == "" {
			if nominetSections[key] {
				section = key
				sectionIndent = indent
			}
			continue
		}
		switch {
		case key == "domain status" || key == "status" || key == "state":
			statuses = append(statuses, NormalizeStatus(value))
		case key == "registrar" || key == "registrar name" || key == "sponsoring registrar":
			if res.Registrar == "" {
				res.Registrar = value
			}
		case key == "name server" || key == "nameserver" || key == "nserver":
			res.RegistryNSRecords++
		case whoisExpiryKeys[key]:
			if res.Expiry.IsZero() {
				res.Expiry = parseWhoisDate(value)
			}
		case whoisLastChangedKeys[key]:
			if res.LastChanged.IsZero() {
				res.LastChanged = parseWhoisDate(value)
			}
		}
	}
	res.Statuses = dedupeSorted(statuses)
	return res
}

// whoisRecordKey reports whether a key is one only a live registration
// carries. Registries answer an unregistered domain with none of them.
func whoisRecordKey(key string) bool {
	switch key {
	case "registrar", "registrar name", "sponsoring registrar",
		"name server", "nameserver", "nserver":
		return true
	}
	return whoisExpiryKeys[key]
}

// whoisNotFound reports whether a WHOIS response says the domain is not
// registered. The markers are only looked for ahead of the record: registrar
// boilerplate at the foot of a perfectly valid response routinely repeats the
// same phrases ("the response is \"NOT FOUND.\"", "available for
// registration"), and matching those flips a healthy domain to unregistered
// and pages DomainNotRegistered at critical. The scan therefore stops at the
// first key only a live registration carries, with a line budget as a backstop
// for registries that publish none of them. Comment lines are still matched -
// several registries answer with "%ERROR ... no entries found" - but do not
// consume the budget, so a long legal banner cannot push the real answer out
// of the window.
func whoisNotFound(raw string) bool {
	budget := whoisNotFoundScanLines
	for rawLine := range strings.SplitSeq(raw, "\n") {
		line := strings.ToLower(strings.TrimSpace(rawLine))
		if line == "" {
			continue
		}
		for _, marker := range whoisNotFoundMarkers {
			if strings.Contains(line, marker) {
				return true
			}
		}
		if strings.HasPrefix(line, "%") || strings.HasPrefix(line, "#") {
			continue
		}
		if key, value, found := strings.Cut(line, ":"); found &&
			strings.TrimSpace(value) != "" && whoisRecordKey(strings.TrimSpace(key)) {
			return false
		}
		budget--
		if budget == 0 {
			return false
		}
	}
	return false
}

func parseWhoisDate(value string) time.Time {
	for _, format := range whoisDateFormats {
		if t, err := time.Parse(format, value); err == nil {
			return t
		}
	}
	if i := strings.IndexAny(value, " \t"); i > 0 {
		return parseWhoisDate(value[:i])
	}
	return time.Time{}
}
