// Package config holds the exporter configuration: named probe modules in the
// style of the blackbox_exporter, selected per scrape via the "module" URL
// parameter.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"time"

	"github.com/prometheus/common/model"
	"gopkg.in/yaml.v3"
)

// defaultTimeout bounds one probe when the module does not set a timeout.
const defaultTimeout = model.Duration(30 * time.Second)

// Config is the top-level configuration.
type Config struct {
	Modules map[string]*Module `yaml:"modules"`
}

// Module describes one probing profile.
type Module struct {
	Timeout      model.Duration    `yaml:"timeout"`
	Registration RegistrationCheck `yaml:"registration"`
	Delegation   DelegationCheck   `yaml:"delegation"`
}

// RegistrationCheck configures the registry-data lookup (RDAP or WHOIS).
type RegistrationCheck struct {
	Enabled     *bool  `yaml:"enabled"`
	Method      string `yaml:"method"`
	WhoisServer string `yaml:"whois_server"`
	RDAPBaseURL string `yaml:"rdap_base_url"`
}

// DelegationCheck configures the NS lookup against the parent zone's
// authoritative servers.
type DelegationCheck struct {
	Enabled          *bool  `yaml:"enabled"`
	Resolver         string `yaml:"resolver"`
	ExpectedNSRegexp string `yaml:"expected_ns_regexp"`

	expectedNS *regexp.Regexp
}

// IsEnabled reports whether the check is enabled (default: true).
func (r *RegistrationCheck) IsEnabled() bool { return r.Enabled == nil || *r.Enabled }

// IsEnabled reports whether the check is enabled (default: true).
func (d *DelegationCheck) IsEnabled() bool { return d.Enabled == nil || *d.Enabled }

// ExpectedNS returns the compiled expected_ns_regexp, or nil if unset.
func (d *DelegationCheck) ExpectedNS() *regexp.Regexp { return d.expectedNS }

// DefaultModule returns a module with all checks enabled and automatic
// method selection.
func DefaultModule() *Module {
	return &Module{
		Timeout:      defaultTimeout,
		Registration: RegistrationCheck{Method: "auto"},
	}
}

// Default returns the configuration used when no config file is given: a
// single module named "default".
func Default() *Config {
	return &Config{Modules: map[string]*Module{"default": DefaultModule()}}
}

// Load reads and validates the configuration file. An empty path yields the
// default configuration.
func Load(path string) (*Config, error) {
	if path == "" {
		return Default(), nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config file: %w", err)
	}
	cfg := &Config{}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing config file %s: %w", path, err)
	}
	if len(cfg.Modules) == 0 {
		cfg.Modules = Default().Modules
	}
	for name, m := range cfg.Modules {
		if m == nil {
			m = DefaultModule()
			cfg.Modules[name] = m
		}
		if m.Timeout == 0 {
			m.Timeout = defaultTimeout
		}
		switch m.Registration.Method {
		case "":
			m.Registration.Method = "auto"
		case "auto", "rdap", "whois":
		default:
			return nil, fmt.Errorf("module %q: invalid registration method %q (want auto, rdap or whois)", name, m.Registration.Method)
		}
		if m.Delegation.ExpectedNSRegexp != "" {
			re, err := regexp.Compile(m.Delegation.ExpectedNSRegexp)
			if err != nil {
				return nil, fmt.Errorf("module %q: invalid expected_ns_regexp: %w", name, err)
			}
			m.Delegation.expectedNS = re
		}
	}
	return cfg, nil
}
