package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadDefault(t *testing.T) {
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	m, ok := cfg.Modules["default"]
	if !ok {
		t.Fatal("expected a default module")
	}
	if !m.Registration.IsEnabled() || !m.Delegation.IsEnabled() {
		t.Error("expected all checks enabled by default")
	}
	if m.Registration.Method != "auto" {
		t.Errorf("method = %q, want auto", m.Registration.Method)
	}
	if time.Duration(m.Timeout) != 30*time.Second {
		t.Errorf("timeout = %v, want 30s", time.Duration(m.Timeout))
	}
}

func TestLoadFull(t *testing.T) {
	path := writeConfig(t, `
modules:
  aws:
    timeout: 45s
    registration:
      method: rdap
    delegation:
      expected_ns_regexp: exampledns
  whois_only:
    registration:
      method: whois
      whois_server: whois.nic.example
    delegation:
      enabled: false
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	aws := cfg.Modules["aws"]
	if time.Duration(aws.Timeout) != 45*time.Second {
		t.Errorf("timeout = %v, want 45s", time.Duration(aws.Timeout))
	}
	if aws.Delegation.ExpectedNS() == nil || !aws.Delegation.ExpectedNS().MatchString("ns1.exampledns.org") {
		t.Error("expected_ns_regexp not compiled or not matching")
	}
	wo := cfg.Modules["whois_only"]
	if wo.Delegation.IsEnabled() {
		t.Error("delegation should be disabled")
	}
	if wo.Registration.WhoisServer != "whois.nic.example" {
		t.Errorf("whois_server = %q", wo.Registration.WhoisServer)
	}
}

func TestLoadErrors(t *testing.T) {
	for name, content := range map[string]string{
		"bad method": "modules:\n  m:\n    registration:\n      method: carrier-pigeon\n",
		"bad regexp": "modules:\n  m:\n    delegation:\n      expected_ns_regexp: '('\n",
		"bad field":  "modules:\n  m:\n    no_such_field: true\n",
	} {
		if _, err := Load(writeConfig(t, content)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestLoadTimeoutDefaults(t *testing.T) {
	cfg, err := Load(writeConfig(t, "modules:\n  m: {}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Modules["m"].Timeout; got != DefaultModule().Timeout {
		t.Errorf("Timeout = %s, want the DefaultModule timeout %s", got, DefaultModule().Timeout)
	}
}

// TestLoadRejectsNegativeTimeout locks in that a negative timeout cannot reach
// the prober. model.Duration refuses to parse one, so no separate range check
// is needed here.
func TestLoadRejectsNegativeTimeout(t *testing.T) {
	if _, err := Load(writeConfig(t, "modules:\n  m:\n    timeout: -5s\n")); err == nil {
		t.Fatal("expected a negative timeout to be rejected")
	}
}
