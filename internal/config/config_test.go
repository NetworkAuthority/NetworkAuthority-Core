package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultsValidate(t *testing.T) {
	if err := Defaults().Validate(); err != nil {
		t.Fatalf("defaults should validate: %v", err)
	}
}

func TestValidateRejectsBadUpstreamAndProfile(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Config)
	}{
		{"bad upstream port", func(c *Config) { c.Upstream = "9.9.9.9:99999" }},
		{"missing upstream host", func(c *Config) { c.Upstream = ":53" }},
		{"unknown client profile", func(c *Config) { c.ClientProfiles = map[string]string{"192.0.2.1": "missing"} }},
		{"invalid client address", func(c *Config) {
			c.Profiles = map[string]Profile{"home": {}}
			c.ClientProfiles = map[string]string{"not-an-ip": "home"}
		}},
		{"invalid domain", func(c *Config) { c.BlockedDomains = []string{"bad domain"} }},
		{"cache size", func(c *Config) { c.CacheMaxEntries = 0 }},
		{"whitespace health listener", func(c *Config) { c.HealthListen = "   " }},
		{"whitespace DoH listener", func(c *Config) { c.DoHListen = "   " }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := Defaults()
			test.edit(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestLoadRejectsUnknownFieldsAndTrailingJSON(t *testing.T) {
	for name, body := range map[string]string{
		"unknown":  "{\"listen\":\"127.0.0.1:5353\",\"unexpected\":true}",
		"trailing": "{\"listen\":\"127.0.0.1:5353\"} {}",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil {
				t.Fatal("expected load error")
			}
		})
	}
}

func TestEffectiveUpstreams(t *testing.T) {
	cfg := Defaults()
	cfg.Upstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}
	if got := cfg.EffectiveUpstreams(); len(got) != 2 || got[0] != "1.1.1.1:53" {
		t.Fatalf("unexpected upstreams: %#v", got)
	}
	cfg.Upstreams = nil
	if got := cfg.EffectiveUpstreams(); len(got) != 1 || !strings.Contains(got[0], "9.9.9.9") {
		t.Fatalf("legacy upstream fallback failed: %#v", got)
	}
}

func TestEncryptedUpstreamTransportIsAccepted(t *testing.T) {
	cfg := Defaults()
	cfg.UpstreamNetwork = "tcp-tls"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("tcp-tls should validate: %v", err)
	}
	cfg.UpstreamNetwork = "https"
	cfg.Upstream = "https://dns.google/dns-query"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("HTTPS upstream should validate: %v", err)
	}
	cfg.Upstream = "http://dns.google/dns-query"
	if err := cfg.Validate(); err == nil {
		t.Fatal("unencrypted HTTP upstream should be rejected")
	}
	cfg.Upstream = "https://dns.google:99999/dns-query"
	if err := cfg.Validate(); err == nil {
		t.Fatal("out-of-range HTTPS upstream port should be rejected")
	}
}

func TestCategoryReferencesMustExist(t *testing.T) {
	cfg := Defaults()
	cfg.Categories = map[string][]string{"social": {"social.example"}}
	cfg.BlockedCategories = []string{"social"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("known category should validate: %v", err)
	}
	cfg.Profiles = map[string]Profile{"home": {BlockedCategories: []string{"missing"}}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("unknown profile category should be rejected")
	}
}

func TestDeviceTokenMustReferenceAProfileAndUseSHA256Hex(t *testing.T) {
	cfg := Defaults()
	cfg.Profiles = map[string]Profile{"home": {}}
	cfg.DeviceTokens = map[string]string{strings.Repeat("a", 64): "home"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid device token hash should validate: %v", err)
	}
	cfg.DeviceTokens = map[string]string{"not-a-hash": "home"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("invalid device token hash should be rejected")
	}
	cfg.DeviceTokens = map[string]string{strings.Repeat("b", 64): "missing"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("unknown profile should be rejected")
	}
}

func TestClientProfilesAcceptCIDRAndRejectDuplicateNetworks(t *testing.T) {
	cfg := Defaults()
	cfg.Profiles = map[string]Profile{"family": {}, "school": {}}
	cfg.ClientProfiles = map[string]string{"192.0.2.0/24": "family"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("CIDR client mapping should validate: %v", err)
	}
	cfg.ClientProfiles["192.0.2.5/24"] = "school"
	if err := cfg.Validate(); err == nil {
		t.Fatal("duplicate normalized CIDR networks should be rejected")
	}
}

func TestDeviceTokenHashesAreUniqueIgnoringHexCase(t *testing.T) {
	cfg := Defaults()
	cfg.Profiles = map[string]Profile{"home": {}}
	lower := strings.Repeat("a", 64)
	cfg.DeviceTokens = map[string]string{lower: "home", strings.ToUpper(lower): "home"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("case-duplicate token hashes should be rejected")
	}
}

func TestCheckedInConfigExamplesValidate(t *testing.T) {
	for _, path := range []string{
		filepath.Join("..", "..", "config.example.json"),
		filepath.Join("..", "..", "config.docker.example.json"),
	} {
		if _, err := Load(path); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
}

func TestListenerAddressConflictsAreRejected(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Config)
	}{
		{"DoT overlaps DNS TCP", func(c *Config) {
			c.DoTListen = "127.0.0.1:5353"
			c.TLSCertFile, c.TLSKeyFile = "cert.pem", "key.pem"
		}},
		{"health overlaps DNS TCP", func(c *Config) {
			c.HealthListen = "127.0.0.1:5353"
		}},
		{"DoH overlaps health", func(c *Config) {
			c.DoHListen = "127.0.0.1:8080"
			c.TLSCertFile, c.TLSKeyFile = "cert.pem", "key.pem"
		}},
		{"wildcard overlaps specific address", func(c *Config) {
			c.Listen = "0.0.0.0:5353"
			c.HealthListen = "127.0.0.1:5353"
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := Defaults()
			test.edit(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("expected listener conflict")
			}
		})
	}
}

func TestDistinctDNSAndEncryptedListenerPortsValidate(t *testing.T) {
	cfg := Defaults()
	cfg.DoHListen = "127.0.0.1:8443"
	cfg.DoTListen = "127.0.0.1:8853"
	cfg.TLSCertFile, cfg.TLSKeyFile = "cert.pem", "key.pem"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("distinct listeners should validate: %v", err)
	}
}
