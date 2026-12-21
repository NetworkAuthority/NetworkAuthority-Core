package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type Profile struct {
	BlockedDomains    []string `json:"blocked_domains"`
	AllowedDomains    []string `json:"allowed_domains"`
	BlockedCategories []string `json:"blocked_categories,omitempty"`
	AllowedCategories []string `json:"allowed_categories,omitempty"`
}

type Config struct {
	Listen               string              `json:"listen"`
	Upstream             string              `json:"upstream"`
	Upstreams            []string            `json:"upstreams,omitempty"`
	UpstreamNetwork      string              `json:"upstream_network"`
	HealthListen         string              `json:"health_listen"`
	DoHListen            string              `json:"doh_listen,omitempty"`
	DoTListen            string              `json:"dot_listen,omitempty"`
	TLSCertFile          string              `json:"tls_cert_file,omitempty"`
	TLSKeyFile           string              `json:"tls_key_file,omitempty"`
	TimeoutSeconds       int                 `json:"timeout_seconds"`
	CacheEnabled         bool                `json:"cache_enabled"`
	CacheMaxEntries      int                 `json:"cache_max_entries"`
	MaxConcurrentQueries int                 `json:"max_concurrent_queries"`
	RateLimitPerSecond   float64             `json:"rate_limit_per_second"`
	RateLimitBurst       int                 `json:"rate_limit_burst"`
	RateLimitMaxClients  int                 `json:"rate_limit_max_clients"`
	BlockedDomains       []string            `json:"blocked_domains"`
	AllowedDomains       []string            `json:"allowed_domains"`
	Categories           map[string][]string `json:"categories,omitempty"`
	BlockedCategories    []string            `json:"blocked_categories,omitempty"`
	AllowedCategories    []string            `json:"allowed_categories,omitempty"`
	Profiles             map[string]Profile  `json:"profiles,omitempty"`
	ClientProfiles       map[string]string   `json:"client_profiles,omitempty"`
	DeviceTokens         map[string]string   `json:"device_tokens,omitempty"`
	BlocklistFiles       []string            `json:"blocklist_files,omitempty"`
	AllowlistFiles       []string            `json:"allowlist_files,omitempty"`
}

func Defaults() Config {
	return Config{
		Listen:               "127.0.0.1:5353",
		Upstream:             "9.9.9.9:53",
		UpstreamNetwork:      "udp",
		HealthListen:         "127.0.0.1:8080",
		TimeoutSeconds:       4,
		CacheEnabled:         true,
		CacheMaxEntries:      10000,
		MaxConcurrentQueries: 1024,
		RateLimitPerSecond:   50,
		RateLimitBurst:       100,
		RateLimitMaxClients:  10000,
	}
}

func Load(path string) (Config, error) {
	cfg := Defaults()
	if strings.TrimSpace(path) == "" {
		return cfg, cfg.Validate()
	}

	file, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("open config: %w", err)
	}
	defer file.Close()

	raw, err := io.ReadAll(io.LimitReader(file, (4<<20)+1))
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	if len(raw) > 4<<20 {
		return Config{}, errors.New("configuration file exceeds the 4 MiB size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			return Config{}, errors.New("config must contain exactly one JSON value")
		}
		return Config{}, fmt.Errorf("read config trailer: %w", err)
	}
	if err := loadRuleFiles(&cfg, filepath.Dir(path)); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) EffectiveUpstreams() []string {
	if len(c.Upstreams) > 0 {
		return append([]string(nil), c.Upstreams...)
	}
	if c.Upstream == "" {
		return nil
	}
	return []string{c.Upstream}
}

func (c Config) Validate() error {
	if err := validateAddress(c.Listen, true); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if c.HealthListen != "" {
		if strings.TrimSpace(c.HealthListen) == "" {
			return errors.New("health_listen cannot contain only whitespace")
		}
		if err := validateAddress(c.HealthListen, true); err != nil {
			return fmt.Errorf("health_listen: %w", err)
		}
	}
	for field, address := range map[string]string{"doh_listen": c.DoHListen, "dot_listen": c.DoTListen} {
		if address != "" {
			if strings.TrimSpace(address) == "" {
				return fmt.Errorf("%s cannot contain only whitespace", field)
			}
			if err := validateAddress(address, true); err != nil {
				return fmt.Errorf("%s: %w", field, err)
			}
		}
	}
	if err := validateListenerConflicts(c); err != nil {
		return err
	}
	if c.DoHListen != "" || c.DoTListen != "" {
		if strings.TrimSpace(c.TLSCertFile) == "" || strings.TrimSpace(c.TLSKeyFile) == "" {
			return errors.New("tls_cert_file and tls_key_file are required when DoH or DoT is enabled")
		}
	}
	if c.UpstreamNetwork != "udp" && c.UpstreamNetwork != "tcp" && c.UpstreamNetwork != "tcp-tls" && c.UpstreamNetwork != "https" {
		return errors.New("upstream_network must be udp, tcp, tcp-tls, or https")
	}
	upstreams := c.EffectiveUpstreams()
	if len(upstreams) == 0 {
		return errors.New("at least one upstream resolver is required")
	}
	if len(upstreams) > 4 {
		return errors.New("no more than 4 upstream resolvers may be configured")
	}
	seen := make(map[string]struct{}, len(upstreams))
	for _, upstream := range upstreams {
		if err := validateUpstream(upstream, c.UpstreamNetwork); err != nil {
			return fmt.Errorf("invalid upstream %q: %w", upstream, err)
		}
		if _, exists := seen[upstream]; exists {
			return fmt.Errorf("duplicate upstream resolver %q", upstream)
		}
		seen[upstream] = struct{}{}
	}
	if c.TimeoutSeconds < 1 || c.TimeoutSeconds > 60 {
		return errors.New("timeout_seconds must be between 1 and 60")
	}
	if c.CacheEnabled && (c.CacheMaxEntries < 1 || c.CacheMaxEntries > 1000000) {
		return errors.New("cache_max_entries must be between 1 and 1000000 when caching is enabled")
	}
	if c.MaxConcurrentQueries < 1 || c.MaxConcurrentQueries > 100000 {
		return errors.New("max_concurrent_queries must be between 1 and 100000")
	}
	if math.IsNaN(c.RateLimitPerSecond) || math.IsInf(c.RateLimitPerSecond, 0) ||
		c.RateLimitPerSecond < 0 || c.RateLimitPerSecond > 10000 {
		return errors.New("rate_limit_per_second must be between 0 and 10000")
	}
	if c.RateLimitBurst < 1 || c.RateLimitBurst > 100000 {
		return errors.New("rate_limit_burst must be between 1 and 100000")
	}
	if c.RateLimitMaxClients < 1 || c.RateLimitMaxClients > 1000000 {
		return errors.New("rate_limit_max_clients must be between 1 and 1000000")
	}
	for category, domains := range c.Categories {
		if strings.TrimSpace(category) == "" {
			return errors.New("category identifiers cannot be empty")
		}
		if err := validateDomains(domains); err != nil {
			return fmt.Errorf("category %q: %w", category, err)
		}
	}
	if err := validateCategoryRefs(c.BlockedCategories, c.Categories); err != nil {
		return fmt.Errorf("blocked_categories: %w", err)
	}
	if err := validateCategoryRefs(c.AllowedCategories, c.Categories); err != nil {
		return fmt.Errorf("allowed_categories: %w", err)
	}
	for profileID, profile := range c.Profiles {
		if strings.TrimSpace(profileID) == "" {
			return errors.New("profile identifiers cannot be empty")
		}
		if err := validateDomains(profile.BlockedDomains); err != nil {
			return fmt.Errorf("profile %q blocked_domains: %w", profileID, err)
		}
		if err := validateDomains(profile.AllowedDomains); err != nil {
			return fmt.Errorf("profile %q allowed_domains: %w", profileID, err)
		}
		if err := validateCategoryRefs(profile.BlockedCategories, c.Categories); err != nil {
			return fmt.Errorf("profile %q blocked_categories: %w", profileID, err)
		}
		if err := validateCategoryRefs(profile.AllowedCategories, c.Categories); err != nil {
			return fmt.Errorf("profile %q allowed_categories: %w", profileID, err)
		}
	}
	seenClientNetworks := make(map[string]struct{}, len(c.ClientProfiles))
	for clientIP, profileID := range c.ClientProfiles {
		normalized := ""
		if ip := net.ParseIP(clientIP); ip != nil {
			normalized = ip.String()
		} else if _, network, err := net.ParseCIDR(clientIP); err == nil {
			normalized = network.String()
		} else {
			return fmt.Errorf("client_profiles key %q must be an IP address or CIDR", clientIP)
		}
		if _, exists := seenClientNetworks[normalized]; exists {
			return fmt.Errorf("duplicate client profile network %q", normalized)
		}
		seenClientNetworks[normalized] = struct{}{}
		if _, exists := c.Profiles[profileID]; !exists {
			return fmt.Errorf("client %q references unknown profile %q", clientIP, profileID)
		}
	}
	seenTokenHashes := make(map[string]struct{}, len(c.DeviceTokens))
	for tokenHash, profileID := range c.DeviceTokens {
		if len(tokenHash) != 64 {
			return errors.New("device_tokens keys must be SHA-256 hex digests")
		}
		if _, err := hex.DecodeString(tokenHash); err != nil {
			return fmt.Errorf("device token hash %q is not valid hexadecimal", tokenHash)
		}
		normalizedHash := strings.ToLower(tokenHash)
		if _, exists := seenTokenHashes[normalizedHash]; exists {
			return errors.New("device_tokens contains duplicate normalized SHA-256 hashes")
		}
		seenTokenHashes[normalizedHash] = struct{}{}
		if _, exists := c.Profiles[profileID]; !exists {
			return fmt.Errorf("device token references unknown profile %q", profileID)
		}
	}
	if len(c.BlocklistFiles)+len(c.AllowlistFiles) > 64 {
		return errors.New("no more than 64 rule files may be configured")
	}
	for _, listPath := range append(append([]string(nil), c.BlocklistFiles...), c.AllowlistFiles...) {
		if strings.TrimSpace(listPath) == "" {
			return errors.New("blocklist and allowlist file paths cannot be empty")
		}
	}
	if err := validateDomains(c.BlockedDomains); err != nil {
		return fmt.Errorf("blocked_domains: %w", err)
	}
	if err := validateDomains(c.AllowedDomains); err != nil {
		return fmt.Errorf("allowed_domains: %w", err)
	}
	return nil
}

func validateAddress(address string, allowEmptyHost bool) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return errors.New("must be a host:port address")
	}
	if host == "" && !allowEmptyHost {
		return errors.New("host is required")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	return nil
}

func validateDomains(domains []string) error {
	for _, domain := range domains {
		name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
		if name == "" || len(name) > 253 {
			return fmt.Errorf("invalid domain %q", domain)
		}
		for _, label := range strings.Split(name, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return fmt.Errorf("invalid domain %q", domain)
			}
			for _, ch := range label {
				if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
					return fmt.Errorf("invalid domain %q: use ASCII letters, digits, and hyphens", domain)
				}
			}
		}
	}
	return nil
}

func validateCategoryRefs(selected []string, categories map[string][]string) error {
	for _, category := range selected {
		if _, exists := categories[category]; !exists {
			return fmt.Errorf("unknown category %q", category)
		}
	}
	return nil
}

func validateListenerConflicts(c Config) error {
	listeners := []struct {
		name    string
		address string
	}{
		{name: "listen", address: c.Listen},
		{name: "health_listen", address: c.HealthListen},
		{name: "doh_listen", address: c.DoHListen},
		{name: "dot_listen", address: c.DoTListen},
	}
	for i := 0; i < len(listeners); i++ {
		if strings.TrimSpace(listeners[i].address) == "" {
			continue
		}
		hostA, portA, _ := net.SplitHostPort(listeners[i].address)
		for j := i + 1; j < len(listeners); j++ {
			if strings.TrimSpace(listeners[j].address) == "" {
				continue
			}
			hostB, portB, _ := net.SplitHostPort(listeners[j].address)
			if portA == portB && listenerHostsOverlap(hostA, hostB) {
				return fmt.Errorf("%s and %s cannot share the same TCP port and address", listeners[i].name, listeners[j].name)
			}
		}
	}
	return nil
}

func listenerHostsOverlap(hostA, hostB string) bool {
	if hostA == hostB || hostA == "" || hostB == "" ||
		hostA == "0.0.0.0" || hostB == "0.0.0.0" ||
		hostA == "::" || hostB == "::" {
		return true
	}
	ipA := net.ParseIP(hostA)
	ipB := net.ParseIP(hostB)
	return ipA != nil && ipB != nil && ipA.Equal(ipB)
}

func validateUpstream(upstream, network string) error {
	if network != "https" {
		return validateAddress(upstream, false)
	}
	parsed, err := url.Parse(strings.TrimSpace(upstream))
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") ||
		parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" || parsed.Opaque != "" {
		return errors.New("must be a valid HTTPS DNS endpoint URL")
	}
	if port := parsed.Port(); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return errors.New("HTTPS upstream port must be between 1 and 65535")
		}
	}
	return nil
}
