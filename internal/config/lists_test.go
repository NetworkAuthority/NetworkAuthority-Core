package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLoadParsesHostsAndAdblockRuleFiles(t *testing.T) {
	dir := t.TempDir()
	blocklist := filepath.Join(dir, "blocklist.txt")
	allowlist := filepath.Join(dir, "allowlist.txt")
	configPath := filepath.Join(dir, "config.json")

	blockedRules := "# hosts and adblock rules\n0.0.0.0 ads.example tracker.example\n127.0.0.1 local.example\n||popup.example^\n@@||exception.example^\n"
	allowedRules := "! trusted domains\ntrusted.example\n||school.example^\n"
	if err := os.WriteFile(blocklist, []byte(blockedRules), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(allowlist, []byte(allowedRules), 0600); err != nil {
		t.Fatal(err)
	}
	configJSON := `{"blocklist_files":["blocklist.txt"],"allowlist_files":["allowlist.txt"]}`
	if err := os.WriteFile(configPath, []byte(configJSON), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	wantBlocked := []string{"ads.example", "tracker.example", "local.example", "popup.example"}
	wantAllowed := []string{"exception.example", "trusted.example", "school.example"}
	if !reflect.DeepEqual(cfg.BlockedDomains, wantBlocked) {
		t.Fatalf("blocked domains = %#v, want %#v", cfg.BlockedDomains, wantBlocked)
	}
	if !reflect.DeepEqual(cfg.AllowedDomains, wantAllowed) {
		t.Fatalf("allowed domains = %#v, want %#v", cfg.AllowedDomains, wantAllowed)
	}
}

func TestLoadRejectsOversizedConfigAndMalformedRule(t *testing.T) {
	dir := t.TempDir()
	oversized := filepath.Join(dir, "oversized.json")
	if err := os.WriteFile(oversized, make([]byte, (4<<20)+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(oversized); err == nil {
		t.Fatal("oversized configuration should be rejected")
	}

	rules := filepath.Join(dir, "bad-rules.txt")
	if err := os.WriteFile(rules, []byte("bad_domain.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(configPath, []byte(`{"blocklist_files":["bad-rules.txt"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(configPath); err == nil {
		t.Fatal("malformed rule file should be rejected")
	}
}

func TestReadDomainListReturnsAllowlistDomains(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allowlist.txt")
	if err := os.WriteFile(path, []byte("trusted.example\n||school.example^\n"), 0600); err != nil {
		t.Fatal(err)
	}
	blocked, allowed, err := readDomainList(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocked) != 0 {
		t.Fatalf("allowlist parser returned blocked domains: %#v", blocked)
	}
	want := []string{"trusted.example", "school.example"}
	if !reflect.DeepEqual(allowed, want) {
		t.Fatalf("allowlist parser returned %#v, want %#v", allowed, want)
	}
}

func FuzzParseRuleLine(f *testing.F) {
	for _, seed := range []string{
		"example.com",
		"||example.com^",
		"@@||exception.example^",
		"0.0.0.0 ads.example tracker.example",
		"127.0.0.1 localhost",
		"||*.sub.example^",
		"",
		"||",
		"@@",
		"http://not-a-domain/",
		"bad_domain.example",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, line string) {
		domains, supported, err := parseRuleLine(line)
		if err != nil || !supported {
			return
		}
		for _, domain := range domains {
			_ = validateDomains([]string{domain})
		}
	})
}
