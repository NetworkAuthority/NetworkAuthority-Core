package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxRuleFileSize = 16 << 20
	maxRuleEntries  = 1000000
)

func loadRuleFiles(cfg *Config, baseDir string) error {
	for _, path := range cfg.BlocklistFiles {
		blocked, allowed, err := readDomainList(resolvePath(baseDir, path), true)
		if err != nil {
			return fmt.Errorf("load blocklist %q: %w", path, err)
		}
		cfg.BlockedDomains = appendUnique(cfg.BlockedDomains, blocked...)
		cfg.AllowedDomains = appendUnique(cfg.AllowedDomains, allowed...)
		if len(cfg.BlockedDomains)+len(cfg.AllowedDomains) > maxRuleEntries {
			return errors.New("combined rule files exceed the total domain entry limit")
		}
	}
	for _, path := range cfg.AllowlistFiles {
		_, allowed, err := readDomainList(resolvePath(baseDir, path), false)
		if err != nil {
			return fmt.Errorf("load allowlist %q: %w", path, err)
		}
		cfg.AllowedDomains = appendUnique(cfg.AllowedDomains, allowed...)
		if len(cfg.BlockedDomains)+len(cfg.AllowedDomains) > maxRuleEntries {
			return errors.New("combined rule files exceed the total domain entry limit")
		}
	}
	return nil
}

func resolvePath(baseDir, path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(baseDir, path)
}

func readDomainList(path string, exceptionsToAllow bool) ([]string, []string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, maxRuleFileSize+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) > maxRuleFileSize {
		return nil, nil, fmt.Errorf("rule file exceeds %d bytes", maxRuleFileSize)
	}

	var blocked, allowed []string
	blockedSeen := make(map[string]struct{})
	allowedSeen := make(map[string]struct{})
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 4096), 64*1024)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") ||
			strings.HasPrefix(line, "!") || strings.HasPrefix(line, ";") ||
			strings.HasPrefix(line, "//") {
			continue
		}

		isException := strings.HasPrefix(line, "@@")
		if isException {
			line = strings.TrimSpace(strings.TrimPrefix(line, "@@"))
		}
		domains, supported, err := parseRuleLine(line)
		if err != nil {
			return nil, nil, fmt.Errorf("line %d: %w", lineNumber, err)
		}
		if !supported {
			continue
		}
		for _, domain := range domains {
			if err := validateDomains([]string{domain}); err != nil {
				return nil, nil, fmt.Errorf("line %d: %w", lineNumber, err)
			}
			if exceptionsToAllow && !isException {
				blocked = addUnique(blocked, blockedSeen, domain)
			} else {
				allowed = addUnique(allowed, allowedSeen, domain)
			}
			if len(blocked)+len(allowed) > maxRuleEntries {
				return nil, nil, errors.New("rule file contains too many domain entries")
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}
	return blocked, allowed, nil
}

func parseRuleLine(line string) ([]string, bool, error) {
	if strings.HasPrefix(line, "||") {
		rule := strings.TrimPrefix(line, "||")
		if index := strings.IndexAny(rule, "^$/"); index >= 0 {
			rule = rule[:index]
		}
		rule = strings.TrimPrefix(rule, "*.")
		if strings.ContainsAny(rule, "*|") {
			return nil, false, nil
		}
		return []string{normalizeDomain(rule)}, true, nil
	}

	fields := strings.Fields(line)
	if len(fields) == 0 {
		return nil, false, nil
	}
	if net.ParseIP(fields[0]) != nil {
		var domains []string
		for _, field := range fields[1:] {
			if strings.HasPrefix(field, "#") || strings.HasPrefix(field, "!") {
				break
			}
			domains = append(domains, normalizeDomain(field))
		}
		return domains, true, nil
	}

	domain := normalizeDomain(fields[0])
	if strings.ContainsAny(domain, "*|^$/") {
		return nil, false, nil
	}
	return []string{domain}, true, nil
}

func normalizeDomain(domain string) string {
	domain = strings.TrimSpace(strings.ToLower(domain))
	domain = strings.TrimPrefix(domain, "*.")
	return strings.TrimSuffix(domain, ".")
}

func appendUnique(destination []string, values ...string) []string {
	seen := make(map[string]struct{}, len(destination)+len(values))
	for _, value := range destination {
		seen[value] = struct{}{}
	}
	for _, value := range values {
		if _, exists := seen[value]; exists {
			continue
		}
		destination = append(destination, value)
		seen[value] = struct{}{}
	}
	return destination
}

func addUnique(destination []string, seen map[string]struct{}, value string) []string {
	if _, exists := seen[value]; exists {
		return destination
	}
	seen[value] = struct{}{}
	return append(destination, value)
}
