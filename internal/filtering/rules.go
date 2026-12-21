package filtering

import "strings"

// Rules applies exact-domain and subdomain matching. Allow rules take precedence
// over block rules so a specific exception can safely override a broader list.
type Rules struct {
	blocked map[string]struct{}
	allowed map[string]struct{}
}

func New(blocked, allowed []string) Rules {
	return Rules{
		blocked: normalize(blocked),
		allowed: normalize(allowed),
	}
}

func (r Rules) IsBlocked(domain string) bool {
	name := canonical(domain)
	if name == "" || matches(r.allowed, name) {
		return false
	}
	return matches(r.blocked, name)
}

func normalize(domains []string) map[string]struct{} {
	result := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		if name := canonical(domain); name != "" {
			result[name] = struct{}{}
		}
	}
	return result
}

func canonical(domain string) string {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if name == "" || strings.ContainsAny(name, " /\\\t\r\n") {
		return ""
	}
	return name
}

func matches(rules map[string]struct{}, domain string) bool {
	for candidate := domain; candidate != ""; {
		if _, ok := rules[candidate]; ok {
			return true
		}
		index := strings.IndexByte(candidate, '.')
		if index < 0 {
			break
		}
		candidate = candidate[index+1:]
	}
	return false
}
