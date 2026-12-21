package dnsserver

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/NetworkAuthority/NetworkAuthority-Core/internal/cache"
	"github.com/NetworkAuthority/NetworkAuthority-Core/internal/config"
	"github.com/NetworkAuthority/NetworkAuthority-Core/internal/filtering"
	"github.com/miekg/dns"
)

type Handler struct {
	upstreams      []string
	network        string
	timeout        time.Duration
	rules          filtering.Rules
	profileRules   map[string]filtering.Rules
	clientProfiles map[string]string
	deviceTokens   map[string]string
	cache          *cache.Cache
	logger         *log.Logger
	semaphore      chan struct{}
	nextUpstream   atomic.Uint64
	queries        atomic.Uint64
	blocked        atomic.Uint64
	cacheHits      atomic.Uint64
	upstreamErrors atomic.Uint64
}

type Statistics struct {
	Queries        uint64 `json:"queries"`
	Blocked        uint64 `json:"blocked"`
	CacheHits      uint64 `json:"cache_hits"`
	UpstreamErrors uint64 `json:"upstream_errors"`
}

func NewHandler(cfg config.Config, logger *log.Logger) *Handler {
	if logger == nil {
		logger = log.Default()
	}
	maxConcurrent := cfg.MaxConcurrentQueries
	if maxConcurrent < 1 {
		maxConcurrent = 1024
	}
	globalBlocked := append(append([]string(nil), cfg.BlockedDomains...), categoryDomains(cfg.BlockedCategories, cfg.Categories)...)
	globalAllowed := append(append([]string(nil), cfg.AllowedDomains...), categoryDomains(cfg.AllowedCategories, cfg.Categories)...)
	handler := &Handler{
		upstreams:      cfg.EffectiveUpstreams(),
		network:        cfg.UpstreamNetwork,
		timeout:        time.Duration(cfg.TimeoutSeconds) * time.Second,
		rules:          filtering.New(globalBlocked, globalAllowed),
		profileRules:   make(map[string]filtering.Rules, len(cfg.Profiles)),
		clientProfiles: make(map[string]string, len(cfg.ClientProfiles)),
		deviceTokens:   make(map[string]string, len(cfg.DeviceTokens)),
		logger:         logger,
		semaphore:      make(chan struct{}, maxConcurrent),
	}
	for id, profile := range cfg.Profiles {
		blocked := append(append([]string(nil), globalBlocked...), profile.BlockedDomains...)
		blocked = append(blocked, categoryDomains(profile.BlockedCategories, cfg.Categories)...)
		allowed := append(append([]string(nil), globalAllowed...), profile.AllowedDomains...)
		allowed = append(allowed, categoryDomains(profile.AllowedCategories, cfg.Categories)...)
		handler.profileRules[id] = filtering.New(blocked, allowed)
	}
	for client, profile := range cfg.ClientProfiles {
		ip := net.ParseIP(client)
		if ip != nil {
			handler.clientProfiles[ip.String()] = profile
		}
	}
	for tokenHash, profile := range cfg.DeviceTokens {
		handler.deviceTokens[strings.ToLower(tokenHash)] = profile
	}
	if cfg.CacheEnabled {
		handler.cache = cache.New(cfg.CacheMaxEntries)
	}
	return handler
}

func (h *Handler) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	h.serveDNS(w, req, "")
}

func (h *Handler) serveDNS(w dns.ResponseWriter, req *dns.Msg, profileID string) {
	h.queries.Add(1)
	select {
	case h.semaphore <- struct{}{}:
		defer func() { <-h.semaphore }()
	default:
		if req != nil {
			writeError(w, req, dns.RcodeServerFailure)
		}
		return
	}
	if req == nil || req.Opcode != dns.OpcodeQuery || len(req.Question) != 1 {
		if req != nil {
			writeError(w, req, dns.RcodeFormatError)
		}
		return
	}
	question := req.Question[0]
	if !dns.IsFqdn(question.Name) || len(question.Name) > 255 {
		writeError(w, req, dns.RcodeFormatError)
		return
	}

	rules := h.rulesForClient(w.RemoteAddr(), profileID)
	if rules.IsBlocked(question.Name) {
		h.blocked.Add(1)
		response := new(dns.Msg)
		response.SetRcode(req, dns.RcodeNameError)
		response.Authoritative = true
		if err := w.WriteMsg(response); err != nil {
			h.logger.Printf("write blocked response: %v", err)
		}
		return
	}

	if h.cache != nil {
		if response, ok := h.cache.Get(req); ok {
			h.cacheHits.Add(1)
			if err := w.WriteMsg(response); err != nil {
				h.logger.Printf("write cached response: %v", err)
			}
			return
		}
	}

	var response *dns.Msg
	var lastErr error
	attemptTimeout := h.timeout / time.Duration(len(h.upstreams))
	if attemptTimeout < 100*time.Millisecond {
		attemptTimeout = 100 * time.Millisecond
	}
	start := int(h.nextUpstream.Add(1)-1) % len(h.upstreams)
	for offset := 0; offset < len(h.upstreams); offset++ {
		upstream := h.upstreams[(start+offset)%len(h.upstreams)]
		client := &dns.Client{Net: h.network, Timeout: attemptTimeout}
		if h.network == "tcp-tls" {
			host, _, _ := net.SplitHostPort(upstream)
			client.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
		}
		attemptCtx, cancel := context.WithTimeout(context.Background(), attemptTimeout)
		answer, _, err := client.ExchangeContext(attemptCtx, req, upstream)
		cancel()
		if err == nil && answer != nil {
			if !answer.Response || answer.Id != req.Id || len(answer.Question) != 1 ||
				!strings.EqualFold(answer.Question[0].Name, question.Name) ||
				answer.Question[0].Qtype != question.Qtype ||
				answer.Question[0].Qclass != question.Qclass {
				err = errors.New("upstream returned a mismatched DNS response")
			} else {
				response = answer
				break
			}
		}
		if err == nil {
			err = errors.New("upstream returned an empty response")
		}
		lastErr = err
	}
	if response == nil {
		h.upstreamErrors.Add(1)
		h.logger.Printf("all upstreams failed for %q: %v", question.Name, lastErr)
		writeError(w, req, dns.RcodeServerFailure)
		return
	}
	if h.cache != nil {
		h.cache.Set(req, response)
	}
	if err := w.WriteMsg(response); err != nil {
		h.logger.Printf("write upstream response: %v", err)
	}
}

func (h *Handler) rulesForClient(remote net.Addr, profileID string) filtering.Rules {
	if profileID != "" {
		if rules, exists := h.profileRules[profileID]; exists {
			return rules
		}
	}
	if remote == nil {
		return h.rules
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		host = remote.String()
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return h.rules
	}
	clientProfileID := h.clientProfiles[ip.String()]
	if clientProfileID == "" {
		return h.rules
	}
	if rules, exists := h.profileRules[clientProfileID]; exists {
		return rules
	}
	return h.rules
}

func (h *Handler) Statistics() Statistics {
	return Statistics{
		Queries: h.queries.Load(), Blocked: h.blocked.Load(),
		CacheHits: h.cacheHits.Load(), UpstreamErrors: h.upstreamErrors.Load(),
	}
}

func writeError(w dns.ResponseWriter, req *dns.Msg, code int) {
	response := new(dns.Msg)
	response.SetRcode(req, code)
	_ = w.WriteMsg(response)
}

func NewHealthHandler(handler *Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status": "ok", "service": "networkauthority-core",
		})
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		stats := handler.Statistics()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(stats)
	})
	return mux
}

func categoryDomains(selected []string, categories map[string][]string) []string {
	var domains []string
	for _, category := range selected {
		domains = append(domains, categories[category]...)
	}
	return domains
}

func (h *Handler) resolveDoHAuthorization(header string) (string, bool) {
	if strings.TrimSpace(header) == "" {
		return "", true
	}
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	digest := sha256.Sum256([]byte(parts[1]))
	profileID, exists := h.deviceTokens[hex.EncodeToString(digest[:])]
	return profileID, exists
}
