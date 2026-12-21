package dnsserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/NetworkAuthority/NetworkAuthority-Core/internal/cache"
	"github.com/NetworkAuthority/NetworkAuthority-Core/internal/config"
	"github.com/NetworkAuthority/NetworkAuthority-Core/internal/filtering"
	"github.com/NetworkAuthority/NetworkAuthority-Core/internal/ratelimit"
	"github.com/miekg/dns"
)

type clientNetworkProfile struct {
	network    *net.IPNet
	profileID  string
	prefixBits int
}

type runtimeConfig struct {
	upstreams      []string
	network        string
	timeout        time.Duration
	rules          filtering.Rules
	profileRules   map[string]filtering.Rules
	clientProfiles map[string]string
	clientNetworks []clientNetworkProfile
	deviceTokens   map[string]string
	cache          *cache.Cache
	semaphore      chan struct{}
	limiter        *ratelimit.Limiter
	httpsClient    *http.Client
}

type Handler struct {
	runtime        atomic.Pointer[runtimeConfig]
	logger         *log.Logger
	nextUpstream   atomic.Uint64
	queries        atomic.Uint64
	blocked        atomic.Uint64
	cacheHits      atomic.Uint64
	upstreamErrors atomic.Uint64
	rateLimited    atomic.Uint64
}

type Statistics struct {
	Queries        uint64 `json:"queries"`
	Blocked        uint64 `json:"blocked"`
	CacheHits      uint64 `json:"cache_hits"`
	UpstreamErrors uint64 `json:"upstream_errors"`
	RateLimited    uint64 `json:"rate_limited"`
}

func NewHandler(cfg config.Config, logger *log.Logger) *Handler {
	if logger == nil {
		logger = log.Default()
	}
	if err := cfg.Validate(); err != nil {
		cfg = config.Defaults()
	}
	handler := &Handler{logger: logger}
	handler.runtime.Store(buildRuntimeConfig(cfg))
	return handler
}

func (h *Handler) UpdateConfig(cfg config.Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	previous := h.runtime.Swap(buildRuntimeConfig(cfg))
	if previous != nil && previous.httpsClient != nil {
		previous.httpsClient.CloseIdleConnections()
	}
	return nil
}

func buildRuntimeConfig(cfg config.Config) *runtimeConfig {
	maxConcurrent := cfg.MaxConcurrentQueries
	if maxConcurrent < 1 {
		maxConcurrent = 1024
	}
	globalBlocked := append(append([]string(nil), cfg.BlockedDomains...), categoryDomains(cfg.BlockedCategories, cfg.Categories)...)
	globalAllowed := append(append([]string(nil), cfg.AllowedDomains...), categoryDomains(cfg.AllowedCategories, cfg.Categories)...)
	state := &runtimeConfig{
		upstreams:      cfg.EffectiveUpstreams(),
		network:        cfg.UpstreamNetwork,
		timeout:        time.Duration(cfg.TimeoutSeconds) * time.Second,
		rules:          filtering.New(globalBlocked, globalAllowed),
		profileRules:   make(map[string]filtering.Rules, len(cfg.Profiles)),
		clientProfiles: make(map[string]string, len(cfg.ClientProfiles)),
		clientNetworks: make([]clientNetworkProfile, 0, len(cfg.ClientProfiles)),
		deviceTokens:   make(map[string]string, len(cfg.DeviceTokens)),
		semaphore:      make(chan struct{}, maxConcurrent),
		limiter:        ratelimit.New(cfg.RateLimitPerSecond, cfg.RateLimitBurst, cfg.RateLimitMaxClients),
		httpsClient:    newDoHUpstreamClient(),
	}
	for id, profile := range cfg.Profiles {
		blocked := append(append([]string(nil), globalBlocked...), profile.BlockedDomains...)
		blocked = append(blocked, categoryDomains(profile.BlockedCategories, cfg.Categories)...)
		allowed := append(append([]string(nil), globalAllowed...), profile.AllowedDomains...)
		allowed = append(allowed, categoryDomains(profile.AllowedCategories, cfg.Categories)...)
		state.profileRules[id] = filtering.New(blocked, allowed)
	}
	for client, profile := range cfg.ClientProfiles {
		if ip := net.ParseIP(client); ip != nil {
			state.clientProfiles[ip.String()] = profile
			continue
		}
		_, network, err := net.ParseCIDR(client)
		if err == nil {
			ones, _ := network.Mask.Size()
			state.clientNetworks = append(state.clientNetworks, clientNetworkProfile{
				network: network, profileID: profile, prefixBits: ones,
			})
		}
	}
	sort.Slice(state.clientNetworks, func(i, j int) bool {
		return state.clientNetworks[i].prefixBits > state.clientNetworks[j].prefixBits
	})
	for tokenHash, profile := range cfg.DeviceTokens {
		state.deviceTokens[strings.ToLower(tokenHash)] = profile
	}
	if cfg.CacheEnabled {
		state.cache = cache.New(cfg.CacheMaxEntries)
	}
	return state
}

func (h *Handler) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	h.serveDNS(w, req, "", "")
}

func (h *Handler) serveDNS(w dns.ResponseWriter, req *dns.Msg, profileID, identityKey string) {
	h.queries.Add(1)
	if req == nil {
		return
	}
	state := h.runtime.Load()
	if !state.limiter.Allow(rateLimitKey(w.RemoteAddr(), profileID, identityKey)) {
		h.rateLimited.Add(1)
		writeError(w, req, dns.RcodeRefused)
		return
	}
	select {
	case state.semaphore <- struct{}{}:
		defer func() { <-state.semaphore }()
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

	rules := rulesForClient(state, w.RemoteAddr(), profileID)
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

	if state.cache != nil {
		if response, ok := state.cache.Get(req); ok {
			h.cacheHits.Add(1)
			if err := w.WriteMsg(response); err != nil {
				h.logger.Printf("write cached response: %v", err)
			}
			return
		}
	}

	var response *dns.Msg
	var lastErr error
	attemptTimeout := state.timeout / time.Duration(len(state.upstreams))
	if attemptTimeout < 100*time.Millisecond {
		attemptTimeout = 100 * time.Millisecond
	}
	start := int(h.nextUpstream.Add(1)-1) % len(state.upstreams)
	for offset := 0; offset < len(state.upstreams); offset++ {
		upstream := state.upstreams[(start+offset)%len(state.upstreams)]
		attemptCtx, cancel := context.WithTimeout(context.Background(), attemptTimeout)
		answer, err := exchangeUpstream(attemptCtx, req, upstream, state.network, attemptTimeout, state.httpsClient)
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
	if state.cache != nil {
		state.cache.Set(req, response)
	}
	if err := w.WriteMsg(response); err != nil {
		h.logger.Printf("write upstream response: %v", err)
	}
}

func rulesForClient(state *runtimeConfig, remote net.Addr, profileID string) filtering.Rules {
	if profileID != "" {
		if rules, exists := state.profileRules[profileID]; exists {
			return rules
		}
	}
	if remote == nil {
		return state.rules
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		host = remote.String()
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return state.rules
	}
	if clientProfileID := state.clientProfiles[ip.String()]; clientProfileID != "" {
		if rules, exists := state.profileRules[clientProfileID]; exists {
			return rules
		}
	}
	for _, mapping := range state.clientNetworks {
		if mapping.network.Contains(ip) {
			if rules, exists := state.profileRules[mapping.profileID]; exists {
				return rules
			}
		}
	}
	return state.rules
}
func (h *Handler) Statistics() Statistics {
	return Statistics{
		Queries: h.queries.Load(), Blocked: h.blocked.Load(),
		CacheHits: h.cacheHits.Load(), UpstreamErrors: h.upstreamErrors.Load(),
		RateLimited: h.rateLimited.Load(),
	}
}

func writeError(w dns.ResponseWriter, req *dns.Msg, code int) {
	response := new(dns.Msg)
	response.SetRcode(req, code)
	_ = w.WriteMsg(response)
}

func NewHealthHandler(handler *Handler, reloaders ...func() error) http.Handler {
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
	mux.HandleFunc("/admin/reload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !isLoopbackRemote(r.RemoteAddr) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if len(reloaders) == 0 || reloaders[0] == nil {
			http.Error(w, "reload unavailable", http.StatusServiceUnavailable)
			return
		}
		if err := reloaders[0](); err != nil {
			http.Error(w, "configuration reload failed", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "reloaded"})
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

func (h *Handler) resolveDoHAuthorization(header string) (string, string, bool) {
	if strings.TrimSpace(header) == "" {
		return "", "", true
	}
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", "", false
	}
	state := h.runtime.Load()
	digest := sha256.Sum256([]byte(parts[1]))
	profileID, exists := state.deviceTokens[hex.EncodeToString(digest[:])]
	return profileID, "token:" + hex.EncodeToString(digest[:]), exists
}

func isLoopbackRemote(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func rateLimitKey(remote net.Addr, profileID, identityKey string) string {
	if identityKey != "" {
		return identityKey
	}
	if profileID != "" {
		return "profile:" + profileID
	}
	if remote == nil {
		return "unknown"
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		host = remote.String()
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return ip.String()
	}
	return remote.String()
}

func newDoHUpstreamClient() *http.Client {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) >= 3 || len(via) > 0 &&
				(!strings.EqualFold(request.URL.Scheme, "https") ||
					!strings.EqualFold(request.URL.Host, via[0].URL.Host)) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

func exchangeUpstream(
	ctx context.Context,
	request *dns.Msg,
	upstream, network string,
	timeout time.Duration,
	httpsClient *http.Client,
) (*dns.Msg, error) {
	if network == "https" {
		return exchangeDoHUpstream(ctx, request, upstream, httpsClient)
	}
	client := &dns.Client{Net: network, Timeout: timeout}
	if network == "tcp-tls" {
		host, _, err := net.SplitHostPort(upstream)
		if err != nil {
			return nil, err
		}
		client.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	}
	answer, _, err := client.ExchangeContext(ctx, request, upstream)
	return answer, err
}

func exchangeDoHUpstream(ctx context.Context, request *dns.Msg, endpoint string, client *http.Client) (*dns.Msg, error) {
	if client == nil {
		return nil, errors.New("HTTPS upstream client is unavailable")
	}
	packet, err := request.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack DoH upstream query: %w", err)
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(packet))
	if err != nil {
		return nil, fmt.Errorf("create DoH upstream request: %w", err)
	}
	httpRequest.Header.Set("Content-Type", "application/dns-message")
	httpRequest.Header.Set("Accept", "application/dns-message")
	response, err := client.Do(httpRequest)
	if err != nil {
		return nil, fmt.Errorf("send DoH upstream request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH upstream returned HTTP %d", response.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, "application/dns-message") {
		return nil, errors.New("DoH upstream returned an invalid content type")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 65536))
	if err != nil {
		return nil, fmt.Errorf("read DoH upstream response: %w", err)
	}
	if len(body) == 0 || len(body) > 65535 {
		return nil, errors.New("DoH upstream response size is invalid")
	}
	answer := new(dns.Msg)
	if err := answer.Unpack(body); err != nil {
		return nil, fmt.Errorf("unpack DoH upstream response: %w", err)
	}
	return answer, nil
}
