package dnsserver

import (
	"context"
	"log"
	"net/http"
	"time"

	"github.com/NetworkAuthority/NetworkAuthority-Core/internal/config"
	"github.com/NetworkAuthority/NetworkAuthority-Core/internal/filtering"
	"github.com/miekg/dns"
)

type Handler struct {
	upstream string
	network  string
	timeout  time.Duration
	rules    filtering.Rules
	logger   *log.Logger
}

func NewHandler(cfg config.Config, logger *log.Logger) *Handler {
	if logger == nil {
		logger = log.Default()
	}
	return &Handler{
		upstream: cfg.Upstream,
		network:  cfg.UpstreamNetwork,
		timeout:  time.Duration(cfg.TimeoutSeconds) * time.Second,
		rules:    filtering.New(cfg.BlockedDomains, cfg.AllowedDomains),
		logger:   logger,
	}
}

func (h *Handler) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	if len(req.Question) == 0 {
		writeError(w, req, dns.RcodeFormatError)
		return
	}

	for _, question := range req.Question {
		if h.rules.IsBlocked(question.Name) {
			response := new(dns.Msg)
			response.SetRcode(req, dns.RcodeNameError)
			response.Authoritative = true
			if err := w.WriteMsg(response); err != nil {
				h.logger.Printf("write blocked response: %v", err)
			}
			return
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), h.timeout)
	defer cancel()

	client := &dns.Client{Net: h.network, Timeout: h.timeout}
	response, _, err := client.ExchangeContext(ctx, req, h.upstream)
	if err != nil {
		h.logger.Printf("upstream query failed for %q: %v", req.Question[0].Name, err)
		writeError(w, req, dns.RcodeServerFailure)
		return
	}
	if err := w.WriteMsg(response); err != nil {
		h.logger.Printf("write upstream response: %v", err)
	}
}

func writeError(w dns.ResponseWriter, req *dns.Msg, code int) {
	response := new(dns.Msg)
	response.SetRcode(req, code)
	_ = w.WriteMsg(response)
}

func NewHealthHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{\"status\":\"ok\",\"service\":\"networkauthority-core\"}\n"))
	})
	return mux
}
