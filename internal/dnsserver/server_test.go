package dnsserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NetworkAuthority/NetworkAuthority-Core/internal/config"
	"github.com/miekg/dns"
)

func TestBlockedDomainReturnsNXDOMAIN(t *testing.T) {
	cfg := config.Defaults()
	cfg.BlockedDomains = []string{"ads.example"}
	handler := NewHandler(cfg, log.New(discardWriter{}, "", 0))

	request := new(dns.Msg)
	request.SetQuestion("banner.ads.example.", dns.TypeA)
	recorder := &recordingWriter{}
	handler.ServeDNS(recorder, request)

	if recorder.message == nil {
		t.Fatal("expected a DNS response")
	}
	if recorder.message.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %d, want NXDOMAIN", recorder.message.Rcode)
	}
}

func TestAllowedDomainIsForwarded(t *testing.T) {
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &dns.Server{
		PacketConn: packetConn,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			response := new(dns.Msg)
			response.SetReply(req)
			response.Answer = append(response.Answer, &dns.A{
				Hdr: dns.RR_Header{
					Name: req.Question[0].Name, Rrtype: dns.TypeA,
					Class: dns.ClassINET, Ttl: 30,
				},
				A: net.ParseIP("192.0.2.10").To4(),
			})
			_ = w.WriteMsg(response)
		}),
	}
	go func() { _ = upstream.ActivateAndServe() }()
	t.Cleanup(func() { _ = upstream.Shutdown() })

	cfg := config.Defaults()
	cfg.Upstream = packetConn.LocalAddr().String()
	cfg.TimeoutSeconds = 2
	handler := NewHandler(cfg, log.New(discardWriter{}, "", 0))

	request := new(dns.Msg)
	request.SetQuestion("allowed.example.", dns.TypeA)
	recorder := &recordingWriter{}
	handler.ServeDNS(recorder, request)

	if recorder.message == nil || recorder.message.Rcode != dns.RcodeSuccess || len(recorder.message.Answer) != 1 {
		t.Fatalf("expected forwarded A response, got %#v", recorder.message)
	}
}

type recordingWriter struct {
	dns.ResponseWriter
	message *dns.Msg
	remote  net.Addr
}

func (w *recordingWriter) RemoteAddr() net.Addr { return w.remote }

type testAddr string

func (a testAddr) Network() string { return "udp" }
func (a testAddr) String() string  { return string(a) }

func (w *recordingWriter) WriteMsg(msg *dns.Msg) error {
	w.message = msg
	return nil
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

func TestProfileRulesApplyToClientIP(t *testing.T) {
	cfg := config.Defaults()
	cfg.Profiles = map[string]config.Profile{
		"family": {BlockedDomains: []string{"social.example"}},
	}
	cfg.ClientProfiles = map[string]string{"192.0.2.55": "family"}
	handler := NewHandler(cfg, log.New(discardWriter{}, "", 0))
	request := new(dns.Msg)
	request.SetQuestion("chat.social.example.", dns.TypeA)
	recorder := &recordingWriter{remote: testAddr("192.0.2.55:53000")}
	handler.ServeDNS(recorder, request)
	if recorder.message == nil || recorder.message.Rcode != dns.RcodeNameError {
		t.Fatalf("expected profile block, got %#v", recorder.message)
	}
	if handler.Statistics().Blocked != 1 {
		t.Fatal("expected blocked metric to increment")
	}
}

func TestUpstreamFailoverAndCache(t *testing.T) {
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	upstream := &dns.Server{
		PacketConn: packetConn,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			requests.Add(1)
			response := new(dns.Msg)
			response.SetReply(req)
			response.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.0.2.42").To4(),
			}}
			_ = w.WriteMsg(response)
		}),
	}
	go func() { _ = upstream.ActivateAndServe() }()
	t.Cleanup(func() { _ = upstream.Shutdown() })

	cfg := config.Defaults()
	cfg.Upstreams = []string{"127.0.0.1:1", packetConn.LocalAddr().String()}
	cfg.TimeoutSeconds = 2
	handler := NewHandler(cfg, log.New(discardWriter{}, "", 0))
	for i := 0; i < 2; i++ {
		request := new(dns.Msg)
		request.SetQuestion("cached.example.", dns.TypeA)
		recorder := &recordingWriter{}
		handler.ServeDNS(recorder, request)
		if recorder.message == nil || len(recorder.message.Answer) != 1 {
			t.Fatalf("expected successful upstream response, got %#v", recorder.message)
		}
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("upstream request count = %d, want 1", got)
	}
	if got := handler.Statistics().CacheHits; got != 1 {
		t.Fatalf("cache hits = %d, want 1", got)
	}
}

func TestMalformedQuestionReturnsFormatError(t *testing.T) {
	handler := NewHandler(config.Defaults(), log.New(discardWriter{}, "", 0))
	request := new(dns.Msg)
	request.SetQuestion("one.example.", dns.TypeA)
	request.Question = append(request.Question, dns.Question{Name: "two.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
	recorder := &recordingWriter{}
	handler.ServeDNS(recorder, request)
	if recorder.message == nil || recorder.message.Rcode != dns.RcodeFormatError {
		t.Fatalf("expected FORMERR, got %#v", recorder.message)
	}
}

func TestCategoryRulesApplyToProfiles(t *testing.T) {
	cfg := config.Defaults()
	cfg.Categories = map[string][]string{
		"social": {"social.example"},
		"games":  {"games.example"},
	}
	cfg.Profiles = map[string]config.Profile{
		"family": {
			BlockedCategories: []string{"social"},
			AllowedCategories: []string{"games"},
		},
	}
	cfg.ClientProfiles = map[string]string{"192.0.2.77": "family"}
	handler := NewHandler(cfg, log.New(discardWriter{}, "", 0))

	blocked := new(dns.Msg)
	blocked.SetQuestion("chat.social.example.", dns.TypeA)
	blockedWriter := &recordingWriter{remote: testAddr("192.0.2.77:53000")}
	handler.ServeDNS(blockedWriter, blocked)
	if blockedWriter.message == nil || blockedWriter.message.Rcode != dns.RcodeNameError {
		t.Fatalf("expected category block, got %#v", blockedWriter.message)
	}

	if rulesForClient(handler.runtime.Load(), testAddr("192.0.2.77:53000"), "").IsBlocked("games.example.") {
		t.Fatal("allowed category should not be blocked")
	}
}

func TestUpdateConfigChangesPolicyAndRejectsInvalidConfig(t *testing.T) {
	handler := NewHandler(config.Defaults(), log.New(discardWriter{}, "", 0))
	next := config.Defaults()
	next.BlockedDomains = []string{"newly-blocked.example"}
	if err := handler.UpdateConfig(next); err != nil {
		t.Fatalf("valid update failed: %v", err)
	}
	request := new(dns.Msg)
	request.SetQuestion("newly-blocked.example.", dns.TypeA)
	recorder := &recordingWriter{}
	handler.ServeDNS(recorder, request)
	if recorder.message == nil || recorder.message.Rcode != dns.RcodeNameError {
		t.Fatalf("updated policy was not applied: %#v", recorder.message)
	}

	invalid := next
	invalid.TimeoutSeconds = 0
	if err := handler.UpdateConfig(invalid); err == nil {
		t.Fatal("invalid configuration update should be rejected")
	}
	request = new(dns.Msg)
	request.SetQuestion("newly-blocked.example.", dns.TypeA)
	recorder = &recordingWriter{}
	handler.ServeDNS(recorder, request)
	if recorder.message == nil || recorder.message.Rcode != dns.RcodeNameError {
		t.Fatal("rejected update must leave the previous policy active")
	}
}

func TestReloadEndpointRequiresLoopbackPost(t *testing.T) {
	calls := 0
	handler := NewHealthHandler(NewHandler(config.Defaults(), nil), func() error {
		calls++
		return nil
	})

	getRequest := httptest.NewRequest(http.MethodGet, "/admin/reload", nil)
	getRequest.RemoteAddr = "127.0.0.1:12345"
	getResponse := httptest.NewRecorder()
	handler.ServeHTTP(getResponse, getRequest)
	if getResponse.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", getResponse.Code)
	}

	remoteRequest := httptest.NewRequest(http.MethodPost, "/admin/reload", nil)
	remoteRequest.RemoteAddr = "198.51.100.25:12345"
	remoteResponse := httptest.NewRecorder()
	handler.ServeHTTP(remoteResponse, remoteRequest)
	if remoteResponse.Code != http.StatusForbidden {
		t.Fatalf("remote status = %d, want 403", remoteResponse.Code)
	}

	postRequest := httptest.NewRequest(http.MethodPost, "/admin/reload", nil)
	postRequest.RemoteAddr = "127.0.0.1:12345"
	postResponse := httptest.NewRecorder()
	handler.ServeHTTP(postResponse, postRequest)
	if postResponse.Code != http.StatusOK || calls != 1 {
		t.Fatalf("loopback POST status = %d, reload calls = %d", postResponse.Code, calls)
	}
}

func TestDNSRateLimitRejectsExcessRequests(t *testing.T) {
	cfg := config.Defaults()
	cfg.RateLimitPerSecond = 1
	cfg.RateLimitBurst = 1
	cfg.BlockedDomains = []string{"blocked.example"}
	handler := NewHandler(cfg, log.New(discardWriter{}, "", 0))
	for i := 0; i < 2; i++ {
		request := new(dns.Msg)
		request.SetQuestion("blocked.example.", dns.TypeA)
		recorder := &recordingWriter{remote: testAddr("192.0.2.99:53000")}
		handler.ServeDNS(recorder, request)
		if recorder.message == nil {
			t.Fatal("expected a DNS response")
		}
		if i == 0 && recorder.message.Rcode != dns.RcodeNameError {
			t.Fatalf("first request rcode = %d, want NXDOMAIN", recorder.message.Rcode)
		}
		if i == 1 && recorder.message.Rcode != dns.RcodeRefused {
			t.Fatalf("second request rcode = %d, want REFUSED", recorder.message.Rcode)
		}
	}
	if got := handler.Statistics().RateLimited; got != 1 {
		t.Fatalf("rate limited = %d, want 1", got)
	}
}

func TestCIDRProfilesUseLongestPrefix(t *testing.T) {
	cfg := config.Defaults()
	cfg.Profiles = map[string]config.Profile{
		"family": {BlockedDomains: []string{"family.example"}},
		"school": {BlockedDomains: []string{"school.example"}},
	}
	cfg.ClientProfiles = map[string]string{
		"192.0.2.0/24":  "family",
		"192.0.2.64/26": "school",
	}
	handler := NewHandler(cfg, log.New(discardWriter{}, "", 0))
	state := handler.runtime.Load()

	if !rulesForClient(state, testAddr("192.0.2.70:53000"), "").IsBlocked("school.example.") {
		t.Fatal("more-specific /26 profile should win")
	}
	if rulesForClient(state, testAddr("192.0.2.70:53000"), "").IsBlocked("family.example.") {
		t.Fatal("less-specific /24 profile should not win for a /26 client")
	}
	if !rulesForClient(state, testAddr("192.0.2.10:53000"), "").IsBlocked("family.example.") {
		t.Fatal("client outside /26 should use /24 profile")
	}

	cfg.ClientProfiles["192.0.2.70"] = "family"
	handler = NewHandler(cfg, log.New(discardWriter{}, "", 0))
	state = handler.runtime.Load()
	exact := rulesForClient(state, testAddr("192.0.2.70:53000"), "")
	if !exact.IsBlocked("family.example.") || exact.IsBlocked("school.example.") {
		t.Fatal("exact IP mapping should take precedence over CIDR mappings")
	}
}

func TestDoHUpstreamExchangeUsesVerifiedHTTPSAndDNSWireFormat(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.Header.Get("Content-Type") != "application/dns-message" ||
			r.Header.Get("Accept") != "application/dns-message" {
			t.Errorf("missing DNS message content headers: %#v", r.Header)
		}
		packet, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		query := new(dns.Msg)
		if err := query.Unpack(packet); err != nil {
			t.Errorf("unpack request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		answer := new(dns.Msg)
		answer.SetReply(query)
		answer.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.80").To4(),
		}}
		wire, err := answer.Pack()
		if err != nil {
			t.Errorf("pack response: %v", err)
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	defer server.Close()

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, RootCAs: roots,
		}},
	}
	query := new(dns.Msg)
	query.SetQuestion("doh-upstream.example.", dns.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	answer, err := exchangeDoHUpstream(ctx, query, server.URL, client)
	if err != nil {
		t.Fatalf("DoH upstream exchange failed: %v", err)
	}
	if !answer.Response || answer.Id != query.Id || len(answer.Answer) != 1 {
		t.Fatalf("unexpected DoH upstream answer: %#v", answer)
	}
}

func TestDoHUpstreamRejectsWrongResponseContentType(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("not DNS"))
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12, RootCAs: roots,
		}},
	}
	query := new(dns.Msg)
	query.SetQuestion("doh-upstream.example.", dns.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := exchangeDoHUpstream(ctx, query, server.URL, client); err == nil {
		t.Fatal("wrong DoH content type should be rejected")
	}
}
