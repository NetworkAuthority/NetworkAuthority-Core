package dnsserver

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/NetworkAuthority/NetworkAuthority-Core/internal/config"
	"github.com/miekg/dns"
)

func TestDoHPostReturnsDNSMessage(t *testing.T) {
	cfg := config.Defaults()
	cfg.BlockedDomains = []string{"ads.example"}
	handler := NewDoHHandler(NewHandler(cfg, nil))
	query := new(dns.Msg)
	query.SetQuestion("banner.ads.example.", dns.TypeA)
	packet, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(packet))
	request.Header.Set("Content-Type", "application/dns-message")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	if got := response.Header().Get("Content-Type"); got != "application/dns-message" {
		t.Fatalf("content type = %q", got)
	}
	message := new(dns.Msg)
	if err := message.Unpack(response.Body.Bytes()); err != nil {
		t.Fatalf("invalid DNS response: %v", err)
	}
	if message.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %d, want NXDOMAIN", message.Rcode)
	}
}

func TestDoHGetAndRequestValidation(t *testing.T) {
	cfg := config.Defaults()
	cfg.BlockedDomains = []string{"ads.example"}
	dnsHandler := NewDoHHandler(NewHandler(cfg, nil))
	query := new(dns.Msg)
	query.SetQuestion("banner.ads.example.", dns.TypeA)
	packet, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(packet)
	request := httptest.NewRequest(http.MethodGet, "/dns-query?dns="+encoded, nil)
	response := httptest.NewRecorder()
	dnsHandler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	message := new(dns.Msg)
	if err := message.Unpack(response.Body.Bytes()); err != nil {
		t.Fatal(err)
	}
	if message.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %d, want NXDOMAIN", message.Rcode)
	}

	badType := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(packet))
	badType.Header.Set("Content-Type", "text/plain")
	badResponse := httptest.NewRecorder()
	dnsHandler.ServeHTTP(badResponse, badType)
	if badResponse.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want 415", badResponse.Code)
	}

	method := httptest.NewRequest(http.MethodPut, "/dns-query", nil)
	methodResponse := httptest.NewRecorder()
	dnsHandler.ServeHTTP(methodResponse, method)
	if methodResponse.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", methodResponse.Code)
	}
}

func TestDoHBearerTokenSelectsProfile(t *testing.T) {
	token := "test-device-secret-token"
	digest := sha256.Sum256([]byte(token))
	cfg := config.Defaults()
	cfg.Profiles = map[string]config.Profile{
		"family": {BlockedDomains: []string{"social.example"}},
	}
	cfg.DeviceTokens = map[string]string{hex.EncodeToString(digest[:]): "family"}
	handler := NewDoHHandler(NewHandler(cfg, nil))

	query := new(dns.Msg)
	query.SetQuestion("chat.social.example.", dns.TypeA)
	packet, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(packet))
	request.Header.Set("Content-Type", "application/dns-message")
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	message := new(dns.Msg)
	if err := message.Unpack(response.Body.Bytes()); err != nil {
		t.Fatal(err)
	}
	if message.Rcode != dns.RcodeNameError {
		t.Fatalf("profile token did not apply its block rule: rcode %d", message.Rcode)
	}
}

func TestDoHRejectsUnknownBearerToken(t *testing.T) {
	handler := NewDoHHandler(NewHandler(config.Defaults(), nil))
	request := httptest.NewRequest(http.MethodGet, "/dns-query?dns=AA", nil)
	request.Header.Set("Authorization", "Bearer unknown-token")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", response.Code)
	}
}
