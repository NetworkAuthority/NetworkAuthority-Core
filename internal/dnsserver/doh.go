package dnsserver

import (
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"

	"github.com/miekg/dns"
)

const maxDNSMessageSize = 65535

// NewDoHHandler implements the DNS-over-HTTPS wire format (RFC 8484).
// TLS is provided by the HTTPS server that hosts this handler.
func NewDoHHandler(handler *Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		profileID, identityKey, validToken := handler.resolveDoHAuthorization(r.Header.Get("Authorization"))
		if !validToken {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "invalid device token", http.StatusUnauthorized)
			return
		}

		var packet []byte
		var err error
		if r.Method == http.MethodGet {
			value := r.URL.Query().Get("dns")
			if value == "" || len(value) > base64.RawURLEncoding.EncodedLen(maxDNSMessageSize) {
				http.Error(w, "missing or oversized dns parameter", http.StatusBadRequest)
				return
			}
			packet, err = base64.RawURLEncoding.DecodeString(value)
			if err != nil {
				packet, err = base64.URLEncoding.DecodeString(value)
			}
		} else {
			mediaType, _, parseErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if parseErr != nil || !strings.EqualFold(mediaType, "application/dns-message") {
				http.Error(w, "content type must be application/dns-message", http.StatusUnsupportedMediaType)
				return
			}
			packet, err = io.ReadAll(io.LimitReader(r.Body, maxDNSMessageSize+1))
			if err == nil && len(packet) > maxDNSMessageSize {
				http.Error(w, "DNS message is too large", http.StatusRequestEntityTooLarge)
				return
			}
		}
		if err != nil || len(packet) < 12 || len(packet) > maxDNSMessageSize {
			http.Error(w, "invalid DNS message", http.StatusBadRequest)
			return
		}

		request := new(dns.Msg)
		if err := request.Unpack(packet); err != nil {
			http.Error(w, "invalid DNS message", http.StatusBadRequest)
			return
		}
		writer := &httpDNSWriter{response: w, request: r}
		handler.serveDNS(writer, request, profileID, identityKey)
	})
}

type httpDNSWriter struct {
	dns.ResponseWriter
	response http.ResponseWriter
	request  *http.Request
}

func (w *httpDNSWriter) RemoteAddr() net.Addr {
	host, port, err := net.SplitHostPort(w.request.RemoteAddr)
	if err == nil {
		if ip := net.ParseIP(host); ip != nil {
			if value, convErr := net.LookupPort("tcp", port); convErr == nil {
				return &net.TCPAddr{IP: ip, Port: value}
			}
		}
	}
	if ip := net.ParseIP(strings.Trim(w.request.RemoteAddr, "[]")); ip != nil {
		return &net.TCPAddr{IP: ip}
	}
	return nil
}

func (w *httpDNSWriter) WriteMsg(message *dns.Msg) error {
	if message == nil {
		return errors.New("cannot write a nil DNS message")
	}
	packet, err := message.Pack()
	if err != nil {
		return err
	}
	w.response.Header().Set("Content-Type", "application/dns-message")
	w.response.Header().Set("Cache-Control", "no-store")
	w.response.WriteHeader(http.StatusOK)
	_, err = w.response.Write(packet)
	return err
}

func (w *httpDNSWriter) Write(packet []byte) (int, error) {
	return w.response.Write(packet)
}
