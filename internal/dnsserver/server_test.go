package dnsserver

import (
	"log"
	"net"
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
	upstream := &dns.Server{Addr: "127.0.0.1:0", Net: "udp", Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(req)
		response.Answer = append(response.Answer, &dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: net.ParseIP("192.0.2.10").To4()})
		_ = w.WriteMsg(response)
	})}
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream.PacketConn = packetConn
	go func() { _ = upstream.ActivateAndServe() }()
	t.Cleanup(func() { _ = upstream.Shutdown() })
	time.Sleep(10 * time.Millisecond)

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
	message *dns.Msg
}

func (w *recordingWriter) LocalAddr() net.Addr                { return testAddr("local") }
func (w *recordingWriter) RemoteAddr() net.Addr               { return testAddr("remote") }
func (w *recordingWriter) WriteMsg(msg *dns.Msg) error        { w.message = msg; return nil }
func (w *recordingWriter) Write([]byte) (int, error)          { return 0, nil }
func (w *recordingWriter) Close() error                       { return nil }
func (w *recordingWriter) TsigStatus() error                  { return nil }
func (w *recordingWriter) TsigTimersOnly(bool)                 {}
func (w *recordingWriter) Hijack()                             {}

type testAddr string
func (a testAddr) Network() string { return string(a) }
func (a testAddr) String() string  { return string(a) }

type discardWriter struct{}
func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }
