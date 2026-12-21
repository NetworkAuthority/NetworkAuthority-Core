package cache

import (
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestCacheStoresCopiesAndExpires(t *testing.T) {
	c := New(2)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	response := new(dns.Msg)
	response.SetReply(request)
	response.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30},
		A:   []byte{192, 0, 2, 1},
	}}
	if !c.Set(request, response) {
		t.Fatal("expected cache insertion")
	}
	response.Answer[0].Header().Ttl = 999
	request.Id = 1234
	got, ok := c.Get(request)
	if !ok {
		t.Fatal("expected cache hit")
	}
	if got.Id != request.Id || got.Answer[0].Header().Ttl != 30 {
		t.Fatalf("cached response was not copied correctly: %#v", got)
	}
	now = now.Add(31 * time.Second)
	if _, ok := c.Get(request); ok {
		t.Fatal("expired response should be a miss")
	}
}

func TestCacheCapacityAndNonCacheableResponses(t *testing.T) {
	c := New(1)
	first := new(dns.Msg)
	first.SetQuestion("one.example.", dns.TypeA)
	second := new(dns.Msg)
	second.SetQuestion("two.example.", dns.TypeA)
	makeResponse := func(q *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 10}, A: []byte{192, 0, 2, 2}}}
		return m
	}
	if !c.Set(first, makeResponse(first)) || !c.Set(second, makeResponse(second)) {
		t.Fatal("expected cache insertions")
	}
	if c.Len() != 1 {
		t.Fatalf("cache length = %d, want 1", c.Len())
	}
	failure := makeResponse(first)
	failure.Rcode = dns.RcodeServerFailure
	if c.Set(first, failure) {
		t.Fatal("SERVFAIL must not be cached")
	}
}

func TestCacheSeparatesEDNSDNSSECMode(t *testing.T) {
	c := New(4)
	request := new(dns.Msg)
	request.SetQuestion("secure.example.", dns.TypeA)
	response := new(dns.Msg)
	response.SetReply(request)
	response.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "secure.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: []byte{192, 0, 2, 3}}}
	if !c.Set(request, response) {
		t.Fatal("expected cache insert")
	}
	dnssecRequest := request.Copy()
	dnssecRequest.SetEdns0(1232, true)
	if _, ok := c.Get(dnssecRequest); ok {
		t.Fatal("DO-enabled query must not reuse non-DO cache entry")
	}
}

func TestNegativeCacheUsesSOAMinimumAndRequiresSOA(t *testing.T) {
	request := new(dns.Msg)
	request.SetQuestion("missing.example.", dns.TypeA)

	withoutSOA := new(dns.Msg)
	withoutSOA.SetRcode(request, dns.RcodeNameError)
	if _, ok := responseTTL(withoutSOA); ok {
		t.Fatal("negative response without SOA must not be cached")
	}

	negative := new(dns.Msg)
	negative.SetRcode(request, dns.RcodeNameError)
	negative.Ns = []dns.RR{&dns.SOA{
		Hdr:    dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
		Minttl: 45,
	}}
	if ttl, ok := responseTTL(negative); !ok || ttl != 45 {
		t.Fatalf("negative TTL = %d, cacheable = %v; want 45, true", ttl, ok)
	}
}

func TestNoDataCacheUsesSOAMinimum(t *testing.T) {
	request := new(dns.Msg)
	request.SetQuestion("empty.example.", dns.TypeAAAA)
	response := new(dns.Msg)
	response.SetReply(request)
	response.Ns = []dns.RR{&dns.SOA{
		Hdr:    dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 120},
		Minttl: 30,
	}}
	if ttl, ok := responseTTL(response); !ok || ttl != 30 {
		t.Fatalf("NODATA TTL = %d, cacheable = %v; want 30, true", ttl, ok)
	}
}
