package filtering

import (
	"fmt"
	"testing"
)

func TestRules(t *testing.T) {
	rules := New(
		[]string{"ads.example", "TRACK.example."},
		[]string{"trusted.ads.example"},
	)

	tests := []struct {
		domain string
		want   bool
	}{
		{"ads.example", true},
		{"banner.ads.example.", true},
		{"TRACK.example", true},
		{"trusted.ads.example", false},
		{"images.trusted.ads.example", false},
		{"example", false},
		{"notads.example", false},
		{"", false},
	}
	for _, test := range tests {
		if got := rules.IsBlocked(test.domain); got != test.want {
			t.Errorf("IsBlocked(%q) = %v, want %v", test.domain, got, test.want)
		}
	}
}

func BenchmarkRuleLookupWithTenThousandDomains(b *testing.B) {
	blocked := make([]string, 10000)
	for i := range blocked {
		blocked[i] = fmt.Sprintf("blocked-%05d.example", i)
	}
	rules := New(blocked, nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !rules.IsBlocked("sub.blocked-09999.example.") {
			b.Fatal("expected benchmark domain to be blocked")
		}
	}
}
