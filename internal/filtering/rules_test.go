package filtering

import "testing"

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
