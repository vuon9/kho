package provider

import (
	"context"
	"testing"
	"time"
)

// A package past the lookup cap has no latest version, so it reads as
// unverified like any other unknown latest, never as ok.
func TestPastTheLookupCapIsUnverified(t *testing.T) {
	defer func(n int) { MaxLatest = n }(MaxLatest)
	MaxLatest = 0
	got := FillLatest(context.Background(), []Package{{Source: "npm", Name: "lark", Version: "1.0.0"}})
	if w := StatusWord(got[0]); w != "unverified" {
		t.Errorf("StatusWord = %q (note %q), want unverified", w, got[0].Note)
	}
}

// One word per row, the same one the table shows, so the JSON and the screen
// do not disagree.
func TestStatusWord(t *testing.T) {
	tests := []struct {
		id   string
		p    Package
		want string
	}{
		{"a package with nothing to report", Package{Version: "1.0", Latest: "1.0"}, "ok"},
		{"behind its latest", Package{Version: "1.0", Latest: "2.0", Outdated: true}, "outdated"},
		{"pinned, even when newer exists", Package{Version: "1.0", Latest: "2.0", Outdated: true, Pinned: true}, "pinned"},
		{"a project package with no lock", Package{Note: "no lock"}, "unverified"},
		{"a package only another one needs", Package{Note: "only in npm"}, "unverified"},
		{"a package whose latest kho could not read", Package{Note: "latest unknown"}, "unverified"},
		{"an ended release line", Package{Version: "1.0", Latest: "1.0", Lifecycle: &Lifecycle{Ended: true, EOL: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)}}, "eol"},
		{"a line that ends later is not eol yet", Package{Version: "1.0", Latest: "1.0", Lifecycle: &Lifecycle{EOL: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)}}, "ok"},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			if got := StatusWord(tt.p); got != tt.want {
				t.Errorf("StatusWord(%+v) = %q, want %q", tt.p, got, tt.want)
			}
		})
	}
}
