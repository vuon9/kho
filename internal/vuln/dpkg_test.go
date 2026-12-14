package vuln

import "testing"

func TestCompareDpkg(t *testing.T) {
	tests := []struct {
		id   string
		a, b string
		want int
	}{
		{"same release", "1.2.3-1", "1.2.3-1", 0},
		{"upstream numbers are numeric", "1.10-1", "1.9-1", 1},
		{"a later revision is newer", "1.0-2", "1.0-1", 1},
		{"an epoch outranks the upstream version", "1:1.0", "9.0", 1},
		{"a missing epoch is zero", "0:1.0", "1.0", 0},
		{"a tilde sorts before the end", "1.0~rc1", "1.0", -1},
		{"a tilde sorts before everything else", "1.0~~", "1.0~", -1},
		{"a tilde backport is older than the release", "1.0-1~bpo12+1", "1.0-1", -1},
		{"a binNMU is newer than its source version", "5.2.15-2+b13", "5.2.15-2", 1},
		{"a security update is newer", "3.0.11-1~deb12u2", "3.0.11-1~deb12u1", 1},
		{"leading zeros do not count", "1.01", "1.1", 0},
		{"letters sort before other characters", "1.0a", "1.0+", -1},
		{"letters compare in byte order", "1.0a", "1.0b", -1},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			if got := CompareDpkg(tt.a, tt.b); sign(got) != tt.want {
				t.Errorf("CompareDpkg(%q, %q) = %d, want sign %d", tt.a, tt.b, got, tt.want)
			}
			if got := CompareDpkg(tt.b, tt.a); sign(got) != -tt.want {
				t.Errorf("CompareDpkg(%q, %q) = %d, want sign %d", tt.b, tt.a, got, -tt.want)
			}
		})
	}
}

func TestCompareFor(t *testing.T) {
	if CompareFor("Debian:12", "1.0~rc1", "1.0") >= 0 {
		t.Error("a Debian query did not use dpkg ordering")
	}
	if CompareFor("Ubuntu:24.04", "1.0~rc1", "1.0") >= 0 {
		t.Error("an Ubuntu query did not use dpkg ordering")
	}
	if CompareFor("npm", "1.0~rc1", "1.0") <= 0 {
		t.Error("an npm query was given dpkg ordering")
	}
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}
