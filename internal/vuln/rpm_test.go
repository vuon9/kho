package vuln

import "testing"

func TestCompareRPM(t *testing.T) {
	tests := []struct {
		id   string
		a, b string
		want int
	}{
		{"an epoch wins over any version", "1:0.1-1", "9.9-1", 1},
		{"no epoch is epoch zero", "0:1.0-1", "1.0-1", 0},
		{"numbers compare as numbers", "1.10-1", "1.9-1", 1},
		{"leading zeros don't count", "1.01-1", "1.1-1", 0},
		{"the release breaks a tie", "3.2.6-2.fc45", "3.2.6-1.fc45", 1},
		{"a newer Fedora is newer", "3.2.6-1.fc45", "3.2.6-1.fc44", 1},
		{"a tilde is a pre-release", "4.0~rc1-1", "4.0-1", -1},
		{"two tildes compare what follows", "4.0~rc1-1", "4.0~rc2-1", -1},
		{"a caret is a snapshot after the release", "4.0^git1-1", "4.0-1", 1},
		{"a caret is before the next version", "4.0^git1-1", "4.0.1-1", -1},
		{"a number is newer than a letter", "1.0.1-1", "1.0.a-1", 1},
		{"a longer version is newer", "1.0.1-1", "1.0-1", 1},
		{"separators are all alike", "1_0-1", "1.0-1", 0},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			got := CompareFor(Fedora, tt.a, tt.b)
			back := CompareFor(Fedora, tt.b, tt.a)
			if got > 0 != (tt.want > 0) || got < 0 != (tt.want < 0) || back > 0 != (tt.want < 0) || back < 0 != (tt.want > 0) {
				t.Errorf("got %d and %d back, want %d", got, back, tt.want)
			}
		})
	}
}
