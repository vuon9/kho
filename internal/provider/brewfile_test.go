package provider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFillBrewfile(t *testing.T) {
	bin := t.TempDir()
	log := filepath.Join(bin, "log")
	t.Setenv("PATH", bin)
	script := `#!/bin/sh
echo "$*" >> ` + log + `
case "$*" in
"info --json=v2 --installed")
	echo '{"formulae":[
		{"name":"anvil","full_name":"anvil","tap":"homebrew/core","outdated":true,"versions":{"stable":"2.0.0"},"installed":[{"version":"1.0.0","installed_on_request":true}]},
		{"name":"widget","full_name":"acme/tools/widget","tap":"acme/tools","versions":{"stable":"3.0.0"},"installed":[{"version":"3.0.0","installed_on_request":true}]}],"casks":[]}' ;;
"info --json=v2 --formula bramble")
	echo '{"formulae":[{"name":"bramble","full_name":"bramble","tap":"homebrew/core","versions":{"stable":"4.0.0"}}],"casks":[]}' ;;
*) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "brew"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		id, name, version, latest string
		outdated, noted           bool
	}{
		{"an installed formula takes the machine's version", "anvil", "1.0.0", "2.0.0", true, false},
		{"a tap's formula matches its own tap", "acme/tools/widget", "3.0.0", "3.0.0", false, false},
		{"another tap's formula of the same name is not it", "other/tap/widget", "", "", false, true},
		{"one that is not installed has only a newest version", "bramble", "", "4.0.0", false, true},
	}
	pkgs := make([]Package, len(tests))
	for i, tt := range tests {
		pkgs[i] = Package{Source: "brew", Name: tt.name}
	}
	fillBrewfile(t.Context(), pkgs)
	for i, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			p := pkgs[i]
			if p.Version != tt.version || p.Latest != tt.latest || p.Outdated != tt.outdated || strings.Contains(p.Note, notInstalledHere) != tt.noted {
				t.Errorf("got %+v", p)
			}
		})
	}
	t.Run("brew never hears of a tap that is not installed", func(t *testing.T) {
		if got, _ := os.ReadFile(log); strings.Contains(string(got), "other/tap") {
			t.Errorf("brew was asked:\n%s", got)
		}
	})
}
