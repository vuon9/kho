package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/vuon9/kho/internal/image"
	"github.com/vuon9/kho/internal/provider"
	"github.com/vuon9/kho/internal/vuln"
)

func TestMiseLifecycleShowsAsEOL(t *testing.T) {
	m := loaded(t)
	pkg := provider.Package{Source: "mise", Name: "node", Version: "22.1.0", Latest: "22.1.0"}
	m.pkgs["mise"] = []provider.Package{pkg}
	m.miseLife = func(_ context.Context, product, version string) (image.Life, error) {
		if product != "nodejs" || version != "22.1.0" {
			t.Errorf("lifecycle asked for %s/%s, want nodejs/22.1.0", product, version)
		}
		return image.Life{Cycle: "22", EOL: time.Date(2025, 4, 30, 0, 0, 0, 0, time.UTC), Found: true, Supported: "24"}, nil
	}
	cmd := m.miseLifeCmd([]provider.Package{pkg})
	if cmd == nil {
		t.Fatal("no lifecycle command for a mise package")
	}
	m = update(t, m, cmd())
	p := m.pkgs["mise"][0]
	if p.Lifecycle == nil || !p.Lifecycle.Ended || p.Lifecycle.Supported != "24" {
		t.Fatalf("lifecycle = %+v", p.Lifecycle)
	}
	if got := ansi.Strip(m.statusCell(p)); !strings.Contains(got, "⚠ EOL") {
		t.Errorf("status cell = %q", got)
	}
	if got := ansi.Strip(m.securitySummary(p)); !strings.Contains(got, "⚠ EOL") || !strings.Contains(got, "supported line 24") {
		t.Errorf("security summary = %q", got)
	}

	m = update(t, m, checkedMsg{name: "mise", pkgs: []provider.Package{pkg}})
	if got := m.pkgs["mise"][0].Lifecycle; got == nil || !got.Ended {
		t.Errorf("a latest lookup dropped the lifecycle: %+v", got)
	}
	m = update(t, m, miseLifeMsg{gen: m.miseLifeGen})
	if got := m.pkgs["mise"][0].Lifecycle; got != nil {
		t.Errorf("a lookup with no answer kept the old lifecycle: %+v", got)
	}
}

func TestTwoInstalledVersionsDoNotShareAdvisories(t *testing.T) {
	m := loaded(t)
	old := provider.Package{Source: "dpkg", Name: "anvil", Version: "1.0-1"}
	newer := provider.Package{Source: "dpkg", Name: "anvil", Version: "2.0-1"}
	m.vulns[pkgKey(old)] = []vuln.Advisory{{ID: "CVE-0000-0001"}}
	if pkgKey(old) == pkgKey(newer) {
		t.Fatal("two versions got one key")
	}
	if got := ansi.Strip(m.statusCell(newer)); strings.Contains(got, "vuln") {
		t.Errorf("the clean version shows the other version's advisories: %q", got)
	}
	if got := ansi.Strip(m.statusCell(old)); !strings.Contains(got, "1 vuln") {
		t.Errorf("the vulnerable version lost its advisories: %q", got)
	}
}
