package tui

import (
	"context"
	"errors"
	"slices"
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
	m.miseLife = func(_ context.Context, product, version string, _ bool) (image.Life, error) {
		if product != "nodejs" || version != "22.1.0" {
			t.Errorf("lifecycle asked for %s/%s, want nodejs/22.1.0", product, version)
		}
		return image.Life{Cycle: "22", EOL: time.Date(2025, 4, 30, 0, 0, 0, 0, time.UTC), Found: true, Supported: "24"}, nil
	}
	cmd := m.miseLifeCmd([]provider.Package{pkg}, false)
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

func TestEOLCountsAsVulnerableStatus(t *testing.T) {
	m := loaded(t)
	ended := provider.Package{Source: "mise", Name: "node", Version: "22.1.0",
		Lifecycle: &provider.Lifecycle{Ended: true}}
	supported := provider.Package{Source: "mise", Name: "node", Version: "22.1.0",
		Lifecycle: &provider.Lifecycle{Supported: "24"}}
	tests := []struct {
		id   string
		pkg  provider.Package
		want bool
	}{
		{"an ended line is vulnerable", ended, true},
		{"a supported line is not vulnerable", supported, false},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			if got := m.isStatus(tt.pkg, statusVulnerable); got != tt.want {
				t.Errorf("isStatus(vulnerable) = %v, want %v", got, tt.want)
			}
			if got := m.matchStatus(tt.pkg); got != tt.want && m.status() == statusVulnerable {
				t.Errorf("matchStatus = %v, want %v", got, tt.want)
			}
		})
	}
	m = press(t, m, "!")
	m.pkgs["mise"] = []provider.Package{ended}
	if got := m.counts()[statusVulnerable]; got != 2 {
		t.Errorf("vulnerable count = %d, want bramble and the ended mise tool", got)
	}
}

func TestFailedLifecycleRefreshKeepsTheKnownEOL(t *testing.T) {
	m := loaded(t)
	ended := provider.Package{Source: "mise", Name: "node", Version: "22.1.0",
		Lifecycle: &provider.Lifecycle{Ended: true, Supported: "24"}}
	m.pkgs["mise"] = []provider.Package{ended}
	m = update(t, m, miseLifeMsg{gen: m.miseLifeGen, err: errors.New("endoflife.date is down")})
	p := m.pkgs["mise"][0]
	if p.Lifecycle == nil || !p.Lifecycle.Ended || p.Lifecycle.Supported != "24" {
		t.Fatalf("failed refresh dropped the lifecycle: %+v", p.Lifecycle)
	}
	if got := ansi.Strip(m.View().Content); !strings.Contains(got, "endoflife.date is down") {
		t.Fatalf("screen does not show the lifecycle error: %q", got)
	}
	if m.miseErr == nil || !strings.Contains(m.miseErr.Error(), "endoflife.date is down") {
		t.Fatalf("lifecycle error %v", m.miseErr)
	}
	m = update(t, m, scanMsg{})
	p = m.pkgs["mise"][0]
	if p.Lifecycle == nil || !p.Lifecycle.Ended {
		t.Errorf("a successful scan dropped the known EOL: %+v", p.Lifecycle)
	}
	if got := ansi.Strip(m.View().Content); !strings.Contains(got, "endoflife.date is down") {
		t.Errorf("screen does not show the lifecycle error: %q", got)
	}
	if m.miseErr == nil || !strings.Contains(m.miseErr.Error(), "endoflife.date is down") {
		t.Errorf("a successful scan hid the lifecycle error: %v", m.miseErr)
	}
}

func TestMiseLifecycleRefreshClearsToolsWithoutALine(t *testing.T) {
	m := loaded(t)
	ended := provider.Package{Source: "mise", Name: "node", Version: "22.1.0",
		Lifecycle: &provider.Lifecycle{Ended: true}}
	m.pkgs["mise"] = []provider.Package{ended}
	m = update(t, m, miseLifeMsg{gen: m.miseLifeGen, failed: map[string]bool{}, err: errors.New("another tool failed")})
	if got := m.pkgs["mise"][0].Lifecycle; got != nil {
		t.Errorf("a tool with no line kept its old lifecycle: %+v", got)
	}
}

func TestRefreshLifecycleIsOneShotInsideItsCommand(t *testing.T) {
	m := loaded(t)
	pkg := provider.Package{Source: "mise", Name: "node", Version: "22.1.0"}
	m.pkgs["mise"] = []provider.Package{pkg}
	var refreshes []bool
	m.miseLife = func(_ context.Context, product, version string, refresh bool) (image.Life, error) {
		refreshes = append(refreshes, refresh)
		return image.Life{Cycle: "22", Found: true}, nil
	}
	m = press(t, m, "R")
	if !slices.Equal(refreshes, []bool{true}) {
		t.Fatalf("R asked lifecycle with refresh %v, want [true]", refreshes)
	}
	cmd := m.miseLifeCmd(m.pkgs["mise"], false)
	if cmd == nil {
		t.Fatal("no lifecycle command for a mise package")
	}
	m = update(t, m, cmd())
	if !slices.Equal(refreshes, []bool{true, false}) {
		t.Errorf("the next lookup used refresh %v, want false", refreshes)
	}
}
