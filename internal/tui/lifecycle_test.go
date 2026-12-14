package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/vuon9/kho/internal/image"
	"github.com/vuon9/kho/internal/provider"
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
}
