package tui

import (
	"context"

	tea "charm.land/bubbletea/v2"

	"github.com/vuon9/kho/internal/provider"
)

type miseLifeMsg struct {
	lives  map[string]*provider.Lifecycle
	failed map[string]bool
	err    error
	gen    int
}

// miseLifeCmd asks endoflife.date for the mise tools whose line is not known
// yet. The answer is keyed by package version so a later latest lookup cannot
// drop it.
func (m *model) miseLifeCmd(pkgs []provider.Package, refresh bool) tea.Cmd {
	if m.miseLife == nil {
		return nil
	}
	hasMise := false
	for _, p := range pkgs {
		if p.Source == "mise" {
			hasMise = true
			break
		}
	}
	if !hasMise {
		return nil
	}
	m.miseLifeGen++
	gen := m.miseLifeGen
	return func() tea.Msg {
		lives := map[string]*provider.Lifecycle{}
		failed := map[string]bool{}
		var firstErr error
		for _, p := range pkgs {
			if p.Source != "mise" {
				continue
			}
			product, version, ok := provider.MiseLifeTarget(p)
			if !ok {
				continue
			}
			life, err := m.miseLife(context.Background(), product, version, refresh)
			if err != nil {
				failed[cacheKey(p)] = true
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if !life.Found {
				continue
			}
			lc := &provider.Lifecycle{EOL: life.EOL, Supported: life.Supported,
				Ended: life.Ended || (!life.EOL.IsZero() && now().After(life.EOL))}
			lives[cacheKey(p)] = lc
		}
		return miseLifeMsg{lives: lives, failed: failed, err: firstErr, gen: gen}
	}
}
