package tui

import (
	"context"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/vuon9/kho/internal/provider"
	"github.com/vuon9/kho/internal/vuln"
)

const scriptScanTimeout = time.Minute

// checkSkill starts the quick checks of a skill that is not installed, all at
// once.
func (m *model) checkSkill(p provider.Package) tea.Cmd {
	key := cacheKey(p)
	m.docs[key] = &lazy[provider.SkillDoc]{}
	cmds := []tea.Cmd{func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), provider.SkillCheckTimeout)
		defer cancel()
		doc, err := provider.ReadRemoteSkill(ctx, p)
		return docMsg{key, doc, err}
	}}
	if m.skillAudits[key] == nil {
		asked := map[string][]string{p.Repo: {provider.SkillSlug(p)}}
		m.skillAudits[key] = &lazy[map[string]vuln.SkillAudit]{}
		cmds = append(cmds, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), provider.SkillCheckTimeout)
			defer cancel()
			got, err := fetchAudits(ctx, asked)
			return skillAuditMsg{key, asked, got, err}
		})
	}
	if repo := p.Repo; m.repoAges[repo] == nil {
		m.repoAges[repo] = &lazy[time.Time]{}
		cmds = append(cmds, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), provider.SkillCheckTimeout)
			defer cancel()
			created, err := repoCreated(ctx, repo)
			return repoAgeMsg{repo, created, err}
		})
	}
	return tea.Batch(cmds...)
}

// skillNotes leaves out a check that is still running, and names it in waiting.
func (m model) skillNotes(p provider.Package) (notes []provider.SkillNote, waiting []string) {
	key := cacheKey(p)
	if a := m.skillAudits[key]; a == nil || !a.done {
		waiting = append(waiting, "checking the skills.sh audits…")
	} else {
		notes = append(notes, provider.AuditNote(p, a.val, a.err))
	}
	switch d := m.docs[key]; {
	case d == nil || !d.done:
		waiting = append(waiting, "looking inside the skill…")
	case d.err != nil:
		notes = append(notes, provider.NotChecked(provider.CheckInside, d.err))
	default:
		notes = append(notes, provider.InspectSkill(p, d.val)...)
	}
	switch r := m.repoAges[p.Repo]; {
	case r == nil || !r.done:
		waiting = append(waiting, "checking the repository's age…")
	case r.err != nil:
		notes = append(notes, provider.NotChecked(provider.CheckRepoAge, r.err))
	default:
		notes = append(notes, provider.RepoAgeNote(r.val, now()))
	}
	if s := m.scriptScans[key]; s != nil && !s.done {
		waiting = append(waiting, "reading the scripts…")
	} else if s != nil {
		notes = append(notes, s.val...)
	}
	return notes, waiting
}

func (m model) skillNoteLines(p provider.Package) []string {
	notes, waiting := m.skillNotes(p)
	var lines []string
	for _, n := range notes {
		lines = append(lines, noteText(n))
	}
	for _, w := range waiting {
		lines = append(lines, faint().Render(w))
	}
	return lines
}

func noteText(n provider.SkillNote) string {
	text := printable(n.Text)
	switch n.Level {
	case provider.NoteWarn:
		return red().Render("⚠ " + text)
	case provider.NoteCaution:
		return yellow().Render("⚠ " + text)
	case provider.NoteOK:
		return green().Render("✓ " + text)
	}
	return faint().Render(text)
}

func (m model) canScanDeeper(p provider.Package) bool {
	key := cacheKey(p)
	d := m.docs[key]
	return m.scriptScans[key] == nil && d != nil && d.done && d.err == nil &&
		len(provider.SkillScripts(d.val))+len(provider.SkillPrograms(d.val)) > 0
}

func (m *model) scanDeeper(p provider.Package) tea.Cmd {
	key := cacheKey(p)
	doc := m.docs[key].val
	m.scriptScans[key] = &lazy[[]provider.SkillNote]{}
	m.refreshSkillConfirm()
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), scriptScanTimeout)
		defer cancel()
		return scriptScanMsg{key, scanScripts(ctx, p, doc)}
	}
}

func (m model) scanDeeperHint(p provider.Package) string {
	if !m.canScanDeeper(p) {
		return ""
	}
	why := " scan deeper, takes longer"
	notes, _ := m.skillNotes(p)
	for _, n := range notes {
		if n.Suspicious() {
			why = " scan deeper (recommended)"
		}
	}
	return "   " + accent().Render("d") + faint().Render(why)
}

// refreshSkillConfirm redraws an open install dialog, so a check that lands
// late still shows before the person answers.
func (m *model) refreshSkillConfirm() {
	if m.confirm != nil && m.confirm.skill != nil {
		m.askInstallNew(*m.confirm.skill, provider.Release{Version: provider.SkillNewest})
	}
}
