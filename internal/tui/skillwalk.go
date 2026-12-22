package tui

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/vuon9/kho/internal/provider"
	"github.com/vuon9/kho/internal/vuln"
)

// skillReviewsMsg carries every review of one listing. gen drops the answer
// for an older listing.
type skillReviewsMsg struct {
	gen     int
	reviews map[string]provider.SkillReview
}

func (m *model) reviewSkills(pkgs []provider.Package) tea.Cmd {
	m.reviewGen++
	gen := m.reviewGen
	m.reviewing = true
	return func() tea.Msg { return skillReviewsMsg{gen, reviewSkills(pkgs)} }
}

func (m model) unsafeSkill(p provider.Package) bool {
	r, ok := m.reviews[p.Path]
	return ok && p.Source == "skills" && r.Unsafe() && !m.kept.Has(p, r)
}

func (m model) riskySkill(p provider.Package) bool {
	return m.riskyAudit(p) || m.unsafeSkill(p)
}

// skillFindings are the reasons to look at an installed skill, or nil for one
// a person kept.
func (m model) skillFindings(p provider.Package) []provider.SkillNote {
	r, ok := m.reviews[p.Path]
	if !ok || m.kept.Has(p, r) {
		return nil
	}
	notes := r.Suspicious()
	if a, ok := m.audit(p); ok && m.riskyAudit(p) {
		notes = append(notes, provider.AuditNote(p, map[string]vuln.SkillAudit{vuln.AuditKey(p.Repo, provider.SkillSlug(p)): a}, nil))
	}
	return notes
}

func (m model) onSkills() bool {
	p, ok := m.current()
	return m.skillScope() || ok && p.Source == "skills"
}

// skillWalk goes through the installed skills that need a look, one by one.
type skillWalk struct {
	queue                  []provider.Package
	at, top, read          int
	kept, removed, skipped int
}

func (m *model) startWalk() {
	if m.reviewing {
		m.notice = "still reading the skills, try again in a moment"
		return
	}
	var queue []provider.Package
	kept, read := 0, 0
	for _, p := range m.pkgs["skills"] {
		if m.reviews[p.Path].Print != "" {
			read++
		}
		if len(m.skillFindings(p)) > 0 {
			queue = append(queue, p)
		} else if r, ok := m.reviews[p.Path]; ok && m.kept.Has(p, r) {
			kept++
		}
	}
	if len(queue) == 0 {
		lines := []string{fmt.Sprintf("kho read %d of %d skills and found nothing to look at.", read, len(m.pkgs["skills"]))}
		if kept > 0 {
			lines = append(lines, fmt.Sprintf("%d of them you looked at before and kept.", kept))
		}
		m.confirm = &confirm{title: "🔎 Installed skills", lines: append(lines, "", faint().Render("These are signs, not proof."))}
		return
	}
	slices.SortStableFunc(queue, func(a, b provider.Package) int {
		return cmp.Compare(m.walkRank(a), m.walkRank(b))
	})
	m.walk = &skillWalk{queue: queue, read: read}
}

func (m model) walkRank(p provider.Package) int {
	switch {
	case m.unsafeSkill(p):
		return 0
	case m.riskyAudit(p):
		return 1
	}
	return 2
}

func (w *skillWalk) current() provider.Package { return w.queue[w.at] }

func (m *model) nextInWalk() {
	w := m.walk
	w.at++
	w.top = 0
	if w.at < len(w.queue) {
		return
	}
	m.walk = nil
	m.confirm = &confirm{title: "🔎 Installed skills", lines: []string{
		fmt.Sprintf("%d looked at: %d kept, %d removed, %d skipped.", len(w.queue), w.kept, w.removed, w.skipped), "",
		faint().Render("A kept skill comes back here if its files change.")}}
}

func (m *model) pressWalk(key string) {
	w := m.walk
	switch key {
	case "esc", "q":
		m.walk = nil
	case "up", "k":
		w.top--
	case "down", "j":
		w.top++
	case "pgup":
		w.top -= popupText(m.depRect()).h
	case "pgdown", "space":
		w.top += popupText(m.depRect()).h
	case "s":
		w.skipped++
		m.nextInWalk()
	case "y":
		p := w.current()
		if !m.keepSkill(p) {
			return
		}
		w.kept++
		m.nextInWalk()
	case "D":
		m.askRemovePkg(w.current())
	}
}

func (m *model) keepSkill(p provider.Package) bool {
	r := m.reviews[p.Path]
	if r.Print == "" {
		m.notice = "kho could not read " + p.Name + ", so it can't tell when it changes"
		return false
	}
	m.kept[p.Path] = r.Print
	if m.keptPath != "" {
		if err := m.kept.Save(m.keptPath); err != nil {
			m.notice = "kept until kho closes: " + err.Error()
		}
	}
	return true
}

func (m model) walkTitle() string {
	return fmt.Sprintf("🔎 Skill %d of %d · %s", m.walk.at+1, len(m.walk.queue), printable(m.walk.current().Name))
}

const alreadyRan = "If an agent has used this skill, its script may have run already, and removing it does not undo that. Change the passwords and tokens this machine holds, from another device."

func (m model) walkView() []line {
	inner := popupText(m.depRect()).w
	p := m.walk.current()
	r := m.reviews[p.Path]
	lines := []line{{text: faint().Render(fmt.Sprintf(" %d skills read, %d need a look", m.walk.read, len(m.walk.queue)))}, {},
		field("path", tilde(provider.RealPath(p)), "")}
	if p.Origin != "" {
		lines = append(lines, field("from", printable(p.Origin), ""))
	}
	if len(p.Agents) > 0 {
		lines = append(lines, field("seen by", strings.Join(p.Agents, ", "), ""))
	}
	lines = append(lines, line{})
	for _, n := range m.skillFindings(p) {
		lines = append(lines, line{text: " " + noteText(n)})
	}
	if m.unsafeSkill(p) {
		lines = append(lines, line{}, line{text: " " + alreadyRan})
	}
	lines = append(lines, line{}, row(faint().Render(" ── SKILL.md "+strings.Repeat("─", max(inner-14, 0)))))
	// Plain text, front matter included: rendering could hide the very line
	// that tells an agent what to run.
	for _, l := range strings.Split(strings.TrimSpace(r.Text), "\n") {
		lines = append(lines, line{text: " " + printable(l)})
	}
	return wrapLines(lines, inner)
}

func (m model) installedSkillLines(p provider.Package) []line {
	r, ok := m.reviews[p.Path]
	if !ok {
		return plain(" "+accent().Render("🔎 Its files"), faint().Render(" not read yet"), "")
	}
	lines := plain(" "+accent().Render("🔎 Its files")+faint().Render(" read on this machine"), "")
	for _, n := range r.Notes {
		lines = append(lines, line{text: " " + noteText(n)})
	}
	if m.kept.Has(p, r) {
		lines = append(lines, line{text: faint().Render(" You kept this skill. It counts again if its files change.")})
	}
	return append(lines, line{})
}
