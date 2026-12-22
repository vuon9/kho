package tui

import (
	"cmp"
	"fmt"
	"regexp"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/vuon9/kho/internal/provider"
	"github.com/vuon9/kho/internal/vuln"
)

// A labeled row wraps its value under the value, not under the label, and a
// list row is never wrapped so each entry stays one row.
type line struct {
	text   string
	url    string
	label  string
	nowrap bool
}

func field(label, value, url string) line {
	return line{label: label, text: value, url: url}
}

func row(text string) line {
	return line{text: text, nowrap: true}
}

func wrapLines(lines []line, width int) []line {
	var out []line
	for _, l := range lines {
		if l.label != "" {
			labelW := max(10, len(l.label)+1)
			for i, v := range wrapStyled(l.text, max(width-1-labelW, 8)) {
				head := strings.Repeat(" ", labelW)
				if i == 0 {
					head = faint().Render(pad(l.label, labelW))
				}
				out = append(out, line{text: " " + head + v, url: l.url, nowrap: true})
			}
			continue
		}
		if l.nowrap || lipgloss.Width(l.text) <= width {
			out = append(out, l)
			continue
		}
		for i, v := range wrapStyled(l.text, width-1) {
			if i > 0 {
				v = " " + v
			}
			out = append(out, line{text: v, url: l.url, nowrap: true})
		}
	}
	return out
}

var escapes = regexp.MustCompile("\x1b\\]8;[^;\x07\x1b]*;([^\x07\x1b]*)(?:\x07|\x1b\\\\)|\x1b\\[([0-9;:]*)m")

// A link or style still open where a line breaks is closed there and opened
// again on the next line; left open, it runs on into the panels beside the
// sidebar, which terminals draw as a dotted line across the screen.
func wrapStyled(text string, width int) []string {
	lines := strings.Split(ansi.Wrap(text, width, ""), "\n")
	link, style := "", ""
	for i, l := range lines {
		l = link + style + l
		for _, m := range escapes.FindAllStringSubmatch(l, -1) {
			switch {
			case strings.HasPrefix(m[0], "\x1b]8;"):
				link = m[0]
				if m[1] == "" {
					link = ""
				}
			case m[2] == "" || m[2] == "0":
				style = ""
			default:
				style += m[0]
			}
		}
		if link != "" {
			l += ansi.ResetHyperlink()
		}
		if style != "" {
			l += ansi.ResetStyle
		}
		lines[i] = l
	}
	return lines
}

func plain(texts ...string) []line {
	var out []line
	for _, t := range texts {
		out = append(out, line{text: t})
	}
	return out
}

var shortTabNames = map[int]string{tabInfo: "Info", tabVersions: "Ver", tabSecurity: "Sec", tabSkill: "Skill", tabReadme: "Read", tabLinks: "Links"}

func tabLabel(name string, active bool) string {
	if active {
		return pillOn(name, th.accent, th.pillFg)
	}
	return lipgloss.NewStyle().Foreground(th.muted).Padding(0, 1).Render(name)
}

func (m model) tabLabels() []string {
	build := func(names map[int]string) []string {
		var labels []string
		for _, t := range m.tabs() {
			labels = append(labels, tabLabel(names[t], t == m.activeTab()))
		}
		return labels
	}
	labels := build(tabNames)
	if lipgloss.Width(strings.Join(labels, " ")) > m.layout().sideW-6 {
		labels = build(shortTabNames)
	}
	return labels
}

func (m model) tabBar() string {
	return strings.Join(m.tabLabels(), " ")
}

func (m model) hasBottom() bool {
	p, ok := m.current()
	if !ok {
		return false
	}
	if m.isCandidate(p) {
		// A candidate has no dependencies to read, so its Info tab is one
		// piece, except for a skill: its SKILL.md gets the lower half.
		if p.Source == "skills" {
			return true
		}
		return m.activeTab() != tabInfo
	}
	switch m.activeTab() {
	case tabReadme:
		return false
	case tabSecurity:
		return p.Source != "skills"
	}
	return true
}

// -1 for tabs that show text rather than a list.
func (m model) sideListLen() int {
	if isImageRow(m.curRow().kind) {
		return m.imageListLen()
	}
	p, ok := m.current()
	if !ok {
		return -1
	}
	switch m.activeTab() {
	case tabVersions:
		return len(m.currentVersions())
	case tabSecurity:
		if p.Source == "skills" {
			return -1
		}
		return len(m.securityEntries())
	case tabLinks:
		return len(m.links)
	}
	return -1
}

func (m model) topView(inner int) []line {
	if isImageRow(m.curRow().kind) {
		return wrapLines(m.imageTabLines(inner), inner)
	}
	return wrapLines(m.topLines(inner), inner)
}

func (m model) bottomView(inner int) []line {
	if isImageRow(m.curRow().kind) {
		return wrapLines(m.imageBottomLines(inner), inner)
	}
	return wrapLines(m.bottomLines(inner), inner)
}

func (m model) sideBox(w, h int, focused bool) string {
	l := m.layout()
	inner := w - 2
	e := edge(focused)
	top := e.Render("╭─") + " " + m.tabBar() + " "
	top += e.Render(strings.Repeat("─", max(w-1-lipgloss.Width(top), 0)) + "╮")
	out := []string{top}
	row := func(s string) string { return e.Render("│") + pad(s, inner) + e.Render("│") }

	tops := m.topView(inner)
	list := m.sideListLen() >= 0
	for i := range l.topRows {
		idx := m.sideOffset + i
		switch {
		case list && i == 0 && len(tops) > 0:
			idx = 0
		case list:
			idx = m.sideOffset + i
		}
		text := ""
		if idx < len(tops) {
			text = tops[idx].text
		}
		if from, to, ok := m.sel.span(areaTop, idx, inner); ok && !list {
			text = highlight(text, from, to)
		}
		if list && i > 0 && idx-1 == m.sideCursor && idx < len(tops) {
			text = selected(text, inner, focused && m.sidePart == 0)
		}
		out = append(out, row(text))
	}
	if m.hasBottom() {
		title := m.bottomTitle()
		active := focused && m.sidePart == 1
		div := e.Render("├─ ") + boxTitle(title, active) + " "
		out = append(out, div+e.Render(strings.Repeat("─", max(w-1-lipgloss.Width(div), 0))+"┤"))
		bottoms, deps := m.bottomView(inner), m.depList()
		for i := range l.bottomRows {
			text := ""
			j := m.bodyOffset + i
			if j < len(bottoms) {
				text = bottoms[j].text
			}
			// The selected row is drawn plain, so a drag over it is lit after.
			if j == m.depCursor && j < len(deps) {
				text = selected(text, inner, focused)
			}
			if from, to, ok := m.sel.span(areaBottom, j, inner); ok {
				text = highlight(text, from, to)
			}
			out = append(out, row(text))
		}
	}
	out = append(out, e.Render("╰"+strings.Repeat("─", inner)+"╯"))
	return strings.Join(out, "\n")
}

func (m model) topLines(inner int) []line {
	p, ok := m.current()
	if !ok {
		return plain("", faint().Render(" pick a package to see it here"))
	}
	switch m.activeTab() {
	case tabVersions:
		return m.versionLines(p, inner)
	case tabSecurity:
		if p.Source == "skills" {
			return append(m.installedSkillLines(p), m.auditLines(p)...)
		}
		return m.securityLines(p, inner)
	case tabSkill:
		return m.skillMetaLines(p)
	case tabReadme:
		return m.readmeLines(p, inner)
	case tabLinks:
		return linkLines(m.links)
	}
	return m.infoLines(p, inner)
}

func (m model) bottomTitle() string {
	p, _ := m.current()
	switch m.activeTab() {
	case tabVersions:
		if r, ok := at(m.currentVersions(), m.sideCursor); ok {
			return "📜 Changelog · " + r.Version
		}
		return "📜 Changelog"
	case tabSecurity:
		if e, ok := at(m.securityEntries(), m.sideCursor); ok {
			return "🛡 " + e.adv.ID
		}
		return "🛡 Advisory"
	case tabSkill:
		return "📄 SKILL.md"
	case tabLinks:
		if l, ok := at(m.links, m.sideCursor); ok {
			return "🔗 " + agentName(l)
		}
		return "🔗 Link"
	}
	if p.Source == "skills" {
		if m.isCandidate(p) {
			return "📄 SKILL.md"
		}
		linked := 0
		for _, l := range installed(m.links) {
			if l.Sees() {
				linked++
			}
		}
		return fmt.Sprintf("📄 SKILL.md · 🔗 Seen by %d agents", linked)
	}
	if d := m.deps[cacheKey(p)]; d != nil && d.done && d.err == nil {
		return fmt.Sprintf("🔗 Dependencies · %d", len(d.val))
	}
	return "🔗 Dependencies"
}

func (m model) bottomLines(inner int) []line {
	p, _ := m.current()
	switch m.activeTab() {
	case tabVersions:
		return m.changelogLines(p, inner)
	case tabSecurity:
		return m.advisoryLines(p, inner)
	case tabSkill:
		d := m.docs[cacheKey(p)]
		switch {
		case d == nil || !d.done:
			return plain(m.spin() + faint().Render(" loading…"))
		case d.err != nil:
			return plain(red().Render(" " + d.err.Error()))
		}
		return plain(m.md.render(d.val.Body, inner)...)
	case tabLinks:
		return m.linkDetail(p)
	}
	if m.activeTab() == tabInfo && p.Source == "skills" {
		return m.skillDocView(p, inner)
	}
	return m.depLines(p, inner)
}

func (m model) infoLines(p provider.Package, inner int) []line {
	if m.isCandidate(p) {
		return m.candidateInfoLines(p, inner)
	}
	lines := plain(" "+icon(provider.ProviderOf(p))+" "+accent().Render(p.Name)+faint().Render(" · "+p.Source), "")
	add := func(label, value, url string) {
		if value == "" {
			return
		}
		if url != "" {
			value = link(url).Render(value)
		}
		lines = append(lines, field(label, value, url))
	}
	add("about", p.Desc, "")
	version := p.Version
	if p.Latest != "" && p.Latest != p.Version {
		version += " → " + green().Render(p.Latest)
	}
	add("version", version, "")
	if p.Lockfile != "" {
		kind := "direct"
		if p.Dependency {
			kind = "dependency"
		}
		if p.Dev {
			kind += ", dev only"
		}
		add("lockfile", p.Lockfile, "")
		add("kind", kind, "")
		add("via", strings.Join(p.Via, " › "), "")
	}
	if len(p.Versions) > 1 {
		add("installed", strings.Join(p.Versions, ", "), "")
	}
	add("security", m.securitySummary(p), "")
	add("from", p.Origin, "")
	if home := homeURL(p); home != "" {
		add("home", home, home)
	}
	if u := repoURL(p.Repo); p.Repo != "" && u != homeURL(p) {
		add("repo", strings.TrimPrefix(u, "https://"), u)
	}
	switch {
	case p.Source == "skills":
		add("path", tilde(provider.RealPath(p)), "")
	case p.Lockfile != "":
		// For a project package, Path is its npm workspace member and Entry
		// the alias it is required under.
		add("member", p.Path, "")
		add("alias", p.Entry, "")
	default:
		add("path", p.Path, "")
	}
	add("note", p.Note, "")
	if p.Dependency && p.Lockfile == "" {
		add("note", "installed as a dependency", "")
	}
	if err := m.errs[provider.ProviderOf(p)]; err != nil && p.Lockfile == "" {
		add("error", red().Render(err.Error()), "")
	}
	return lines
}

func (m model) securitySummary(p provider.Package) string {
	if p.Source == "skills" {
		a, ok := m.audit(p)
		if !ok {
			return faint().Render("no skills.sh audit")
		}
		return verdictPill(vuln.Verdict(a.Worst())) + faint().Render(" worst of 3 audits on skills.sh")
	}
	if p.Source == "mise" && p.Lifecycle == nil && m.miseErr != nil {
		return red().Render("endoflife.date lookup failed: " + m.miseErr.Error())
	}
	if p.Source == "mise" && p.Lifecycle != nil {
		if p.Lifecycle.Ended {
			parts := []string{red().Render("⚠ EOL")}
			if !p.Lifecycle.EOL.IsZero() {
				parts = append(parts, faint().Render("ended "+p.Lifecycle.EOL.Format("2006-01-02")))
			}
			if p.Lifecycle.Supported != "" {
				parts = append(parts, green().Render("supported line "+p.Lifecycle.Supported))
			}
			return strings.Join(parts, faint().Render(" · "))
		}
		if !p.Lifecycle.EOL.IsZero() {
			return green().Render("✓ supported until " + p.Lifecycle.EOL.Format("2006-01-02"))
		}
		if p.Lifecycle.Supported != "" {
			return green().Render("✓ supported line " + p.Lifecycle.Supported)
		}
		return green().Render("✓ supported")
	}
	q, ok := securityQuery(p)
	if !ok {
		if why := m.coverage(p); why != "" {
			return faint().Render("not covered: " + why)
		}
		return faint().Render("not covered: OSV has no data for " + p.Source)
	}
	if why := m.coverage(p); why != "" {
		return faint().Render("not covered: " + why)
	}
	if _, checked := m.db.Checked[q.Key()]; !checked {
		return faint().Render("not checked yet")
	}
	advs := m.vulns[pkgKey(p)]
	deps := len(m.depVulns[pkgKey(p)])
	var parts []string
	switch {
	case len(advs) > 0:
		parts = append(parts, red().Render(fmt.Sprintf("⚠ %d known in %s", len(advs), p.Version)))
		if fix := fixFor(advs, p.Version); fix != "" {
			parts = append(parts, green().Render("fixed in "+fix))
		}
	default:
		parts = append(parts, green().Render("✓ no known advisories"))
	}
	if deps > 0 {
		parts = append(parts, orange().Render(fmt.Sprintf("◆ %d in deps", deps)))
	}
	return strings.Join(parts, faint().Render(" · "))
}

func fixFor(advs []vuln.Advisory, version string) string {
	best := ""
	for _, a := range advs {
		f := a.FixedAfter(version)
		if f == "" {
			return ""
		}
		if vuln.CompareFor(a.Ecosystem, f, best) > 0 {
			best = f
		}
	}
	return best
}

func (m model) depList() []provider.Dep {
	p, ok := m.current()
	if !ok || p.Source == "skills" || m.isCandidate(p) || m.activeTab() != tabInfo {
		return nil
	}
	if d := m.deps[cacheKey(p)]; d != nil && d.done && d.err == nil {
		return d.val
	}
	return nil
}

type depPopup struct {
	pkg provider.Package
	dep provider.Dep
	top int
}

func (m *model) openDep(i int) {
	p, _ := m.current()
	if d, ok := at(m.depList(), i); ok {
		m.depPop, m.sel = &depPopup{pkg: p, dep: d}, nil
	}
}

func (m model) depAdvisories(p provider.Package, d provider.Dep) ([]vuln.Advisory, bool) {
	q, ok := provider.DepQuery(p, d)
	if !ok {
		return nil, false
	}
	_, checked := m.db.Checked[q.Key()]
	return m.db.For(q), checked
}

func (m model) depPopTitle() string {
	p, d := m.depPop.pkg, m.depPop.dep
	advs, _ := m.depAdvisories(p, d)
	title := "◆ " + d.Name + " " + d.Version
	switch n := len(advs); {
	case n == 1:
		title += " · 1 advisory"
	case n > 1:
		title += fmt.Sprintf(" · %d advisories", n)
	}
	return title
}

// A dependency is clean only once osv.dev has answered for that very version.
func (m model) depPopView() []line {
	inner := popupText(m.depRect()).w
	p, d := m.depPop.pkg, m.depPop.dep
	advs, checked := m.depAdvisories(p, d)
	_, asked := provider.DepQuery(p, d)
	var lines []line
	for _, a := range advs {
		if len(lines) > 0 {
			lines = append(lines, line{}, row(faint().Render(" "+strings.Repeat("─", max(inner-2, 0)))), line{})
		}
		lines = append(lines, row(" "+accent().Render(a.ID)))
		lines = append(lines, m.advisoryDetail(a, "", d.Version, "", inner)...)
	}
	switch {
	case len(lines) > 0:
	case provider.Ecosystem(p) == "":
		lines = plain("", faint().Render(" OSV has no data for "+p.Source+", so kho can't check "+d.Name+"."))
	case checked:
		lines = plain("", green().Render(" ✓ No known advisories for "+d.Name+" "+d.Version))
	case !provider.Released(d.Version):
		lines = plain("", faint().Render(" "+d.Name+" has no release version to check on osv.dev."))
	case !asked:
		lines = plain("", faint().Render(" kho doesn't check "+p.Source+" dependencies on osv.dev, so "+d.Name+" isn't checked."))
	default:
		lines = m.unchecked(d.Name)
	}
	return wrapLines(lines, inner)
}

func (m model) unchecked(name string) []line {
	again := faint().Render(" R checks again.")
	switch {
	case m.scanning > 0:
		return plain("", " "+m.spin()+faint().Render(" checking osv.dev…"))
	case m.securityErr() != nil:
		return plain("", red().Render(" security check failed: "+m.securityErr().Error()), again)
	}
	return plain("", faint().Render(" "+name+" isn't checked yet."), again)
}

func (m model) depLines(p provider.Package, inner int) []line {
	d := m.deps[cacheKey(p)]
	switch {
	case d == nil || !d.done:
		return plain(m.spin() + faint().Render(" loading…"))
	case d.err != nil:
		return plain(red().Render(" " + d.err.Error()))
	case len(d.val) == 0:
		return plain(faint().Render(" no dependencies"))
	}
	nameW := max(inner-24, 12)
	var lines []line
	for _, dep := range d.val {
		mark := faint().Render("·")
		if dep.Direct {
			mark = accent().Render("•")
		}
		text := fmt.Sprintf(" %s %s %s", mark, pad(dep.Name, nameW), faint().Render(dep.Version))
		if advs, _ := m.depAdvisories(p, dep); len(advs) > 0 {
			text = fmt.Sprintf(" %s %s %s %s", red().Render("⚠"), pad(dep.Name, nameW), dep.Version, red().Render(fmt.Sprintf("%d vuln", len(advs))))
		}
		lines = append(lines, row(text))
	}
	return lines
}

func (m model) versionLines(p provider.Package, inner int) []line {
	v := m.versions[cacheKey(p)]
	switch {
	case v == nil || !v.done:
		return plain(" " + m.spin() + faint().Render(" loading versions…"))
	case v.err != nil:
		return plain(red().Render(" " + v.err.Error()))
	case len(v.val) == 0:
		return plain(faint().Render(" no versions published"))
	}
	eco, name := provider.Ecosystem(p), provider.OSVName(p)
	known := m.db.Known(eco, name)
	history := eco != "" && m.db.HistoryFresh(eco, name, now())
	if p.Source == "brew" {
		known, history = m.brewKnown(p)
	}
	verW := max(min(inner-36, 22), 10)
	lines := plain("  " + faint().Bold(true).Render(pad("VERSION", verW)+" "+pad("DATE", 10)+" NOTES  SECURITY"))
	for _, r := range v.val {
		if r.Version == "" {
			continue
		}
		date := ""
		if !r.Date.IsZero() {
			date = r.Date.Format("2006-01-02")
		}
		notes := "      "
		if strings.TrimSpace(r.Notes) != "" {
			notes = cyan().Render("≡ yes ")
		}
		var tags []string
		affected := 0
		for _, a := range known {
			if a.Affects(r.Version) {
				affected++
			}
		}
		switch {
		case affected > 0:
			tags = append(tags, red().Render(fmt.Sprintf("⚠ %d", affected)))
		case history && p.Version != "" && vuln.Compare(vuln.Clean(r.Version), provider.BrewVersion(vuln.Clean(p.Version))) > 0:
			tags = append(tags, green().Render("✓ safe"))
		}
		if p.Version != "" && provider.TagVersion(r.Version) == provider.TagVersion(p.Version) {
			tags = append(tags, pill("installed", th.green))
		}
		lines = append(lines, row("  "+pad(printable(r.Version), verW)+" "+pad(faint().Render(date), 10)+" "+notes+" "+strings.Join(tags, " ")))
	}
	if m.isCandidate(p) && (p.Source == "brew" || p.Source == "cask") && len(v.val) > 1 && p.Latest != "" {
		lines = append(lines, line{text: faint().Render(" Homebrew installs only " + printable(p.Latest) + "; older rows are its source repo's releases.")})
	}
	return lines
}

// Homebrew reports only what affects one version. A newer release is called
// safe only when every finding carries the span it ends at.
func (m model) brewKnown(p provider.Package) ([]vuln.Advisory, bool) {
	known := m.vulns[pkgKey(p)]
	if m.isCandidate(p) {
		known, _ = m.brewCandidate(p)
	}
	spanned := len(known) > 0
	for _, a := range known {
		if len(a.Ranges) == 0 {
			spanned = false
		}
	}
	return known, spanned
}

func (m model) changelogLines(p provider.Package, inner int) []line {
	r, ok := at(m.currentVersions(), m.sideCursor)
	if !ok {
		return nil
	}
	var lines []line
	eco, name := provider.Ecosystem(p), provider.OSVName(p)
	known := m.db.Known(eco, name)
	if p.Source == "brew" {
		known, _ = m.brewKnown(p)
	}
	for _, a := range known {
		if a.Affects(r.Version) {
			lines = append(lines, line{text: " " + severityPill(a.Severity) + " " + red().Render(a.ID) + " " + faint().Render(a.Summary), url: a.URL()})
		}
	}
	if len(lines) > 0 {
		lines = append(lines, line{})
	}
	switch {
	case strings.TrimSpace(r.Notes) != "":
		lines = append(lines, plain(m.md.render(r.Notes, inner)...)...)
	case r.URL != "":
		lines = append(lines,
			line{text: " " + yellow().Render("No changelog found for "+r.Version+".")},
			line{},
			line{text: " Open the release page in your browser?"},
			line{text: " " + link(r.URL).Render(r.URL), url: r.URL},
			line{text: " " + accent().Render("y") + faint().Render(" open the page  ") + accent().Render("↑↓") + faint().Render(" another version")},
		)
	default:
		lines = append(lines, line{text: faint().Render(" No changelog or release page found for " + r.Version + ".")})
	}
	return lines
}

type securityEntry struct {
	adv vuln.Advisory
	dep string
}

func (m model) securityEntries() []securityEntry {
	p, ok := m.current()
	if !ok {
		return nil
	}
	if m.isCandidate(p) {
		// A package without an installation has no version of its own, so the
		// tab lists what affects the newest version the registry knows.
		version := p.Latest
		var es []securityEntry
		if p.Source == "brew" {
			advs, _ := m.brewCandidate(p)
			for _, a := range advs {
				es = append(es, securityEntry{adv: a})
			}
			return es
		}
		for _, a := range m.db.Known(provider.Ecosystem(p), provider.OSVName(p)) {
			if version == "" || a.Affects(version) {
				es = append(es, securityEntry{adv: a})
			}
		}
		return es
	}
	var es []securityEntry
	for _, a := range m.vulns[pkgKey(p)] {
		es = append(es, securityEntry{adv: a})
	}
	for _, da := range m.depVulns[pkgKey(p)] {
		es = append(es, securityEntry{adv: da.adv, dep: da.dep.Name + "@" + da.dep.Version})
	}
	return es
}

func (m model) securityLines(p provider.Package, inner int) []line {
	if m.isCandidate(p) {
		return m.candidateSecurityLines(p, inner)
	}
	q, ok := securityQuery(p)
	if !ok || m.coverage(p) != "" {
		why := m.coverage(p)
		if why == "" {
			why = "OSV has no data for " + p.Source
		}
		return plain("", faint().Render(" 🛡  Not covered: "+why), faint().Render("    so kho can't check this one yet."))
	}
	es := m.securityEntries()
	if len(es) == 0 {
		if _, checked := m.db.Checked[q.Key()]; !checked {
			return m.unchecked(p.Name)
		}
		by := " on osv.dev"
		if p.Source == "dnf" {
			by = " in Fedora's updates"
		}
		if p.Source == "brew" {
			by = " by Homebrew"
		}
		return plain("", green().Render(" ✓ No known advisories for "+p.Version), faint().Render(" checked "+ago(m.db.Checked[q.Key()])+by))
	}
	return m.fixTable(es, func(e securityEntry) string {
		if e.dep != "" {
			_, version, _ := strings.Cut(e.dep, "@")
			return version
		}
		return p.Version
	})
}

func (m model) fixTable(es []securityEntry, versionOf func(securityEntry) string) []line {
	lines := plain("  " + faint().Bold(true).Render(pad("SEV", 6)+" "+pad("ID", 20)+" FIX"))
	for _, e := range es {
		text := "  " + severityPill(e.adv.Severity) + " " + pad(e.adv.ID, 20) + " " + fixLabel(e.adv, versionOf(e))
		if e.dep != "" {
			text += faint().Render(" via " + e.dep)
		}
		lines = append(lines, row(text))
	}
	return lines
}

// "> x" means only the last affected version is known, so anything after it is clear.
func fixLabel(a vuln.Advisory, version string) string {
	if f := a.FixedAfter(version); f != "" {
		return green().Render("≥ " + f)
	}
	if c := a.ClearAfter(version); c != "" {
		return green().Render("> " + c)
	}
	return red().Render("no fix yet")
}

func (m model) candidateSecurityLines(p provider.Package, inner int) []line {
	eco, name := provider.Ecosystem(p), provider.OSVName(p)
	version := p.Latest
	if p.Source == "brew" {
		advs, why := m.brewCandidate(p)
		switch {
		case why == "checking with Homebrew…":
			return plain(" " + m.spin() + faint().Render(" "+why))
		case why != "":
			return plain("", faint().Render(" 🛡  "+why))
		case len(advs) == 0:
			return plain("", green().Render(" ✓ No known advisories for "+printable(version)), faint().Render(" checked by Homebrew"))
		}
		return m.fixTable(m.securityEntries(), func(securityEntry) string { return version })
	}
	if eco == "" {
		return plain("", faint().Render(" 🛡  OSV has no data for "+p.Source+","), faint().Render("    so kho can't check this one yet."))
	}
	hkey := eco + "/" + name
	if !m.db.HistoryFresh(eco, name, now()) {
		if m.advising[hkey] || m.scanning > 0 {
			return plain(" " + m.spin() + faint().Render(" checking advisories…"))
		}
		return m.unchecked(p.Name)
	}
	es := m.securityEntries()
	if len(es) == 0 {
		label := version
		if label == "" {
			label = "the newest version"
		}
		return plain("", green().Render(" ✓ No known advisories for "+label), faint().Render(" checked "+ago(m.db.HistoryAt[hkey])+" on osv.dev"))
	}
	return m.fixTable(es, func(securityEntry) string { return version })
}

func (m model) advisoryLines(p provider.Package, inner int) []line {
	e, ok := at(m.securityEntries(), m.sideCursor)
	if !ok {
		return nil
	}
	version, latest := p.Version, p.Latest
	if m.isCandidate(p) {
		version = p.Latest
	}
	if e.dep != "" {
		_, version, _ = strings.Cut(e.dep, "@")
		latest = ""
	}
	lines := m.advisoryDetail(e.adv, e.dep, version, latest, inner)
	if fix := m.projectFix(p); fix != "" {
		where := ""
		if d := dirOf(p.Lockfile); d != "" {
			where = " in " + d
		}
		fixLine := field("fix", accent().Render(fix)+faint().Render(where+" · c copies it"), "")
		lines = append(lines[:2], append([]line{fixLine}, lines[2:]...)...)
	}
	return lines
}

func (m model) advisoryDetail(a vuln.Advisory, through, version, latest string, inner int) []line {
	lines := plain(" " + severityPill(a.Severity) + " " + bold().Render(ansi.Truncate(a.Summary, inner-10, "…")))
	lines = append(lines, line{})
	if through != "" {
		lines = append(lines, field("through", through, ""))
	}
	fix := red().Render("no fix published yet")
	if c := a.ClearAfter(version); c != "" && a.FixedAfter(version) == "" {
		fix = green().Render("after " + c)
		if latest != "" && !a.Affects(latest) {
			fix += faint().Render(" · latest " + latest + " is clear")
		}
	}
	if f := a.FixedAfter(version); f != "" {
		fix = green().Render(f)
		if latest != "" {
			if a.Affects(latest) {
				fix += red().Render(" · latest " + latest + " is still affected")
			} else {
				fix += faint().Render(" · latest " + latest + " is clear")
			}
		}
	}
	lines = append(lines, field("affects", version, ""), field("fixed in", fix, ""))
	if !a.Published.IsZero() {
		lines = append(lines, field("published", a.Published.Format("2006-01-02"), ""))
	}
	if len(a.Aliases) > 0 {
		lines = append(lines, field("aliases", strings.Join(a.Aliases, ", "), ""))
	}
	lines = append(lines, field("details", link(a.URL()).Render(a.URL()), a.URL()), line{})
	return append(lines, plain(m.md.render(a.Details, inner)...)...)
}

func (m model) auditLines(p provider.Package) []line {
	if p.Repo == "" {
		return plain("", faint().Render(" 🛡  skills.sh audits only cover skills"), faint().Render("    installed from GitHub."))
	}
	page := vuln.SkillPage(p.Repo, p.Name)
	a, ok := m.audit(p)
	if !ok {
		return []line{{}, {text: faint().Render(" No audit found on skills.sh yet.")}, {text: " " + link(page).Render(page), url: page}}
	}
	alerts := fmt.Sprintf("%d alerts", a.SocketAlerts)
	if a.SocketAlerts == 1 {
		alerts = "1 alert"
	}
	lines := []line{
		{text: " " + accent().Render("🛡 Security audits") + faint().Render(" from skills.sh")},
		{},
		{text: " " + pad("Gen Agent Trust Hub", 22) + verdictPill(vuln.Verdict(a.Gen)) + faint().Render(" "+a.Gen)},
		{text: " " + pad("Socket", 22) + verdictPill(vuln.Verdict(a.Socket)) + faint().Render(" "+alerts)},
		{text: " " + pad("Snyk", 22) + verdictPill(vuln.Verdict(a.Snyk)) + faint().Render(" "+a.Snyk)},
		{},
	}
	if !a.Analyzed.IsZero() {
		lines = append(lines, field("analyzed", a.Analyzed.Format("2006-01-02"), ""))
	}
	return append(lines, field("report", link(page).Render(page), page))
}

func (m model) skillMetaLines(p provider.Package) []line {
	d := m.docs[cacheKey(p)]
	switch {
	case d == nil || !d.done:
		return plain(m.spin() + faint().Render(" loading…"))
	case d.err != nil:
		return plain(red().Render(" " + d.err.Error()))
	}
	lines := plain(" " + icon("skills") + " " + accent().Render(p.Name))
	lines = append(lines, line{})
	for _, kv := range d.val.Meta {
		if kv[1] != "" {
			lines = append(lines, field(kv[0], kv[1], ""))
		}
	}
	return append(lines, field("files", strings.Join(d.val.Files, "  "), ""))
}

func (m model) skillDocView(p provider.Package, inner int) []line {
	d := m.docs[cacheKey(p)]
	switch {
	case d == nil:
		// The debounce timer is still running, so there is nothing to spin
		// yet; saying loading is honest until the read starts.
		return plain(faint().Render(" loading SKILL.md…"))
	case !d.done:
		return plain(m.spin() + faint().Render(" loading SKILL.md…"))
	case d.err != nil:
		return plain(red().Render(" " + d.err.Error()))
	case strings.TrimSpace(d.val.Body) == "":
		return plain(faint().Render(" this SKILL.md has no body"))
	}
	return plain(m.md.render(d.val.Body, inner)...)
}

func (m model) readmeLines(p provider.Package, inner int) []line {
	d := m.docs[cacheKey(p)]
	switch {
	case d == nil || !d.done:
		return plain(m.spin() + faint().Render(" loading…"))
	case d.err != nil:
		return plain(red().Render(" " + d.err.Error()))
	case d.val.Readme == "":
		lines := plain("", faint().Render(" 📭 This skill has no README.md."))
		if p.Repo != "" {
			u := repoURL(p.Repo)
			lines = append(lines, line{text: faint().Render(" The repo may have one: ") + link(u).Render(u), url: u})
		}
		return lines
	}
	return plain(m.md.render(d.val.Readme, inner)...)
}

func linkState(l provider.SkillLink) string {
	switch {
	case l.Kind == provider.LinkSymlink && l.Own:
		return green().Render("🔗 linked")
	case l.Kind == provider.LinkSymlink:
		return yellow().Render("⚠ broken")
	case l.Kind == provider.LinkCopy && l.Own:
		return cyan().Render("📁 copy")
	case l.Kind == provider.LinkCopy:
		return yellow().Render("⚠ no SKILL.md")
	case l.Shared:
		return faint().Render("≈ shared")
	}
	return faint().Render("· none")
}

// The Links tab draws and acts on these rows, so enter always works on the row on screen.
func (m *model) readLinks() {
	p, _ := m.current()
	if pkgKey(p) == m.linksOf {
		return
	}
	m.links, m.linksOf = nil, pkgKey(p)
	if p.Source == "skills" {
		m.links = skillLinks(p, m.allAgents)
	}
}

func installed(links []provider.SkillLink) []provider.SkillLink {
	var out []provider.SkillLink
	for _, l := range links {
		if l.Installed {
			out = append(out, l)
		}
	}
	return out
}

func agentName(l provider.SkillLink) string { return cmp.Or(l.Display, l.Agent) }

// A harness that isn't installed is marked as such, so the reason it is lower
// is on screen. A link in one of those is what the harness finds once it is
// installed, and enter still removes it.
func linkLines(links []provider.SkillLink) []line {
	lines := []line{row("  " + faint().Bold(true).Render(pad("AGENT", 16)+" "+pad("STATE", 15)+" PATH"))}
	for _, l := range links {
		state := linkState(l)
		if !l.Installed {
			state = faint().Render("· not installed")
		}
		lines = append(lines, row("  "+pad(agentName(l), 16)+" "+pad(state, 15)+" "+faint().Render(tilde(l.Path))))
	}
	return lines
}

func (m model) linkDetail(p provider.Package) []line {
	l, ok := at(m.links, m.sideCursor)
	if !ok {
		return nil
	}
	name := agentName(l)
	lines := []line{field("path", tilde(l.Path), ""), field("skill", tilde(provider.RealPath(p)), ""), {}}
	say := func(s string) { lines = append(lines, line{text: faint().Render(" " + s)}) }
	if !l.Installed && !l.CanLink() {
		say(name + " isn't installed yet.")
	}
	switch {
	case l.CanLink():
		if !l.Installed {
			say(name + " isn't installed yet; the link waits for it.")
		}
		lines = append(lines, line{text: " " + accent().Render("enter") + faint().Render(" links it into "+name+"'s own folder.")})
	case l.Kind == provider.LinkSymlink:
		if l.Target != "" {
			lines = append(lines, field("points to", tilde(l.Target), ""), line{})
		}
		switch {
		case !l.Own:
			say("This link leads to no SKILL.md, so " + name + " doesn't load the skill from it.")
			if l.Shared {
				if l.Installed {
					say(name + " still sees the skill through ~/.agents/skills.")
				} else {
					say(name + " sees the skill through ~/.agents/skills once installed.")
				}
			}
		case l.Shared && l.Installed:
			say(name + " also reads ~/.agents/skills, so it loads this skill twice.")
		case l.Shared:
			say(name + " also reads ~/.agents/skills, so once installed it would load this skill twice.")
		}
		lines = append(lines, line{text: " " + accent().Render("enter") + faint().Render(" removes this link. The skill's files stay where they are.")})
	case l.Kind == provider.LinkCopy && l.Own:
		say("A copied folder, not a link. kho won't delete it.")
	case l.Kind == provider.LinkCopy:
		say("A folder with no SKILL.md, so " + name + " doesn't load the skill from it. kho won't delete it.")
	case l.Kind == provider.LinkNoFolder && l.Shared && l.Installed:
		say(name + " reads ~/.agents/skills directly, so it always sees this skill.")
	case l.Kind == provider.LinkNoFolder && l.Shared:
		say(name + " reads ~/.agents/skills directly, so it sees this skill once installed.")
	case l.Kind == provider.LinkNoFolder:
		say(name + " reads only ~/.agents/skills, and this skill isn't there.")
	case l.Installed:
		say(name + " already sees it through ~/.agents/skills, so there is nothing to link.")
	default:
		say(name + " will see it through ~/.agents/skills once installed, so there is nothing to link.")
	}
	return lines
}

func (m model) skillScope() bool {
	r := m.curRow()
	return r.kind == rowProvider && r.name == "skills"
}

// A skill installed from a local folder has a path here instead; the path itself is on Info.
func skillFrom(p provider.Package) string {
	repo := p.Repo
	if repo == "" {
		repo = p.Origin
	}
	switch {
	case strings.HasPrefix(repo, "/"), strings.HasPrefix(repo, "~"):
		return "local"
	case repo != "":
		return repo
	}
	return p.Source
}

func (m model) curIsSkill() bool {
	p, ok := m.current()
	return ok && p.Source == "skills"
}
