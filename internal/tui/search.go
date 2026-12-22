package tui

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/vuon9/kho/internal/provider"
	"github.com/vuon9/kho/internal/registry"
	"github.com/vuon9/kho/internal/vuln"
)

// Prompt and results live in m.search and never touch the installed list's
// counts, filters or security index.
const (
	modePrompt = iota
	modeResults
)

const (
	// One busy registry can't bury the others. The help screen states the limit.
	searchLimit   = provider.DefaultSearchLimit
	searchMinLen  = 2
	searchTimeout = 20 * time.Second
)

// Nothing fetches until enter.
type searchState struct {
	mode int
	// scope is the rail row's key, so a search never follows a row switch.
	scope string
	// draft is what typing edits; query is what results were asked for.
	draft   string
	query   string
	editing bool
	// gen names one search, so an answer for an older one is dropped.
	gen      int
	busy     bool
	finding  bool
	asks     []string
	answered map[string]bool
	errs     map[string]string
	// Version stays empty until the row is installed: a search never turns an
	// installed package into a candidate or the other way round by itself.
	rows []provider.Package
	// Docker Hub's answer, when the search is from the machine images row.
	hub         []registry.HubRepo
	installed   map[string]string
	started     time.Time
	took        time.Duration
	savedCursor int
	savedOffset int
	// Where the results were when n hid them.
	resultCursor      int
	resultOffset      int
	installedName     string
	installedProvider string
}

type searchMsg struct {
	scope   string
	gen     int
	manager string
	pkgs    []provider.Package
	repos   []registry.HubRepo
	err     error
	// A name lookup for a manager without keyword search, where "not found"
	// reads as no match rather than as a failed source.
	exact bool
}

type findMsg struct {
	scope   string
	gen     int
	manager string
	source  string
	name    string
	pkg     provider.Package
	err     error
}

func (m model) inPrompt() bool  { return m.search != nil && m.search.mode == modePrompt }
func (m model) inResults() bool { return m.search != nil && m.search.mode == modeResults }

func (m model) searchWorking() bool {
	return m.search != nil && (m.search.busy || m.search.finding)
}

// pipx and uv have only an exact-name lookup; mise is deferred.
func (m model) providerCanSearch(name string) bool {
	p := m.provider(name)
	if p == nil {
		return false
	}
	if _, ok := p.(provider.Searcher); ok {
		return true
	}
	_, ok := p.(provider.Finder)
	return ok
}

func (m model) providerHasKeywordSearch(name string) bool {
	p := m.provider(name)
	if p == nil {
		return false
	}
	_, ok := p.(provider.Searcher)
	return ok
}

// Ignored off the machine's own panels: kho never changes a project. The
// machine images row searches Docker Hub.
func (m *model) openSearch() {
	r := m.curRow()
	if r.kind != rowAll && r.kind != rowProvider && r.kind != rowMachineImages {
		return
	}
	if r.kind == rowProvider && !m.providerCanSearch(r.name) {
		m.notice = r.name + " can't search yet"
		return
	}
	// A filter that matches nothing installed is newer than shelved results, so
	// it is what gets searched.
	if st := m.shelved[r.key]; st != nil && (m.filter() == "" || m.filter() == st.query) {
		delete(m.shelved, r.key)
		st.savedCursor, st.savedOffset = m.cursor, m.offset
		m.search = st
		m.cursor, m.offset = st.resultCursor, st.resultOffset
		m.focus, m.notice = focusTable, ""
		return
	}
	m.search = &searchState{
		mode: modePrompt, scope: r.key, draft: m.filter(),
		savedCursor: m.cursor, savedOffset: m.offset,
	}
	m.focus = focusTable
	m.notice = ""
}

func (m model) searchScopeLabel() string {
	switch m.curRow().kind {
	case rowAll:
		return "every package manager"
	case rowMachineImages:
		return hubName
	}
	return m.curRow().name
}

func (m model) searchBar() string {
	st := m.search
	w := max(m.layout().tableW-2, 12)
	cursor := ""
	prefix := " " + searchTone().Render("⌕ search ")
	hint := ""
	switch {
	case st.mode == modePrompt:
		cursor = searchTone().Render("▏")
		switch utf8.RuneCountInString(strings.TrimSpace(st.draft)) {
		case 0:
			hint = faint().Render("a name or keyword")
			if m.hubScope() {
				hint = faint().Render("an image name, keyword or Docker Hub link")
			}
		case 1:
			hint = faint().Render("  type one more character")
		}
	case st.editing:
		cursor = searchTone().Render("▏")
	}
	return fitBar(prefix, st.draftOrQuery(), cursor, hint, w)
}

func (st *searchState) draftOrQuery() string {
	if st.mode == modePrompt || st.editing {
		return st.draft
	}
	return st.query
}

// Cuts the head, not the tail, so the characters just typed stay visible.
func fitBar(prefix, text, cursor, hint string, w int) string {
	width := lipgloss.Width(prefix) + lipgloss.Width(cursor) + lipgloss.Width(hint)
	room := w - width
	if room < 1 {
		return ansi.Truncate(prefix+cursor+hint, w, "…")
	}
	if lipgloss.Width(text) > room {
		runes := []rune(text)
		keep := room - 1
		if keep < 0 {
			keep = 0
		}
		text = "…" + string(runes[max(len(runes)-keep, 0):])
	}
	return prefix + text + cursor + hint
}

func (m *model) submitSearch() tea.Cmd {
	st := m.search
	q := strings.TrimSpace(st.draft)
	switch n := utf8.RuneCountInString(q); {
	case n == 0:
		m.notice = "type a name to search"
		return nil
	case n < searchMinLen:
		m.notice = "type one more character"
		return nil
	}
	keep := st.mode == modeResults && len(st.rows)+len(st.hub) > 0
	st.gen++
	st.mode, st.query, st.draft, st.editing = modeResults, q, q, false
	st.errs = map[string]string{}
	st.answered = map[string]bool{}
	st.asks, st.took = nil, 0
	st.busy, st.finding = true, false
	st.installedName, st.installedProvider = "", ""
	st.started = now()
	if !keep {
		st.rows, st.hub, m.cursor, m.offset = nil, nil, 0, 0
	}
	m.notice = ""
	return m.searchRun(st.gen, q)
}

func (m *model) searchRun(gen int, q string) tea.Cmd {
	st := m.search
	r := m.curRow()
	var cmds []tea.Cmd
	switch r.kind {
	case rowMachineImages:
		st.asks = append(st.asks, hubName)
		cmds = append(cmds, m.hubCmd(st.scope, gen, q))
	case rowAll:
		for _, p := range provider.Searchers(m.providers) {
			p := p
			st.asks = append(st.asks, p.Name())
			cmds = append(cmds, m.searchCmd(p, st.scope, gen, q))
		}
	case rowProvider:
		p := m.provider(r.name)
		if p == nil {
			break
		}
		if _, ok := p.(provider.Searcher); ok {
			st.asks = append(st.asks, p.Name())
			cmds = append(cmds, m.searchCmd(p, st.scope, gen, q))
		} else if _, ok := p.(provider.Finder); ok {
			st.asks = append(st.asks, p.Name())
			cmds = append(cmds, m.exactCmd(p, r.name, st.scope, gen, q))
		}
	}
	if len(cmds) == 0 {
		st.busy = false
		return nil
	}
	return tea.Batch(cmds...)
}

func (m model) searchCmd(p provider.Provider, scope string, gen int, q string) tea.Cmd {
	s, name := p.(provider.Searcher), p.Name()
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), searchTimeout)
		defer cancel()
		pkgs, err := s.Search(ctx, q, searchLimit)
		return searchMsg{scope: scope, gen: gen, manager: name, pkgs: pkgs, err: err}
	}
}

func (m model) exactCmd(p provider.Provider, source, scope string, gen int, q string) tea.Cmd {
	f, name := p.(provider.Finder), p.Name()
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), searchTimeout)
		defer cancel()
		found, err := f.Find(ctx, source, q)
		if err != nil {
			return searchMsg{scope: scope, gen: gen, manager: name, err: err, exact: true}
		}
		return searchMsg{scope: scope, gen: gen, manager: name, pkgs: []provider.Package{found}, exact: true}
	}
}

// Results hidden with n still take their answers, so they are whole when n
// shows them again.
func (m *model) searchFor(scope string) *searchState {
	if m.search != nil && m.search.scope == scope {
		return m.search
	}
	return m.shelved[scope]
}

func (m *model) gotSearch(msg searchMsg) {
	st := m.searchFor(msg.scope)
	if st == nil || st.mode != modeResults || msg.gen != st.gen {
		return
	}
	st.answered[msg.manager] = true
	if msg.manager == hubName {
		if msg.err != nil {
			st.errs[hubName] = msg.err.Error()
		} else {
			st.hub = msg.repos[:min(len(msg.repos), searchLimit)]
		}
		st.busy, st.took = false, now().Sub(st.started)
		if st == m.search {
			m.cursor = min(m.cursor, max(len(st.hub)-1, 0))
		}
		return
	}
	// A refinement keeps the other managers' rows and replaces this manager's,
	// so an old answer never sits beside a new one.
	st.rows = rowsWithoutManager(st.rows, msg.manager)
	if msg.err != nil && !msg.exact {
		st.errs[msg.manager] = msg.err.Error()
	} else {
		pkgs := msg.pkgs
		if len(pkgs) > searchLimit {
			pkgs = pkgs[:searchLimit]
		}
		for _, p := range pkgs {
			if p.Name == "" || p.Source == "" {
				continue
			}
			st.rows = append(st.rows, p)
		}
	}
	// Keep the panels in their rail order whatever order the answers arrived:
	// a manager's own order inside that is untouched.
	sort.SliceStable(st.rows, func(i, j int) bool {
		return m.providerIndex(providerOfSource(st.rows[i].Source)) <
			m.providerIndex(providerOfSource(st.rows[j].Source))
	})
	if len(st.answered) >= len(st.asks) {
		st.busy = false
		st.took = now().Sub(st.started)
	}
}

// A manager can serve more than one source, as brew does for casks.
func rowsWithoutManager(rows []provider.Package, manager string) []provider.Package {
	out := rows[:0]
	for _, p := range rows {
		if providerOfSource(p.Source) != manager {
			out = append(out, p)
		}
	}
	return out
}

func (m model) providerIndex(name string) int {
	for i, p := range m.providers {
		if p.Name() == name {
			return i
		}
	}
	return len(m.providers)
}

// Some managers' search does not return the newest version.
func (m *model) gotFind(msg findMsg) {
	st := m.searchFor(msg.scope)
	if st == nil || st.mode != modeResults || msg.gen != st.gen {
		return
	}
	st.finding = false
	if msg.err != nil {
		// One row's lookup failing says nothing about the manager's search.
		m.notice = "no newest version for " + printable(msg.name) + ": " + shortReason(msg.err.Error())
		return
	}
	for i := range st.rows {
		p := &st.rows[i]
		if p.Source != msg.source || p.Name != msg.name {
			continue
		}
		for _, v := range []struct {
			to   *string
			from string
		}{
			{&p.Latest, msg.pkg.Latest}, {&p.Desc, msg.pkg.Desc}, {&p.Homepage, msg.pkg.Homepage},
			{&p.Repo, msg.pkg.Repo}, {&p.Origin, msg.pkg.Origin}, {&p.Entry, msg.pkg.Entry},
		} {
			if *v.to == "" {
				*v.to = v.from
			}
		}
	}
}

func (m model) searchPending() []string {
	st := m.search
	if st == nil {
		return nil
	}
	var out []string
	for _, name := range st.asks {
		if !st.answered[name] {
			out = append(out, name)
		}
	}
	return out
}

func (m model) searchAnswers() int {
	st := m.search
	if st == nil {
		return 0
	}
	n := 0
	for _, name := range st.asks {
		if st.answered[name] {
			n++
		}
	}
	return n
}

func (m model) searchTitle() string {
	st := m.search
	r := m.curRow()
	title := icon(r.icon) + " " + r.name + " · search · "
	switch {
	case st.busy && len(st.rows) == 0:
		return title + m.spin() + " searching…"
	case st.busy && r.kind == rowAll:
		return fmt.Sprintf("%s%s %d of %d sources answered", title, m.spin(), m.searchAnswers(), len(st.asks))
	case st.busy:
		return title + m.spin() + " searching…"
	}
	return title + resultCount(m.resultLen())
}

func (m model) resultLen() int {
	if m.hubScope() {
		return len(m.search.hub)
	}
	return len(m.search.rows)
}

func resultCount(n int) string {
	if n == 1 {
		return "1 result"
	}
	return fmt.Sprintf("%d results", n)
}

func (m model) searchStatusBar() string {
	st := m.search
	left := " " + pillOn(resultCount(m.resultLen())+" · "+m.searchScopeLabel(), th.subtle, th.selFg)
	var right []string
	switch {
	case st.busy:
		right = append(right, m.spin()+faint().Render(" searching "+strings.Join(m.searchPending(), ", ")+" "))
	case st.finding:
		right = append(right, m.spin()+faint().Render(" resolving the newest version "))
	case len(st.errs) > 0:
		for _, name := range sortedErrKeys(st.errs) {
			right = append(right, red().Render("⚠ "+name+": ")+faint().Render(shortReason(st.errs[name]))+" ")
		}
	}
	right = append(right, faint().Render("🎨 "+th.name+" "))
	tail := strings.Join(right, "")
	return left + strings.Repeat(" ", max(m.width-lipgloss.Width(left)-lipgloss.Width(tail), 1)) + tail
}

func shortReason(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return ansi.Truncate(s, 40, "…")
}

func sortedErrKeys(errs map[string]string) []string {
	out := make([]string, 0, len(errs))
	for name := range errs {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func (m model) resultColumns() []column {
	inner := m.layout().tableW - 4
	if m.skillScope() {
		// Skill names are short and the repo is what tells two rows apart, so
		// the name has a cap and FROM takes what it leaves. Status keeps room
		// for "not installed" first.
		statusW := min(max(inner/4, 14), 17)
		nameW := min(max(inner*3/10, 12), 20)
		fromW := max(inner-2-nameW-statusW, 10)
		if nameW+fromW+statusW+2 > inner {
			nameW = max(inner-2-fromW-statusW, 8)
		}
		return []column{{colName, nameW}, {colSource, fromW}, {colStatus, statusW}}
	}
	latestW := 8
	statusW := min(max(inner-2-8-10, 11), 18)
	nameW := max(inner-2-latestW-statusW, 8)
	return []column{{colName, nameW}, {colLatest, latestW}, {colStatus, statusW}}
}

func resultRow(cols []column, cells [5]string) string {
	var parts []string
	for _, c := range cols {
		parts = append(parts, pad(cells[c.id], c.width))
	}
	return strings.Join(parts, " ")
}

func (m model) searchLines() []string {
	if m.hubScope() {
		return m.hubLines()
	}
	cols := m.resultColumns()
	var head [5]string
	if m.skillScope() {
		head[colName], head[colSource], head[colStatus] = "NAME", "FROM", "STATUS"
	} else {
		head[colName], head[colLatest], head[colStatus] = "NAME", "LATEST", "STATUS"
	}
	lines := []string{"  " + faint().Bold(true).Render(resultRow(cols, head))}
	rows := m.searchRows()
	end := min(m.offset+m.layout().rows, len(rows))
	inner := m.layout().tableW - 2
	for i := m.offset; i < end; i++ {
		p := rows[i]
		name := printable(p.Name)
		if prefix := m.searchSourcePrefix(p); prefix != "" {
			name = faint().Render(printable(prefix)+"/") + name
		}
		latest := printable(p.Latest)
		if latest == "" {
			latest = "?"
		}
		var cells [5]string
		if m.skillScope() {
			cells[colName], cells[colSource], cells[colStatus] = name, printable(skillFrom(p)), m.searchStatusCell(p)
		} else {
			cells[colName], cells[colLatest], cells[colStatus] = name, latest, m.searchStatusCell(p)
		}
		line := "  " + resultRow(cols, cells)
		if i == m.cursor {
			line = selected(line, inner, m.focus == focusTable)
		}
		lines = append(lines, line)
	}
	lines = append(lines, m.searchHints(len(rows))...)
	return append(m.fitBody(lines), m.barRule(inner), m.searchBar())
}

func (m model) searchHints(n int) []string {
	st := m.search
	if n > 0 {
		return nil
	}
	out := []string{""}
	switch {
	case st.busy:
		pending := strings.Join(m.searchPending(), ", ")
		return append(out, " "+m.spin()+faint().Render(" searching "+pending+"…"))
	case len(st.asks) > 0 && len(st.errs) == len(st.asks):
		out = append(out, " "+red().Render("could not search any package manager"))
		for _, name := range sortedErrKeys(st.errs) {
			out = append(out, red().Render(" "+name+": "+shortReason(st.errs[name])))
		}
		return out
	}
	if r := m.curRow(); r.kind == rowProvider && !m.providerHasKeywordSearch(r.name) {
		return append(out, faint().Render(" no package named \""+printable(st.query)+"\" on "+exactNameWhere(r.name)))
	}
	out = append(out, faint().Render(" no packages match \""+printable(st.query)+"\""))
	if len(st.asks) > 0 {
		out = append(out, faint().Render(" searched "+strings.Join(st.asks, ", ")+" in "+tookText(st.took)))
	}
	for _, name := range sortedErrKeys(st.errs) {
		out = append(out, red().Render(" "+name+": "+shortReason(st.errs[name])))
	}
	if r := m.curRow(); r.kind == rowAll {
		if names := m.nameOnlyManagers(); len(names) > 0 {
			out = append(out, faint().Render(" "+joinWords(names)+" install by exact name only"))
		}
	}
	return out
}

func (m model) nameOnlyManagers() []string {
	var out []string
	for _, p := range m.providers {
		if _, ok := p.(provider.Searcher); ok {
			continue
		}
		if _, ok := p.(provider.Finder); ok {
			out = append(out, p.Name())
		}
	}
	return out
}

func joinWords(words []string) string {
	switch len(words) {
	case 0:
		return ""
	case 1:
		return words[0]
	}
	return strings.Join(words[:len(words)-1], ", ") + " and " + words[len(words)-1]
}

func exactNameWhere(manager string) string {
	switch manager {
	case "pipx", "uv", "pip":
		return "PyPI"
	case "bun", "pnpm", "yarn":
		return "the npm registry"
	case "go":
		return "the Go proxy"
	}
	return "its registry"
}

func tookText(d time.Duration) string {
	return fmt.Sprintf("%.1fs", d.Seconds())
}

// An installed hit resolves to the installed package, so its sidebar and
// status are today's.
func (m model) searchRows() []provider.Package {
	st := m.search
	if st == nil {
		return nil
	}
	out := make([]provider.Package, 0, len(st.rows))
	for _, p := range st.rows {
		if q, ok := m.searchInstalled(p); ok {
			if q.Latest == "" {
				q.Latest = p.Latest
			}
			if q.Desc == "" {
				q.Desc = p.Desc
			}
			if q.Homepage == "" {
				q.Homepage = p.Homepage
			}
			if q.Repo == "" {
				q.Repo = p.Repo
			}
			if q.Origin == "" {
				q.Origin = p.Origin
			}
			out = append(out, q)
			continue
		}
		out = append(out, p)
	}
	return out
}

func (m model) installedFor(p provider.Package) (provider.Package, bool) {
	for _, q := range m.pkgs[providerOfSource(p.Source)] {
		// A Homebrew tap result is named tap/name; the installed list says name.
		if q.Source != p.Source || (q.Name != p.Name && q.Origin+"/"+q.Name != p.Name) {
			continue
		}
		// Two repositories can publish a skill with the same display name, so
		// a skill is only the installed one when its repo matches too.
		if p.Source == "skills" && p.Repo != "" && q.Repo != "" && p.Repo != q.Repo {
			continue
		}
		return q, true
	}
	return provider.Package{}, false
}

// Falls back to the version kho just installed while the relist is still on
// its way.
func (m model) searchInstalled(p provider.Package) (provider.Package, bool) {
	if q, ok := m.installedFor(p); ok {
		return q, true
	}
	if m.search != nil && m.search.installed != nil {
		if v, ok := m.search.installed[pkgKey(p)]; ok {
			q := p
			q.Version = v
			return q, true
		}
	}
	return provider.Package{}, false
}

func (m model) isCandidate(p provider.Package) bool {
	if !m.inResults() {
		return false
	}
	_, installed := m.searchInstalled(p)
	return !installed
}

func (m model) otherInstall(p provider.Package) (provider.Package, bool) {
	for _, prov := range m.providers {
		for _, q := range m.pkgs[prov.Name()] {
			if q.Name == p.Name && q.Source != p.Source {
				return q, true
			}
		}
	}
	return provider.Package{}, false
}

func (m model) searchSourcePrefix(p provider.Package) string {
	r := m.curRow()
	if r.kind == rowProvider && p.Source == r.name {
		return ""
	}
	return p.Source
}

func (m model) searchStatusCell(p provider.Package) string {
	if m.isCandidate(p) {
		return faint().Render("· not installed")
	}
	switch {
	case p.Pinned && p.Outdated:
		return cyan().Render("⚑ newer " + printable(p.Version))
	case p.Outdated:
		return yellow().Render("↑ newer " + printable(p.Version))
	}
	return green().Render("✓ installed " + printable(p.Version))
}

// n in results goes back to the list and keeps them for the next n.
func (m *model) hideSearch() {
	st := m.search
	if st == nil || st.mode != modeResults {
		return
	}
	st.resultCursor, st.resultOffset = m.cursor, m.offset
	m.closeSearch()
	st.editing, st.installedName, st.installedProvider = false, "", ""
	m.keep(st)
}

// A panel switch keeps the results for that panel, and never shows them in another.
func (m *model) stashSearch() {
	if st := m.search; st != nil && st.mode == modeResults {
		st.resultCursor, st.resultOffset = m.cursor, m.offset
		st.editing = false
		m.keep(st)
	}
	m.search = nil
}

func (m *model) keep(st *searchState) {
	if m.shelved == nil {
		m.shelved = map[string]*searchState{}
	}
	m.shelved[st.scope] = st
}

// A row installed during the search is the one selected when results close.
// esc ends the search for good, so nothing is kept.
func (m *model) closeSearch() {
	st := m.search
	if st == nil {
		return
	}
	delete(m.shelved, st.scope)
	m.search = nil
	m.focus = focusTable
	if st.mode != modeResults {
		return
	}
	if st.installedName != "" {
		m.cursor, m.offset = 0, 0
		for i, p := range m.rows() {
			if providerOfSource(p.Source) == st.installedProvider && p.Name == st.installedName {
				m.cursor = i
				break
			}
		}
		m.focus = focusTable
		return
	}
	m.cursor, m.offset = st.savedCursor, st.savedOffset
}

// Resolving a missing newest version here is the row's first network step.
func (m *model) openResult() tea.Cmd {
	st := m.search
	if m.hubResults() {
		m.focus = focusSide
		return m.wantTags()
	}
	p, ok := m.current()
	if !ok {
		return nil
	}
	m.focus = focusSide
	if !m.isCandidate(p) {
		return nil
	}
	if st.finding {
		return nil
	}
	if p.Latest != "" {
		return nil
	}
	prov := m.provider(providerOfSource(p.Source))
	f, ok := prov.(provider.Finder)
	if !ok {
		return nil
	}
	st.finding = true
	scope, gen, source, name := st.scope, st.gen, p.Source, p.Name
	manager := providerOfSource(p.Source)
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), searchTimeout)
		defer cancel()
		found, err := f.Find(ctx, source, name)
		return findMsg{scope: scope, gen: gen, manager: manager, source: source, name: name, pkg: found, err: err}
	}
}

func (m *model) openCandidateHome() tea.Cmd {
	if r, ok := m.currentImg(); ok && m.hubResults() {
		if h, ok := m.hubCandidate(r); ok {
			return open(h.URL())
		}
	}
	p, ok := m.current()
	if !ok {
		return nil
	}
	if u := homeURL(p); u != "" {
		return open(u)
	}
	m.notice = "no homepage known for " + p.Name
	return nil
}

// Takes every key so machine actions stay off: kho changes the machine only
// from the installed list, or after the install dialog says yes.
func (m *model) pressSearch(key string, msg tea.KeyPressMsg) (tea.Cmd, bool) {
	st := m.search
	if st == nil {
		return nil, false
	}
	if st.mode == modePrompt || st.editing {
		switch key {
		case "esc":
			if st.mode == modePrompt {
				m.search = nil
			} else {
				st.editing, st.draft = false, st.query
			}
		case "enter":
			return m.submitSearch(), false
		case "backspace":
			st.draft = dropLastRune(st.draft)
		case "up":
			if st.mode == modePrompt {
				m.move("up")
			}
		case "down":
			if st.mode == modePrompt {
				m.move("down")
			}
		case "tab":
			m.focus = (m.focus + 1) % 3
		case "shift+tab":
			m.focus = (m.focus + 2) % 3
		case "left":
			m.focus = max(m.focus-1, focusRail)
		case "right":
			m.focus = min(m.focus+1, focusSide)
		default:
			if text := printableKey(msg); text != "" {
				st.draft += text
			}
		}
		return nil, false
	}
	switch key {
	case "q":
		return nil, true
	case "?":
		m.help, m.helpTop = true, 0
	case "t":
		m.setTheme(themeIndex() + 1)
	case "T":
		m.setTheme(themeIndex() - 1)
	case "esc":
		if m.focus == focusSide && m.sidePart == 1 {
			m.sidePart = 0
		} else {
			m.closeSearch()
		}
	case "/":
		st.editing, st.draft = true, st.query
	case "n":
		m.hideSearch()
	case "w":
		return m.openCandidateHome(), false
	case "enter":
		switch m.focus {
		case focusTable:
			return m.openResult(), false
		case focusRail:
			m.move("enter")
		default:
			m.moveSide("enter", 0)
		}
	case "tab":
		m.focus = (m.focus + 1) % 3
	case "shift+tab":
		m.focus = (m.focus + 2) % 3
	case "left", "h":
		m.focus = max(m.focus-1, focusRail)
	case "right", "l":
		m.focus = min(m.focus+1, focusSide)
	case "<":
		m.grow(-2)
	case ">":
		m.grow(2)
	case "{":
		m.moveSplit(-1)
	case "}":
		m.moveSplit(1)
	case "=":
		m.railW, m.sideW, m.split = 0, 0, 0
	case "1", "2", "3", "4", "5", "6":
		if i := int(key[0] - '1'); i < len(m.tabs()) {
			return m.tabTo(m.tabs()[i]), false
		}
	case "i":
		m.setTab(tabInfo)
	case "v":
		return m.tabTo(tabVersions), false
	case "a":
		m.setTab(tabSecurity)
	case "]":
		tabs := m.tabs()
		return m.tabTo(tabs[(indexOf(tabs, m.activeTab())+1)%len(tabs)]), false
	case "[":
		tabs := m.tabs()
		return m.tabTo(tabs[(indexOf(tabs, m.activeTab())+len(tabs)-1)%len(tabs)]), false
	case "J", "ctrl+d":
		m.scrollDetail(map[string]int{"J": 1, "ctrl+d": m.layout().bottomRows / 2}[key])
	case "K", "ctrl+u":
		m.scrollDetail(-map[string]int{"K": 1, "ctrl+u": m.layout().bottomRows / 2}[key])
	default:
		m.move(key)
	}
	return nil, false
}

func indexOf(s []int, v int) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return -1
}

func printableKey(msg tea.KeyPressMsg) string {
	if msg.Text == "" {
		return ""
	}
	for _, r := range msg.Text {
		if unicode.IsControl(r) {
			return ""
		}
	}
	return msg.Text
}

func dropLastRune(s string) string {
	runes := []rune(s)
	if len(runes) == 0 {
		return s
	}
	return string(runes[:len(runes)-1])
}

// Nothing here is read; the fields came with the search or the lookup that
// opened it.
func (m model) candidateInfoLines(p provider.Package, inner int) []line {
	lines := plain(" "+icon(providerOfSource(p.Source))+" "+accent().Render(printable(p.Name))+faint().Render(" · "+printable(p.Source)), "")
	add := func(label, value string) {
		if value == "" {
			return
		}
		lines = append(lines, field(label, value, ""))
	}
	addLink := func(label, value, url string) {
		if value == "" {
			return
		}
		lines = append(lines, line{label: label, text: link(url).Render(printable(value)), url: url, nowrap: false})
	}
	add("about", printable(p.Desc))
	latest := printable(p.Latest)
	if latest == "" {
		latest = "?"
	}
	add("latest", latest)
	status := "not installed"
	if q, ok := m.otherInstall(p); ok {
		status = "installed as " + q.Source + "/" + q.Name + " " + printable(q.Version)
	}
	add("status", status)
	if p.Source == "skills" {
		for i, note := range m.skillNoteLines(p) {
			label := "security"
			if i > 0 {
				label = " "
			}
			lines = append(lines, field(label, note, ""))
		}
	} else {
		add("security", m.candidateSecurity(p))
	}
	add("from", printable(p.Origin))
	if home := homeURL(p); home != "" {
		addLink("home", home, home)
	}
	if p.Repo != "" {
		u := repoURL(p.Repo)
		if u != homeURL(p) {
			addLink("repo", strings.TrimPrefix(u, "https://"), u)
		}
	}
	if runs := m.candidateRuns(p); runs != "" {
		lines = append(lines, field("runs", runs, ""))
	}
	return lines
}

type brewCheck struct {
	advs []vuln.Advisory
	note string
}

func (m *model) startBrewCheck(name string) tea.Cmd {
	m.brewChecks[name] = &lazy[brewCheck]{}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), searchTimeout)
		defer cancel()
		res, err := scanFormula(ctx, name)
		return brewCheckMsg{name: name, check: brewCheckOf(res, name), err: err}
	}
}

func brewCheckOf(res vuln.BrewResult, name string) brewCheck {
	short := name[strings.LastIndex(name, "/")+1:]
	var c brewCheck
	for _, f := range res.Findings {
		if f.Formula == short {
			c.advs = append(c.advs, f.Advisories...)
		}
	}
	_, unscanned := res.Unscanned[short]
	if res.Checked == 0 || unscanned || slices.Contains(res.Skipped, short) || slices.Contains(res.OutdatedWithoutSBOM, short) {
		c.note = "Homebrew could not match it to a source"
	}
	return c
}

func (m model) brewCandidate(p provider.Package) ([]vuln.Advisory, string) {
	c := m.brewChecks[p.Name]
	switch {
	case c == nil || !c.done:
		return nil, "checking with Homebrew…"
	case c.err != nil:
		return nil, "Homebrew could not check it: " + shortReason(c.err.Error())
	case c.val.note != "":
		return nil, c.val.note
	}
	return c.val.advs, ""
}

func (m model) candidateSecurity(p provider.Package) string {
	eco, name := provider.Ecosystem(p), provider.OSVName(p)
	if p.Source == "brew" {
		advs, why := m.brewCandidate(p)
		if why != "" {
			return faint().Render(why)
		}
		return affectsLine(len(advs), printable(p.Latest))
	}
	if eco == "" {
		return faint().Render("not covered: OSV has no data for " + p.Source)
	}
	version := p.Latest
	if version == "" {
		return faint().Render("not checked yet")
	}
	hkey := eco + "/" + name
	if !m.db.HistoryFresh(eco, name, now()) {
		if m.advising[hkey] || m.scanning > 0 {
			return faint().Render("checking advisories…")
		}
		return faint().Render("not checked yet")
	}
	affected := 0
	for _, a := range m.db.Known(eco, name) {
		if a.Affects(version) {
			affected++
		}
	}
	return affectsLine(affected, version)
}

func affectsLine(affected int, version string) string {
	switch {
	case affected == 1:
		return red().Render("⚠ 1 known advisory affects " + version)
	case affected > 1:
		return red().Render(fmt.Sprintf("⚠ %d known advisories affect %s", affected, version))
	}
	return green().Render("✓ no known advisories in " + version)
}

func (m model) candidateRuns(p provider.Package) string {
	version := p.Latest
	if version == "" {
		return faint().Render("resolve a version in Versions")
	}
	cmd, err := provider.InstallNewCmd(p, version)
	if err != nil {
		return faint().Render(err.Error())
	}
	return printable(strings.Join(cmd.Args, " "))
}

func (m *model) askInstallNew(p provider.Package, r provider.Release) {
	version := r.Version
	cmd, err := provider.InstallNewCmd(p, version)
	if err != nil {
		m.confirm = &confirm{title: "Can't install " + p.Name, lines: []string{err.Error()}}
		return
	}
	title := "＋ Install " + printable(p.Name)
	if p.Source == "skills" {
		lines := []string{
			bold().Render(printable(p.Name)) + "  " + faint().Render("not installed"),
			m.sourceLine(p),
			"",
			faint().Render("installs the newest commit from " + printable(p.Repo)),
			"",
		}
		lines = append(lines, m.skillNoteLines(p)...)
		lines = append(lines, "")
		if q, ok := m.otherInstall(p); ok {
			lines = append(lines, yellow().Render("⚠ "+p.Name+" is installed as "+q.Source+"/"+q.Name+" "+q.Version), "")
		}
		lines = append(lines, faint().Render("runs  ")+printable(strings.Join(cmd.Args, " ")), "",
			accent().Render("y")+faint().Render(" run it   ")+accent().Render("n")+faint().Render(" cancel")+m.scanDeeperHint(p))
		m.confirm = &confirm{title: title + "?", lines: lines, skill: &p,
			run: startInstall(title, cmd, m.log, installedMsg{provider: "skills", name: p.Name, version: provider.SkillNewest})}
		return
	}
	lines := []string{
		bold().Render(printable(p.Name)) + "  " + faint().Render("not installed") + faint().Render(" → ") + green().Render(printable(version)),
		m.sourceLine(p),
		"",
	}
	if q, ok := m.otherInstall(p); ok {
		lines = append(lines, yellow().Render("⚠ "+p.Name+" is installed as "+q.Source+"/"+q.Name+" "+q.Version), "")
	}
	if p.Latest != "" && provider.TagVersion(version) != provider.TagVersion(p.Latest) {
		lines = append(lines, yellow().Render("not the newest, latest is "+printable(p.Latest)), "")
	}
	if line := m.confirmAdvisory(p, version); line != "" {
		lines = append(lines, line, "")
	}
	if line := ageLine(r); line != "" {
		lines = append(lines, line, "")
	}
	lines = append(lines, faint().Render("runs  ")+printable(strings.Join(cmd.Args, " ")), "",
		accent().Render("y")+faint().Render(" run it   ")+accent().Render("n")+faint().Render(" cancel"))
	m.confirm = &confirm{title: title + "?", lines: lines,
		run: startInstall(title, cmd, m.log, installedMsg{provider: providerOfSource(p.Source), name: p.Name, version: version})}
}

func (m model) sourceLine(p provider.Package) string {
	word := map[string]string{
		"brew": "brew formula", "cask": "brew cask", "npm": "npm global",
		"bun": "bun global", "pnpm": "pnpm global", "yarn": "yarn global", "cargo": "crate", "gem": "Ruby gem",
		"composer": "composer global", "pipx": "pipx", "uv": "uv tool", "pip": "pip package", "go": "go module",
		"skills": "skills CLI",
	}[p.Source]
	if word == "" {
		word = p.Source
	}
	if p.Origin != "" {
		word += " · " + printable(p.Origin)
	}
	return faint().Render(word)
}

func ageLine(r provider.Release) string {
	note := provider.AgeNote(r.Date, now())
	switch note {
	case "":
		return ""
	case provider.DateUnknown:
		return faint().Render(note)
	}
	return yellow().Render("⚠ " + note)
}

func (m model) confirmAdvisory(p provider.Package, version string) string {
	eco, name := provider.Ecosystem(p), provider.OSVName(p)
	if eco == "" || !m.db.HistoryFresh(eco, name, now()) {
		return ""
	}
	affected := 0
	for _, a := range m.db.Known(eco, name) {
		if a.Affects(version) {
			affected++
		}
	}
	return affectsLine(affected, version)
}

func printablePaste(s string) string {
	return printable(strings.ReplaceAll(strings.TrimSpace(s), "\n", " "))
}

// Info stays quiet until the row is opened. Dependencies are not read: a
// package without an installation has none.
func (m *model) loadCandidate(p provider.Package) tea.Cmd {
	prov, key := m.provider(providerOfSource(p.Source)), cacheKey(p)
	tab := m.activeTab()
	var cmds []tea.Cmd
	if p.Source != "skills" {
		m.skillDocFor = ""
	} else if m.docs[key] == nil {
		switch {
		case m.focus == focusSide:
			// Opening the row is explicit, so read at once.
			m.skillDocFor = ""
			cmds = append(cmds, m.checkSkill(p))
		case m.skillDocFor != key:
			// A cursor that lands and stays reads the doc; one that keeps
			// moving drops its timer instead of asking GitHub for each row.
			m.skillDocFor = key
			m.skillDocGen++
			gen := m.skillDocGen
			cmds = append(cmds, settleTick(settleDelay, func(time.Time) tea.Msg {
				return skillDocDueMsg{gen: gen, key: key}
			}))
		}
	}
	if p.Source != "brew" {
		m.brewCheckFor = ""
	} else if m.brewChecks[p.Name] == nil {
		switch {
		case m.focus == focusSide:
			m.brewCheckFor = ""
			cmds = append(cmds, m.startBrewCheck(p.Name))
		case m.brewCheckFor != p.Name:
			m.brewCheckFor = p.Name
			m.brewCheckGen++
			gen, name := m.brewCheckGen, p.Name
			cmds = append(cmds, settleTick(settleDelay, func(time.Time) tea.Msg {
				return brewCheckDueMsg{gen: gen, name: name}
			}))
		}
	}
	if prov != nil && tab == tabVersions && m.versions[key] == nil {
		m.versions[key] = &lazy[[]provider.Release]{}
		cmds = append(cmds, func() tea.Msg {
			rels, err := prov.Versions(context.Background(), p)
			return versionsMsg{key, rels, err}
		})
	}
	eco, name := provider.Ecosystem(p), provider.OSVName(p)
	hkey := eco + "/" + name
	if eco != "" && (tab == tabVersions || tab == tabSecurity) && !m.advising[hkey] && !m.db.HistoryFresh(eco, name, now()) {
		m.advising[hkey] = true
		cmds = append(cmds, func() tea.Msg {
			advs, err := fetchHistory(context.Background(), eco, name)
			return historyMsg{eco, name, advs, err}
		})
	}
	return tea.Batch(cmds...)
}

func (m *model) gotInstalled(msg installedMsg) {
	st := m.search
	if st == nil || st.mode != modeResults {
		return
	}
	for _, p := range st.rows {
		if providerOfSource(p.Source) != msg.provider || p.Name != msg.name {
			continue
		}
		if st.installed == nil {
			st.installed = map[string]string{}
		}
		st.installed[pkgKey(p)] = msg.version
		st.installedName, st.installedProvider = msg.name, msg.provider
	}
}

// The list has reloaded since any install in shelved results, so what they
// remember would only hide a removal.
func (m *model) forgetInstalls() {
	for _, st := range m.shelved {
		st.installed = nil
	}
}

func providerOfSource(source string) string {
	if source == "cask" {
		return "brew"
	}
	return source
}
