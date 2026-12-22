package tui

import (
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

const (
	minWidth  = 100
	minHeight = 16
	// Below stackBelow columns the sidebar moves under the table, because
	// three columns side by side leave each one too narrow to read. A short
	// terminal keeps them side by side, since halves of it hold too few rows.
	stackBelow     = 110
	stackMinWidth  = 80
	stackMinHeight = 30
)

func (m model) stacks() bool {
	return m.width < stackBelow && m.height >= stackMinHeight
}

func (m model) tooSmall() bool {
	return m.height < minHeight || m.width < stackMinWidth || (m.width < minWidth && !m.stacks())
}

// tableH and sideH are the two boxes' heights: bodyH each side by side, and
// a share of bodyH each when stacked.
type layout struct {
	top                  int
	railW, tableW, sideW int
	tableX, sideX, sideY int
	bodyH                int
	tableH, sideH        int
	stacked              bool
	rows                 int
	topRows, bottomRows  int
}

const (
	minRail  = 16
	minSide  = 30
	minTable = 40
	// comfortTable fits every package column without squeezing names.
	comfortTable = 48
	minHalf      = 3
)

func (m model) layout() layout {
	var l layout
	l.top = 1
	l.bodyH = max(m.height-4, 0)
	l.stacked = m.stacks()
	if l.stacked {
		l.railW = min(28, max(m.width/4, 20))
		if m.railW > 0 {
			l.railW = m.railW
		}
		l.railW = max(min(l.railW, m.width/3), minRail)
		l.tableW = max(m.width-l.railW, 0)
		l.sideW = l.tableW
		l.tableX, l.sideX = l.railW, l.railW
		l.tableH = max(l.bodyH/2, 6)
		l.sideH = max(l.bodyH-l.tableH, 0)
		l.sideY = l.top + l.tableH
	} else {
		// The sidebar is sized from the width alone, so the rail's room comes out
		// of the package list.
		l.sideW = max(38, (m.width-30)*2/5)
		l.railW = min(42, max(m.width-l.sideW-comfortTable, 24))
		if m.railW > 0 {
			l.railW = m.railW
		}
		l.railW = max(min(l.railW, m.width/3), minRail)
		if m.sideW > 0 {
			l.sideW = m.sideW
		}
		l.sideW = max(min(l.sideW, m.width-l.railW-minTable), minSide)
		l.tableW = max(m.width-l.railW-l.sideW, 0)
		l.tableX, l.sideX = l.railW, l.railW+l.tableW
		l.tableH, l.sideH, l.sideY = l.bodyH, l.bodyH, l.top
	}
	l.rows = max(l.tableH-5, 0)
	l.topRows = max(l.sideH-2, 0)
	if m.hasBottom() || m.imageHasBottom() {
		l.topRows = max((l.sideH-3)/2, 1)
		switch {
		case m.split > 0:
			l.topRows = m.split
		case m.activeTab() == tabSkill:
			// SKILL.md's front matter is short; give the body the room.
			l.topRows = max(min(len(m.topView(l.sideW-2)), l.topRows), 3)
		case m.activeTab() == tabInfo && m.curIsSkill():
			// The Info fields stay put; SKILL.md below gets the rest of the pane.
			l.topRows = max(min(len(m.topView(l.sideW-2)), l.topRows), 3)
		}
		l.topRows = max(min(l.topRows, l.sideH-3-minHalf), minHalf)
		l.bottomRows = max(l.sideH-3-l.topRows, 0)
	}
	return l
}

// 0 is the first line under the panels' top border, which is row -1.
func (l layout) row(y int) int {
	return y - l.top - 1
}

func (l layout) sideRow(y int) int {
	return y - l.sideY - 1
}

func (l layout) inSide(x, y int) bool {
	if l.stacked {
		return x >= l.sideX && y >= l.sideY
	}
	return x >= l.sideX
}

type rect struct{ x, y, w, h int }

func (r rect) has(x, y int) bool {
	return x >= r.x && x < r.x+r.w && y >= r.y && y < r.y+r.h
}

func (m model) centered(w, h int) rect {
	return rect{(m.width - w) / 2, (m.height - h) / 2, w, h}
}

func (m model) confirmRect() rect {
	w := 40
	for _, l := range m.confirm.lines {
		w = max(w, lipgloss.Width(l)+4)
	}
	w = min(w, m.width-8)
	// count the rows after wrapping, so a long line grows the dialog instead
	// of running out of it
	rows := 0
	for _, l := range m.confirm.lines {
		rows += len(wrapStyled(" "+l, w-2))
	}
	return m.centered(w, min(rows+popupFrame, m.height-2))
}

func (m model) helpRect() rect {
	return m.centered(min(m.width-8, 96), min(len(helpLines())+popupFrame, m.height-2))
}

func (m model) helpHidden() int {
	return len(helpLines()) - popupText(m.helpRect()).h
}

func (m model) installRect() rect {
	return m.centered(min(m.width-8, 110), min(m.height-4, 24))
}

func (m model) depRect() rect {
	return m.centered(min(m.width-8, 100), min(m.height-4, 30))
}

func (m *model) click(x, y int) tea.Cmd {
	switch m.popup() {
	case popHelp:
		m.help = false
		return nil
	case popInstall:
		if !m.inst.running() {
			m.inst = nil
		}
		return nil
	case popDep:
		if area, p, ok := m.textAt(x, y); ok && area == areaPopup {
			m.startSelect(area, p)
			return nil
		}
		if !m.depRect().has(x, y) {
			m.depPop, m.sel = nil, nil
		}
		return nil
	case popConfirm:
		if !m.confirmRect().has(x, y) {
			m.confirm = nil
		}
		return nil
	case popWalk:
		return nil
	}
	l := m.layout()
	r := l.row(y)
	if r < -1 || r > l.bodyH-2 {
		return nil
	}
	if m.showHistory {
		m.clickHistory(x, y)
		return nil
	}
	if m.search != nil && r == l.tableH-3 && x >= l.tableX && !l.inSide(x, y) {
		if m.inResults() {
			m.search.editing, m.search.draft = true, m.search.query
		}
		m.focus = focusTable
		return nil
	}
	m.sel = nil
	// A border drag fixes every size first, so moving one border takes room
	// only from the panels on either side of it.
	switch {
	case x == l.tableX-1 || x == l.tableX:
		m.resizing, m.grab = resizeRail, l.railW-x
	case !l.stacked && (x == l.sideX-1 || x == l.sideX):
		m.resizing, m.grab = resizeSide, l.sideW-(m.width-x)
	case x > l.sideX && l.inSide(x, y) && l.sideRow(y) == l.topRows && m.hasBottom():
		m.resizing, m.grab = resizeSplit, l.topRows-l.sideRow(y)
	}
	if m.resizing != resizeNone {
		m.keepSizes(l)
		return nil
	}
	if area, p, ok := m.textAt(x, y); ok {
		focused := m.focus == focusSide
		m.focus = focusSide
		m.startSelect(area, p)
		m.sel.focused = focused
		return nil
	}
	switch {
	case x < l.tableX:
		m.focus = focusRail
		if i := m.railRowAt(r); i >= 0 {
			m.setRail(i)
			if m.curRow().kind == rowProject {
				m.projOpen = !m.projOpen
			}
		}
	case !l.inSide(x, y):
		focused := m.focus == focusTable
		m.focus = focusTable
		if m.search != nil {
			if i := m.offset + r - 1; r > 0 && r <= l.rows && i < m.rowLen() {
				if m.inResults() && i == m.cursor && focused {
					return m.openResult()
				}
				m.cursor = i
			}
			return nil
		}
		switch {
		case r == 0:
			if isImageRow(m.curRow().kind) {
				m.sortImgBy(m.imageColumnAt(x - l.tableX - 3))
			} else {
				m.sortBy(m.columnAt(x - l.tableX - 3))
			}
		case r == l.tableH-3:
			switch c := m.chipAt(x - l.tableX - 1); {
			case c == -2:
				m.filtering = true
			case c >= 0 && isImageRow(m.curRow().kind):
				m.setImgStatus(c)
			case c >= 0:
				m.setStatus(c)
			}
		case r > 0 && r <= l.rows:
			// The images table keeps its rows elsewhere, so the count comes
			// from the row that is open, not from the packages.
			if i := m.offset + r - 1; i < m.rowLen() {
				m.cursor = i
			}
		}
	default:
		focused := m.focus == focusSide
		m.focus = focusSide
		return m.clickSide(x-l.sideX-1, l.sideRow(y), focused)
	}
	return nil
}

func (m *model) clickSide(x, row int, focused bool) tea.Cmd {
	if isImageRow(m.curRow().kind) {
		return m.clickImageSide(x, row, focused)
	}
	l := m.layout()
	switch {
	case row == -1:
		edge := 2
		for i, label := range m.tabLabels() {
			edge += lipgloss.Width(label) + 1
			if x < edge {
				return m.tabTo(m.tabs()[i])
			}
		}
	case row < l.topRows:
		m.sidePart = 0
		lines := m.topView(l.sideW - 2)
		if i := m.sideOffset + row; m.sideListLen() < 0 && i < len(lines) && lines[i].url != "" {
			return open(lines[i].url)
		}
		if m.sideListLen() < 0 {
			return nil
		}
		i := m.sideOffset + row - 1
		if row < 1 || i >= m.sideListLen() {
			return nil
		}
		if i == m.sideCursor && focused {
			m.moveSide("enter", 0)
			return nil
		}
		m.sideCursor, m.bodyOffset = i, 0
	case row > l.topRows && m.hasBottom():
		m.sidePart = 1
		i := m.bodyOffset + row - l.topRows - 1
		if deps := m.depList(); i < len(deps) {
			if i == m.depCursor && focused {
				m.openDep(i)
			}
			m.depCursor = i
			return nil
		}
		lines := m.bottomView(l.sideW - 2)
		if i < len(lines) && lines[i].url != "" {
			return open(lines[i].url)
		}
	}
	return nil
}

func (m *model) clickImageSide(x, row int, focused bool) tea.Cmd {
	l := m.layout()
	if row == -1 {
		edge := 2
		for i, label := range m.tabLabels() {
			edge += lipgloss.Width(label) + 1
			if x < edge {
				return m.tabTo(m.tabs()[i])
			}
		}
		return nil
	}
	if row < l.topRows {
		m.sidePart = 0
		lines := m.topView(l.sideW - 2)
		i := m.sideOffset + row
		if i >= len(lines) {
			return nil
		}
		if lines[i].url != "" {
			return open(lines[i].url)
		}
		if n := m.imageListLen(); n > 0 && i < n {
			m.sideCursor = i
		}
		return nil
	}
	if m.imageHasBottom() {
		m.sidePart = 1
		lines := m.bottomView(l.sideW - 2)
		if i := m.bodyOffset + row - l.topRows - 1; i >= 0 && i < len(lines) && lines[i].url != "" {
			return open(lines[i].url)
		}
	}
	return nil
}

func (m *model) sortBy(col int) {
	if col < 0 {
		return
	}
	if col == m.sortCol {
		m.sortDesc = !m.sortDesc
	} else {
		m.sortCol, m.sortDesc = col, false
	}
}

func (m model) columnAt(x int) int {
	if x < 0 {
		return -1
	}
	edge := 0
	for _, c := range m.tableColumns() {
		edge += c.width + 1
		if x < edge {
			return c.id
		}
	}
	return -1
}

func (m *model) wheel(x, y, delta int) {
	switch m.popup() {
	case popHelp:
		m.helpTop += delta
		return
	case popDep:
		m.depPop.top += delta
		return
	case popWalk:
		m.walk.top += delta
		return
	case popInstall, popConfirm:
		return
	}
	if m.showHistory {
		m.hCursor += delta
		return
	}
	l := m.layout()
	switch {
	case x < l.tableX:
		m.setRail(m.rail + delta)
	case !l.inSide(x, y):
		m.cursor += delta
	case l.sideRow(y) < l.topRows && m.sideListLen() >= 0:
		m.sideCursor += delta
		m.bodyOffset = 0
	case l.sideRow(y) < l.topRows:
		m.sideOffset += delta
	case m.depList() != nil:
		m.depCursor += delta
	default:
		m.bodyOffset += delta
	}
}

const (
	resizeNone = iota
	resizeRail
	resizeSide
	resizeSplit
)

func (m *model) resize(x, y int) {
	l := m.layout()
	switch m.resizing {
	case resizeRail:
		m.railW = max(x+m.grab, minRail)
	case resizeSide:
		m.sideW = max(m.width-x+m.grab, minSide)
	case resizeSplit:
		m.split = max(l.sideRow(y)+m.grab, minHalf)
	}
	m.keepSizes(m.layout())
}

// A stacked sidebar's width is the table's, so it is not kept: the next
// side-by-side layout sizes the sidebar again.
func (m *model) keepSizes(l layout) {
	m.railW = l.railW
	if !l.stacked {
		m.sideW = l.sideW
	}
}

func (m *model) grow(n int) {
	l := m.layout()
	switch {
	case m.focus == focusRail:
		m.railW = l.railW + n
	case l.stacked:
	case m.focus == focusTable:
		m.sideW = l.sideW - n
	case m.focus == focusSide:
		m.sideW = l.sideW + n
	}
	m.keepSizes(m.layout())
}

func (m *model) moveSplit(n int) {
	l := m.layout()
	if l.bottomRows > 0 {
		m.split = l.topRows + n
		m.split = m.layout().topRows
	}
}
