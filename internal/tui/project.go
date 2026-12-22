package tui

import (
	"cmp"
	"context"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/vuon9/kho/internal/project"
	"github.com/vuon9/kho/internal/provider"
	"github.com/vuon9/kho/internal/vuln"
)

// No provider has this name.
const projKey = "\x00project"

// Swapped out in tests.
var (
	findProject     = project.Find
	projectLatest   = provider.FillLatest
	projectVersions = provider.RegistryVersions
	watchEvery      = 3 * time.Second
)

const (
	projReading  = "reading lockfiles"
	projChecking = "checking"
)

type projectMsg struct {
	gen    int
	scan   project.Scan
	stamps map[string]time.Time
	err    error
}

type projectLatestMsg struct {
	gen  int
	pkgs []provider.Package
}

type watchMsg struct {
	gen     int
	changed bool
}

// gen tells its answer apart from one for a scan that has since been started again.
func (m model) findCmd() tea.Cmd {
	gen, dir := m.projGen, m.dir
	return func() tea.Msg {
		scan, err := findProject(context.Background(), dir)
		return projectMsg{gen, scan, stamps(scan), err}
	}
}

func (m *model) scanProject() tea.Cmd {
	if m.dir == "" {
		return nil
	}
	m.projGen++
	m.projBusy = projReading
	return m.findCmd()
}

func (m *model) gotProject(msg projectMsg) tea.Cmd {
	if msg.gen != m.projGen {
		return nil
	}
	m.proj, m.projErr = &msg.scan, msg.err
	if msg.err != nil {
		m.proj = nil
	}
	var pkgs []provider.Package
	for _, p := range msg.scan.Projects {
		for _, lf := range p.Lockfiles {
			pkgs = append(pkgs, lf.Packages...)
		}
	}
	m.forget(projKey)
	m.pkgs[projKey] = pkgs
	m.projStamps = msg.stamps
	m.reindex()
	if len(pkgs) == 0 {
		m.projBusy = ""
		return m.watch()
	}
	m.projBusy = projChecking
	gen, latest := m.projGen, slices.Clone(pkgs)
	return tea.Batch(func() tea.Msg {
		return projectLatestMsg{gen, projectLatest(context.Background(), latest)}
	}, m.secure(pkgs, false), m.watch())
}

func (m *model) gotProjectLatest(msg projectLatestMsg) {
	if msg.gen != m.projGen {
		return
	}
	m.pkgs[projKey] = msg.pkgs
	m.projBusy = ""
	m.reindex()
}

var lockfileOf = map[string]string{
	"npm": "package-lock.json", "composer": "composer.lock", "uv": "uv.lock",
	"poetry": "poetry.lock", "pdm": "pdm.lock", "pipenv": "Pipfile.lock", "nuget": "packages.lock.json",
	"gradle": "gradle.lockfile", "cargo": "Cargo.lock", "gem": "Gemfile.lock",
}

// The lockfile each bare manifest is missing is stamped too, so creating one counts.
func stamps(scan project.Scan) map[string]time.Time {
	out := map[string]time.Time{}
	for _, p := range scan.Projects {
		for _, lf := range p.Lockfiles {
			file := lf.Path
			if name, ok := lockfileOf[lf.Manager]; ok && lf.Missing != "" && len(lf.Packages) == 0 {
				file = path.Join(path.Dir(lf.Path), name)
			}
			out[file] = modTime(filepath.Join(scan.Root, filepath.FromSlash(file)))
		}
	}
	return out
}

func modTime(file string) time.Time {
	fi, err := os.Stat(file)
	if err != nil {
		return time.Time{}
	}
	return fi.ModTime()
}

func (m model) watch() tea.Cmd {
	if m.proj == nil || len(m.projStamps) == 0 {
		return nil
	}
	gen, root, was := m.projGen, m.proj.Root, m.projStamps
	return tea.Tick(watchEvery, func(time.Time) tea.Msg {
		now := map[string]time.Time{}
		for file := range was {
			now[file] = modTime(filepath.Join(root, filepath.FromSlash(file)))
		}
		return watchMsg{gen, !maps.Equal(was, now)}
	})
}

func (m *model) gotWatch(msg watchMsg) tea.Cmd {
	switch {
	case msg.gen != m.projGen:
		return nil
	case msg.changed:
		return m.scanProject()
	}
	return m.watch()
}

func (m model) projName() string {
	if m.proj != nil {
		return filepath.Base(m.proj.Root)
	}
	return filepath.Base(m.dir)
}

// While a rescan reads the lockfiles again, the last scan stays selectable.
func (m model) projReady() bool {
	return m.proj != nil && (len(m.proj.Projects) > 0 || len(m.images) > 0)
}

func (m model) projPkgs() []provider.Package { return m.pkgs[projKey] }

func (m model) projParts() []railRow {
	if !m.projReady() {
		return nil
	}
	var rows []railRow
	if len(m.proj.Projects) == 1 {
		lfs := m.proj.Projects[0].Lockfiles
		for _, lf := range lfs {
			name := lf.Manager
			if slices.ContainsFunc(lfs, func(o project.Lockfile) bool { return o.Manager == lf.Manager && o.Path != lf.Path }) {
				name += " " + path.Base(lf.Path)
			}
			rows = append(rows, railRow{kind: rowPart, name: name, icon: lf.Manager, key: "project:" + lf.Path, lockfile: lf.Path})
		}
		return rows
	}
	for _, p := range m.proj.Projects {
		rows = append(rows, railRow{kind: rowPart, name: cmp.Or(p.Dir, "."), icon: "folder", key: "project:" + p.Dir + "/", dir: p.Dir, inDir: true})
	}
	return rows
}

func (m model) partPkgs(r railRow) []provider.Package {
	var out []provider.Package
	for _, p := range m.projPkgs() {
		if r.lockfile != "" && p.Lockfile == r.lockfile || r.inDir && dirOf(p.Lockfile) == r.dir {
			out = append(out, p)
		}
	}
	return out
}

func dirOf(file string) string {
	if d := path.Dir(file); d != "." {
		return d
	}
	return ""
}

func (m model) partLockfiles(r railRow) []project.Lockfile {
	if m.proj == nil || r.kind != rowPart {
		return nil
	}
	var out []project.Lockfile
	for _, p := range m.proj.Projects {
		for _, lf := range p.Lockfiles {
			if r.lockfile != "" && lf.Path == r.lockfile || r.inDir && p.Dir == r.dir {
				out = append(out, lf)
			}
		}
	}
	return out
}

func (m model) lockfile(file string) (project.Lockfile, bool) {
	if m.proj == nil {
		return project.Lockfile{}, false
	}
	for _, p := range m.proj.Projects {
		for _, lf := range p.Lockfiles {
			if lf.Path == file {
				return lf, true
			}
		}
	}
	return project.Lockfile{}, false
}

// The lockfile already has them, so nothing is fetched.
func (m model) pulledIn(p provider.Package) []provider.Dep {
	var deps []provider.Dep
	for _, q := range m.projPkgs() {
		if q.Lockfile == p.Lockfile && slices.Contains(q.Via, p.Name) {
			deps = append(deps, provider.Dep{Name: q.Name, Version: q.Version, Direct: q.Via[len(q.Via)-1] == p.Name})
		}
	}
	return deps
}

func (m model) projectFix(p provider.Package) string {
	advs := m.vulns[pkgKey(p)]
	if p.Lockfile == "" || len(advs) == 0 {
		return ""
	}
	target := fixFor(advs, p.Version)
	if p.Source == "brew" && slices.ContainsFunc(advs, func(a vuln.Advisory) bool { return len(a.Ranges) == 0 || a.Affects(p.Latest) }) {
		return ""
	}
	if target == "" && p.Latest != "" && !slices.ContainsFunc(advs, func(a vuln.Advisory) bool { return a.Affects(p.Latest) }) {
		target = p.Latest
	}
	if target == "" {
		return ""
	}
	return project.FixCommand(p, target)
}

func (m model) inProjectPkg() bool {
	p, ok := m.current()
	return ok && p.Lockfile != ""
}

func (m model) currentFix() string {
	if p, ok := m.current(); ok {
		return m.projectFix(p)
	}
	return ""
}
