package cli

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sync/errgroup"

	"github.com/vuon9/kho/internal/history"
	"github.com/vuon9/kho/internal/image"
	"github.com/vuon9/kho/internal/project"
	"github.com/vuon9/kho/internal/provider"
	"github.com/vuon9/kho/internal/registry"
	"github.com/vuon9/kho/internal/trivy"
	"github.com/vuon9/kho/internal/vuln"
)

const (
	ExitOK         = 0
	ExitError      = 1
	ExitUsage      = 2
	ExitAtRisk     = 3
	ExitIncomplete = 4
)

const (
	lookupOSV    = "osv"
	lookupBrew   = "brew vulns"
	lookupSkills = "skills audit"
	lookupMise   = "mise lifecycle"
	lookupDnf    = "dnf advisories"
)

type Env struct {
	Version   string
	Providers []provider.Provider
	DB        *vuln.DB
	DBPath    string
	Log       *history.Log
	Out, Err  io.Writer
	Now       func() time.Time
	Scan      func(context.Context, []vuln.Query, map[string]bool) (map[string][]string, map[string]vuln.Advisory, error)
	Audits    func(context.Context, map[string][]string) (map[string]vuln.SkillAudit, error)
	// The three below look at a skill before it is installed.
	ReadSkill   func(context.Context, provider.Package) (provider.SkillDoc, error)
	RepoCreated func(context.Context, string) (time.Time, error)
	ScanScripts func(context.Context, provider.Package, provider.SkillDoc) []provider.SkillNote
	// ReviewSkills reads installed skills from disk.
	ReviewSkills func([]provider.Package) map[string]provider.SkillReview
	Kept         provider.KeptSkills
	History      func(context.Context, string, string) ([]vuln.Advisory, error)
	BrewScan     func(context.Context) (vuln.BrewResult, error)
	DnfScan      func(context.Context, []vuln.Query) (map[string][]string, map[string]vuln.Advisory, error)
	Run          func(*exec.Cmd) (string, error)
	// Skipped maps each provider this machine is not set up for to what was looked for.
	Skipped map[string]string
	// Major names a higher major module path that serves a version, so a Go
	// tool that moved to /v2 is reported instead of "no published version".
	Major         func(context.Context, string, string) string
	FindProject   func(context.Context, string) (project.Scan, error)
	Latest        func(context.Context, []provider.Package) []provider.Package
	FindImages    func(context.Context, string) (image.Scan, error)
	LocalImages   func(context.Context) ([]image.LocalImage, error)
	InspectImages func(context.Context, []image.Ref, []image.LocalImage, bool) []image.Ref
	RefreshImages func()
	SearchHub     func(context.Context, string, int) ([]registry.HubRepo, error)
	// ScanImage lists the CVEs inside an image. It is nil without trivy.
	ScanImage func(context.Context, string) ([]trivy.Vuln, error)
	// MiseLife asks endoflife.date about a mise tool's product and version.
	MiseLife func(context.Context, string, string, bool) (image.Life, error)
}

const Usage = `kho - one place for every package manager on your machine

usage:
  kho                                  open the TUI
  kho <folder>                         open the TUI on a folder, to read its project
  kho check [--json] [--refresh] [--require-complete[=uv,npm]] [--require uv,npm]
                                       am I safe? inventory plus known advisories
  kho check --project [folder] [--prod-only] [--json] [--refresh]
            [--images] [--require-images]
                                       is this project safe? reads its lockfiles
                                       and its images, not the machine;
                                       --prod-only leaves out dev dependencies;
                                       --images has trivy look inside each image
  kho upgrade [--safe] [--yes] [--json]
                                       upgrade every outdated package on the
                                       machine; --safe stays on the same major
                                       version; without --yes it only says what
                                       it would run
  kho search <query...> [--source brew,npm] [--limit N] [--json]
                                       find packages this machine does not have;
                                       --source narrows it, --limit caps each
                                       source; --source docker searches Docker
                                       Hub for images instead
  kho show <source>/<name> [--json]    one package, with every advisory
  kho install <source>/<name>@<version> [--yes] [--deep] [--json]
                                       install, upgrade or downgrade to that
                                       version; without --yes it only says what
                                       it would run; --deep reads every script
                                       a new skill bundles
  kho remove <source>/<name> [--yes] [--force] [--json]
                                       uninstall it; without --yes it only says
                                       what it would run; --force overrides
                                       Homebrew's dependency refusal
  kho history [--json] [--changes] [-n N]
                                       commands kho ran, newest first
  kho list                             every package as JSON
  kho version                          print the version
  kho help                             print this

exit codes: 0 ok or safe, 1 error, 2 usage, 3 at risk, 4 incomplete scan under --require or --require-complete
`

func Main(env Env, args []string) int {
	if len(args) == 0 {
		fmt.Fprint(env.Err, Usage)
		return ExitUsage
	}
	cmd, args := args[0], args[1:]
	switch cmd {
	case "version", "--version", "-v":
		fmt.Fprintln(env.Out, env.Version)
		return ExitOK
	case "check":
		return env.check(args)
	case "show":
		return env.show(args)
	case "search":
		return env.search(args)
	case "install":
		return env.install(args)
	case "upgrade":
		return env.upgrade(args)
	case "remove":
		return env.remove(args)
	case "history":
		return env.history(args)
	case "list":
		return env.list()
	case "help", "--help", "-h":
		fmt.Fprint(env.Out, Usage)
		return ExitOK
	}
	fmt.Fprint(env.Err, Usage)
	return ExitUsage
}

// A folder with the same name as a command never shadows it.
func IsCommand(name string) bool {
	return slices.Contains([]string{"version", "check", "show", "search", "install", "upgrade", "remove", "history", "list", "help"}, name) || strings.HasPrefix(name, "-")
}

func (env Env) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(env.Err)
	return fs
}

// parse accepts flags before or after the arguments, as in
// `kho install pipx/ruff@latest --yes`, which Go's flag package alone stops
// reading at the first argument.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return rest, nil
		}
		rest, args = append(rest, fs.Arg(0)), fs.Args()[1:]
	}
}

// A failed list is filed under the provider's name, and a failed latest lookup
// under "<name> latest", since its packages were still read and can be checked.
func (env Env) inventory(ctx context.Context) ([]provider.Package, map[string]string) {
	return env.gather(ctx, true)
}

// inventoryList is inventory without the network: removing a package needs
// what is installed, and asking every registry for the newest version first
// would make an uninstall wait on the internet.
func (env Env) inventoryList(ctx context.Context) ([]provider.Package, map[string]string) {
	return env.gather(ctx, false)
}

func (env Env) gather(ctx context.Context, latest bool) ([]provider.Package, map[string]string) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	var all []provider.Package
	errs := map[string]string{}
	for _, p := range env.Providers {
		wg.Go(func() {
			pkgs, err := p.List(ctx)
			var latestErr error
			if err == nil && latest {
				pkgs, latestErr = p.Latest(ctx, pkgs)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs[p.Name()] = err.Error()
			}
			if latestErr != nil {
				errs[p.Name()+" latest"] = latestErr.Error()
			}
			all = append(all, pkgs...)
		})
	}
	wg.Wait()
	slices.SortFunc(all, func(a, b provider.Package) int {
		return cmp.Or(strings.Compare(a.Source, b.Source), strings.Compare(a.Name, b.Name))
	})
	return all, errs
}

func (env Env) secure(ctx context.Context, pkgs []provider.Package, refresh bool) (map[string]string, map[string]error) {
	var queries []vuln.Query
	bySource := map[string][]string{}
	for _, p := range pkgs {
		if q, ok := provider.Query(p); ok {
			queries = append(queries, q)
		}
		queries = append(queries, provider.DepQueries(p)...)
		if p.Source == "skills" && p.Repo != "" {
			bySource[p.Repo] = append(bySource[p.Repo], p.Name)
		}
	}
	if !refresh {
		queries = env.DB.Stale(queries, env.Now())
		bySource = env.DB.StaleAudits(bySource, env.Now())
	}
	lookupErrs := map[string]string{}
	if len(queries) > 0 {
		known := map[string]bool{}
		for id := range env.DB.Advisories {
			known[id] = true
		}
		hits, advs, err := env.Scan(ctx, queries, known)
		if err != nil {
			lookupErrs[lookupOSV] = err.Error()
		} else {
			env.DB.Merge(hits, advs, env.Now())
		}
	}
	if len(bySource) > 0 {
		audits, err := env.Audits(ctx, bySource)
		env.DB.MergeAudits(bySource, audits, err, env.Now())
		if err != nil {
			lookupErrs[lookupSkills] = err.Error()
		}
	}
	if err := env.brew(ctx, pkgs, refresh); err != nil {
		lookupErrs[lookupBrew] = err.Error()
	}
	if err := env.dnf(ctx, pkgs, refresh); err != nil {
		lookupErrs[lookupDnf] = err.Error()
	}
	lifeErrs, err := env.miseLife(ctx, pkgs, refresh)
	if err != nil {
		lookupErrs[lookupMise] = err.Error()
	}
	if env.DBPath != "" {
		env.DB.Save(env.DBPath)
	}
	return lookupErrs, lifeErrs
}

// miseLife gives each mapped mise tool the endoflife.date line for its
// installed cycle. An unmapped tool, or a cycle the page does not list, is
// left without a Lifecycle and the report counts it as a gap.
func (env Env) miseLife(ctx context.Context, pkgs []provider.Package, refresh bool) (map[string]error, error) {
	if env.MiseLife == nil {
		return nil, nil
	}
	type cycleKey struct{ product, version string }
	type answer struct {
		life image.Life
		err  error
	}
	answers := map[cycleKey]answer{}
	failed := map[string]error{}
	var errs []error
	for i := range pkgs {
		p := &pkgs[i]
		if p.Source != "mise" {
			continue
		}
		product, version, ok := provider.MiseLifeTarget(*p)
		if !ok {
			continue
		}
		k := cycleKey{product, version}
		a, done := answers[k]
		if !done {
			a.life, a.err = env.MiseLife(ctx, product, version, refresh)
			answers[k] = a
			if a.err != nil {
				errs = append(errs, a.err)
			}
		}
		if a.err != nil || !a.life.Found {
			if a.err != nil {
				failed[packageKey(*p)] = a.err
			}
			continue
		}
		p.Lifecycle = &provider.Lifecycle{EOL: a.life.EOL, Supported: a.life.Supported,
			Ended: a.life.Ended || (!a.life.EOL.IsZero() && env.Now().After(a.life.EOL))}
	}
	return failed, errors.Join(errs...)
}

func (env Env) dnf(ctx context.Context, pkgs []provider.Package, refresh bool) error {
	queries := provider.DnfQueries(pkgs)
	if len(queries) == 0 || env.DnfScan == nil || !refresh && len(env.DB.Stale(queries, env.Now())) == 0 {
		return nil
	}
	hits, advisories, err := env.DnfScan(ctx, queries)
	if err != nil {
		return err
	}
	env.DB.Merge(hits, advisories, env.Now())
	return nil
}

// A brew too old for `brew vulns` is recorded as a coverage gap, not as an error.
func (env Env) brew(ctx context.Context, pkgs []provider.Package, refresh bool) error {
	queries := provider.BrewQueries(pkgs)
	if len(queries) == 0 || env.BrewScan == nil {
		return nil
	}
	if !refresh && len(env.DB.Stale(queries, env.Now())) == 0 {
		return nil
	}
	result, err := env.BrewScan(ctx)
	switch {
	case errors.Is(err, provider.ErrBrewVulnsUnsupported):
		env.DB.SetBrewUnsupported(err.Error(), env.Now())
		return nil
	case err != nil:
		return fmt.Errorf("brew vulns: %w", err)
	}
	env.DB.MergeBrew(result, queries, env.Now())
	return nil
}

type Advisory struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Severity string   `json:"severity,omitempty"`
	Summary  string   `json:"summary"`
	FixedIn  string   `json:"fixedIn,omitempty"`
	URL      string   `json:"url"`
}

type Finding struct {
	Source        string     `json:"source"`
	Name          string     `json:"name"`
	Version       string     `json:"version"`
	Binaries      []string   `json:"binaries,omitempty"`
	Latest        string     `json:"latest,omitempty"`
	Status        string     `json:"status"`
	Pinned        bool       `json:"pinned,omitempty"`
	Dependency    string     `json:"dependency,omitempty"`
	FixedIn       string     `json:"fixedIn,omitempty"`
	LatestIsClear *bool      `json:"latestIsClear,omitempty"`
	Fix           string     `json:"fix,omitempty"`
	Lockfile      string     `json:"lockfile,omitempty"`
	Dev           bool       `json:"dev,omitempty"`
	Via           []string   `json:"via,omitempty"`
	Advisories    []Advisory `json:"advisories"`
}

type ProjectReport struct {
	Root      string           `json:"root"`
	Lockfiles []LockfileReport `json:"lockfiles"`
	Capped    string           `json:"capped,omitempty"`
}

type LockfileReport struct {
	Path     string `json:"path"`
	Manager  string `json:"manager"`
	Packages int    `json:"packages"`
	Missing  string `json:"missing,omitempty"`
	Error    string `json:"error,omitempty"`
}

type RiskySkill struct {
	Name   string `json:"name"`
	Repo   string `json:"repo"`
	Gen    string `json:"gen,omitempty"`
	Socket string `json:"socket,omitempty"`
	Snyk   string `json:"snyk,omitempty"`
	Report string `json:"report"`
}

type Outdated struct {
	Source  string `json:"source"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Latest  string `json:"latest"`
	Pinned  bool   `json:"pinned,omitempty"`
}

type Summary struct {
	Packages           int `json:"packages"`
	Vulnerable         int `json:"vulnerable"`
	WithVulnerableDeps int `json:"withVulnerableDeps"`
	RiskySkills        int `json:"riskySkills"`
	UnsafeSkills       int `json:"unsafeSkills,omitempty"`
	Outdated           int `json:"outdated"`
	Pinned             int `json:"pinned"`
	Images             int `json:"images,omitempty"`
	ImagesStale        int `json:"imagesStale,omitempty"`
	ImagesEOL          int `json:"imagesEol,omitempty"`
	ImagesGone         int `json:"imagesGone,omitempty"`
	ImagesVulnerable   int `json:"imagesVulnerable,omitempty"`
	EOL                int `json:"eol,omitempty"`
}

type CoverageGap struct {
	Count  int    `json:"count"`
	Reason string `json:"reason"`
}

// Coverage is one source's tally: how many packages it has and how many of
// them it can answer for. A gap is counted with the reason it could not be.
type Coverage struct {
	Source     string        `json:"source"`
	Total      int           `json:"total"`
	Checked    int           `json:"checked"`
	Gaps       []CoverageGap `json:"gaps,omitempty"`
	structural int
}

// Safe is false when an installed package has a known advisory or a skill
// failed an audit, or a package's release line is past its end of life.
// Advisories in dependencies are listed for review but don't decide Safe,
// since OSV matches them by module and the vulnerable code may never run. Safe
// speaks only for what was checked: Skipped names the managers this machine
// does not have, so a reader can see what the verdict does not cover.
type Report struct {
	Kho            string            `json:"kho"`
	CheckedAt      time.Time         `json:"checkedAt"`
	Safe           bool              `json:"safe"`
	Summary        Summary           `json:"summary"`
	Vulnerable     []Finding         `json:"vulnerable"`
	VulnerableDeps []Finding         `json:"vulnerableDeps"`
	RiskySkills    []RiskySkill      `json:"riskySkills"`
	FlaggedSkills  []FlaggedSkill    `json:"flaggedSkills,omitempty"`
	Outdated       []Outdated        `json:"outdated"`
	EOL            []EndOfLife       `json:"eol,omitempty"`
	NotCovered     []string          `json:"notCovered"`
	Coverage       []Coverage        `json:"coverage"`
	Skipped        map[string]string `json:"skipped,omitempty"`
	Complete       bool              `json:"complete"`
	Errors         map[string]string `json:"errors,omitempty"`
	Project        *ProjectReport    `json:"project,omitempty"`
	// kho reads image references and registry metadata, never their contents.
	Images []image.Ref `json:"images,omitempty"`
	// What trivy found inside them, when --images asked for it.
	VulnerableImages []ImageFinding `json:"vulnerableImages,omitempty"`
}

// FlaggedSkill is an installed skill whose own files need a look. Only an
// unsafe one makes the report unsafe.
type FlaggedSkill struct {
	Name   string               `json:"name"`
	Path   string               `json:"path"`
	Unsafe bool                 `json:"unsafe"`
	Notes  []provider.SkillNote `json:"notes"`
}

type ImageFinding struct {
	Image      string       `json:"image"`
	Files      []string     `json:"files"`
	Fixable    int          `json:"fixable"`
	Advisories []trivy.Vuln `json:"advisories"`
}

type EndOfLife struct {
	Source    string    `json:"source"`
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	EOL       time.Time `json:"eol,omitzero"`
	Supported string    `json:"supported,omitempty"`
}

func advisories(advs []vuln.Advisory, version string) []Advisory {
	var out []Advisory
	for _, a := range advs {
		out = append(out, Advisory{ID: a.ID, Aliases: a.Aliases, Severity: a.Severity, Summary: a.Summary, FixedIn: a.FixedAfter(version), URL: a.URL()})
	}
	return out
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

func (env Env) finding(p provider.Package, advs []vuln.Advisory) Finding {
	f := Finding{Source: p.Source, Name: p.Name, Version: p.Version, Latest: p.Latest, Status: "vulnerable",
		Binaries: p.Binaries, Pinned: p.Pinned, Lockfile: p.Lockfile, Dev: p.Dev, Via: p.Via, Advisories: advisories(advs, p.Version)}
	f.FixedIn = fixFor(advs, p.Version)
	if p.Lockfile != "" {
		// kho never changes a project, so the fix is the project's own command.
		target := f.FixedIn
		if p.Latest != "" {
			clear := !slices.ContainsFunc(advs, func(a vuln.Advisory) bool {
				return a.Affects(p.Latest) || p.Source == "brew" && len(a.Ranges) == 0
			})
			f.LatestIsClear = &clear
			if p.Source == "brew" && !clear {
				target = ""
			}
			if target == "" && clear {
				target = p.Latest
			}
		}
		if target != "" {
			f.Fix = project.FixCommand(p, target)
		}
		return f
	}
	if p.Latest != "" {
		clear := true
		for _, a := range advs {
			if a.Affects(p.Latest) {
				clear = false
			}
		}
		// A Homebrew finding with no fix, commit or span to read has no range,
		// so it cannot say the newest formula is clear.
		for _, a := range advs {
			if p.Source == "brew" && len(a.Ranges) == 0 {
				clear = false
			}
		}
		f.LatestIsClear = &clear
		if clear && !p.Pinned {
			f.Fix = fmt.Sprintf("kho install %s/%s@%s --yes", p.Source, p.Name, p.Latest)
		}
	}
	return f
}

func (env Env) report(pkgs []provider.Package, errs map[string]string, lifeErrs map[string]error) Report {
	r := Report{Kho: env.Version, CheckedAt: env.Now(), Errors: errs, Skipped: env.Skipped,
		Vulnerable: []Finding{}, VulnerableDeps: []Finding{}, RiskySkills: []RiskySkill{}, Outdated: []Outdated{},
		NotCovered: []string{}, Coverage: []Coverage{}}
	tally := map[string]*coverageTally{}
	count := func(p provider.Package, reason string, structural bool) {
		t := tally[p.Source]
		if t == nil {
			t = &coverageTally{gaps: map[string]*coverageGap{}}
			tally[p.Source] = t
		}
		t.total++
		if reason == "" {
			t.checked++
		} else {
			g := t.gaps[reason]
			if g == nil {
				g = &coverageGap{structural: structural}
				t.gaps[reason] = g
			}
			g.count++
		}
	}
	brewSeen := false
	for _, p := range pkgs {
		r.Summary.Packages++
		if p.Pinned {
			r.Summary.Pinned++
		}
		if p.Outdated {
			r.Summary.Outdated++
			r.Outdated = append(r.Outdated, Outdated{p.Source, p.Name, p.Version, p.Latest, p.Pinned})
		}
		if p.Lifecycle != nil && p.Lifecycle.Ended {
			r.EOL = append(r.EOL, EndOfLife{Source: p.Source, Name: p.Name, Version: p.Version,
				EOL: p.Lifecycle.EOL, Supported: p.Lifecycle.Supported})
		}
		q, osv := provider.Query(p)
		bq, brew := provider.BrewQuery(p)
		switch {
		case osv:
			count(p, "", false)
			if advs := env.DB.For(q); len(advs) > 0 {
				r.Vulnerable = append(r.Vulnerable, env.finding(p, advs))
			}
		case brew:
			brewSeen = true
			if advs := env.DB.For(bq); len(advs) > 0 && env.coverage(p) == "" {
				r.Vulnerable = append(r.Vulnerable, env.finding(p, advs))
			}
		case p.Source == "skills":
			// skills.sh answers for skills, not OSV.
			if p.Repo == "" {
				count(p, "no repository to audit", true)
			} else {
				count(p, "", false)
			}
		case p.Source == "mise":
			if p.Lifecycle != nil {
				count(p, "", false)
			} else if lifeErrs[packageKey(p)] != nil {
				count(p, miseLookupFailed, false)
			} else {
				count(p, miseGapReason(p), true)
			}
		case p.Source == "brew":
			count(p, gapReason(p), false)
		case p.Source == "dnf" && env.coverage(p) == "":
			count(p, "", false)
			dq, _ := provider.DnfQuery(p)
			if advs := env.DB.For(dq); len(advs) > 0 {
				r.Vulnerable = append(r.Vulnerable, env.finding(p, advs))
			}
		default:
			count(p, gapReason(p), true)
		}
		depHit := false
		for _, d := range p.Deps {
			q := vuln.Query{Ecosystem: provider.Ecosystem(p), Name: d.Name, Version: d.Version}
			if advs := env.DB.For(q); len(advs) > 0 {
				f := Finding{Source: p.Source, Name: p.Name, Version: p.Version, Dependency: d.Name + "@" + d.Version,
					FixedIn: fixFor(advs, d.Version), Advisories: advisories(advs, d.Version)}
				r.VulnerableDeps = append(r.VulnerableDeps, f)
				depHit = true
			}
		}
		if depHit {
			r.Summary.WithVulnerableDeps++
		}
		if a, ok := env.DB.Audits[vuln.AuditKey(p.Repo, p.Name)]; ok && p.Source == "skills" && vuln.Verdict(a.Worst()) == vuln.Fail {
			r.RiskySkills = append(r.RiskySkills, RiskySkill{p.Name, p.Repo, a.Gen, a.Socket, a.Snyk, vuln.SkillPage(p.Repo, p.Name)})
		}
	}
	if env.ReviewSkills != nil {
		reviews := env.ReviewSkills(pkgs)
		for _, p := range pkgs {
			review := reviews[p.Path]
			notes := review.Suspicious()
			if p.Source != "skills" || len(notes) == 0 || env.Kept.Has(p, review) {
				continue
			}
			for i := range notes {
				notes[i].Text = oneLine(notes[i].Text)
			}
			r.FlaggedSkills = append(r.FlaggedSkills, FlaggedSkill{p.Name, p.Path, review.Unsafe(), notes})
			if review.Unsafe() {
				r.Summary.UnsafeSkills++
			}
		}
	}
	brewTotal := 0
	for _, p := range pkgs {
		if _, ok := provider.BrewQuery(p); ok {
			brewTotal++
		}
	}
	if brewTotal > 0 {
		switch note := env.DB.BrewNote(); {
		case note != "":
			for _, p := range pkgs {
				if _, ok := provider.BrewQuery(p); ok {
					count(p, note, false)
				}
			}
		case !env.DB.BrewScanned():
			for _, p := range pkgs {
				if _, ok := provider.BrewQuery(p); ok {
					count(p, brewNotScanned, false)
				}
			}
		default:
			for _, p := range pkgs {
				if _, ok := provider.BrewQuery(p); !ok {
					continue
				}
				if why := env.DB.BrewSkip(p.Name); why != "" {
					count(p, why, false)
				} else {
					count(p, "", false)
				}
			}
		}
	}
	for _, source := range slices.Sorted(maps.Keys(tally)) {
		r.Coverage = append(r.Coverage, tally[source].coverage(source))
	}
	r.NotCovered = coverageText(r.Coverage)
	r.Summary.Vulnerable, r.Summary.RiskySkills = len(r.Vulnerable), len(r.RiskySkills)
	r.Summary.EOL = len(r.EOL)
	r.Safe = len(r.Vulnerable) == 0 && len(r.RiskySkills) == 0 && r.Summary.UnsafeSkills == 0 && len(r.EOL) == 0
	r.Complete = len(r.Skipped) == 0 && len(r.Errors) == 0 && coverageComplete(r.Coverage) &&
		(!brewSeen || env.DB.BrewComplete())
	return r
}

type coverageTally struct {
	total, checked int
	gaps           map[string]*coverageGap
}

type coverageGap struct {
	count      int
	structural bool
}

func (t *coverageTally) coverage(source string) Coverage {
	c := Coverage{Source: source, Total: t.total, Checked: t.checked}
	for reason, g := range t.gaps {
		c.Gaps = append(c.Gaps, CoverageGap{Count: g.count, Reason: reason})
		if g.structural {
			c.structural += g.count
		}
	}
	slices.SortFunc(c.Gaps, func(a, b CoverageGap) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Reason, b.Reason))
	})
	return c
}

const brewNotScanned = "Homebrew's scan did not run"
const miseLookupFailed = "endoflife.date lookup failed"

func packageKey(p provider.Package) string {
	return p.Source + "\x00" + p.Name + "\x00" + p.Version
}

func gapReason(p provider.Package) string {
	if why := provider.Coverage(p); why != "" {
		return why
	}
	if provider.Ecosystem(p) == "" {
		return "OSV has no data for " + p.Source
	}
	if !provider.Released(p.Version) {
		return "no released version to check"
	}
	return "no OSV query for this version"
}

func miseGapReason(p provider.Package) string {
	if _, _, ok := provider.MiseLifeTarget(p); !ok {
		return "endoflife.date has no lifecycle for this tool"
	}
	return "endoflife.date has no lifecycle for this release"
}

func coverageComplete(coverage []Coverage) bool {
	for _, c := range coverage {
		if c.Checked+c.structural < c.Total {
			return false
		}
	}
	return true
}

func coverageText(coverage []Coverage) []string {
	out := []string{}
	for _, c := range coverage {
		for _, g := range c.Gaps {
			out = append(out, fmt.Sprintf("%s: %d of %s not covered (%s)", c.Source, g.Count, plural(c.Total, "package"), g.Reason))
		}
	}
	return out
}

// parseRequireComplete reads --require-complete. The bare flag is "all", and a
// comma list names the sources to require.
func parseRequireComplete(v string) (on, all bool, sources []string, ok bool) {
	if v == "" || v == "all" {
		return v == "all", v == "all", nil, true
	}
	if b, err := strconv.ParseBool(v); err == nil {
		if b {
			return true, true, nil, true
		}
		return false, false, nil, true
	}
	for _, name := range strings.Split(v, ",") {
		name = strings.TrimSpace(name)
		if name != "" && !slices.Contains(sources, name) {
			sources = append(sources, name)
		}
	}
	if len(sources) == 0 {
		return false, false, nil, false
	}
	return true, false, sources, true
}

// incompleteFor answers the scoped --require-complete: the gaps and failures
// that can leave any of the named sources short.
func (env Env) incompleteFor(r Report, sources []string) []string {
	var out []string
	add := func(s string) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, name := range sources {
		prov := provider.ProviderOf(provider.Package{Source: name})
		if why, ok := r.Skipped[prov]; ok {
			add(prov + " (" + why + ")")
		}
		for _, key := range slices.Sorted(maps.Keys(r.Errors)) {
			base := strings.TrimSuffix(key, " latest")
			if base == prov || lookupCovers(key, name) {
				add(key + " failed: " + r.Errors[key])
			}
		}
		if !env.reads(name) && r.Skipped[prov] == "" {
			add(name + " (" + noProvider + ")")
		}
		for _, c := range r.Coverage {
			if c.Source == name && c.Checked < c.Total {
				for _, line := range coverageText([]Coverage{c}) {
					add(line)
				}
			}
		}
	}
	return out
}

func lookupCovers(key, source string) bool {
	switch key {
	case lookupOSV:
		switch source {
		case "npm", "bun", "pnpm", "yarn", "composer", "pipx", "uv", "pip", "poetry", "pipenv", "pdm", "nuget", "maven", "gradle", "go", "cargo", "gem", "dpkg":
			return true
		}
	case lookupBrew:
		return provider.ProviderOf(provider.Package{Source: source}) == "brew"
	case lookupSkills:
		return source == "skills"
	case lookupMise:
		return source == "mise"
	case lookupDnf:
		return source == "dnf"
	}
	return false
}

// cask is read by brew, so a missing brew also leaves cask unread.
func (env Env) reads(source string) bool {
	name := provider.ProviderOf(provider.Package{Source: source})
	return slices.ContainsFunc(env.Providers, func(p provider.Provider) bool { return p.Name() == name })
}

func (env Env) coverage(p provider.Package) string {
	if q, ok := provider.DnfQuery(p); ok && len(env.DB.Stale([]vuln.Query{q}, env.Now())) == 0 {
		return ""
	}
	if _, ok := provider.BrewQuery(p); !ok {
		return provider.Coverage(p)
	}
	if note := env.DB.BrewNote(); note != "" {
		return note
	}
	return env.DB.BrewSkip(p.Name)
}

func (env Env) printJSON(v any) {
	enc := json.NewEncoder(env.Out)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

// completeFlag makes --require-complete work bare and with =sources. The flag
// package only takes a value for a bool flag when its Value says it is one.
type completeFlag struct {
	value string
	set   bool
}

func (c *completeFlag) String() string { return c.value }
func (c *completeFlag) Set(v string) error {
	c.value = v
	c.set = true
	return nil
}
func (c *completeFlag) IsBoolFlag() bool { return true }

func (env Env) check(args []string) int {
	fs := env.flags("check")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	refresh := fs.Bool("refresh", false, "ask OSV, Homebrew, skills.sh and endoflife.date again, skipping the cache")
	inProject := fs.Bool("project", false, "check a project's lockfiles, in the folder given or the current one, instead of the machine")
	prodOnly := fs.Bool("prod-only", false, "with --project, leave out dev dependencies")
	// A script that branches on the exit code cannot tell a clean scan from a
	// partial one, so it can name the managers it depends on, or ask for a full
	// scan, and get a failure when that did not happen.
	requireComplete := &completeFlag{}
	fs.Var(requireComplete, "require-complete", "fail when a manager or source could not be read; add =uv,npm for named sources")
	require := fs.String("require", "", "comma separated sources that must be readable, like uv,npm")
	requireImages := fs.Bool("require-images", false, "with --project, also fail on a stale image, and on an image kho could not read")
	scanImages := fs.Bool("images", false, "with --project, have trivy list the CVEs inside each image; the first run downloads its database")
	rest, err := parse(fs, args)
	if err != nil {
		return ExitUsage
	}
	if *scanImages && !*inProject {
		fmt.Fprintln(env.Err, "--images needs --project, because it scans the images a project names")
		return ExitUsage
	}
	if *scanImages && env.ScanImage == nil {
		fmt.Fprintln(env.Err, "--images needs trivy, and it is not on PATH")
		return ExitError
	}
	completeOn, completeAll, completeSources, ok := parseRequireComplete(requireComplete.value)
	if !ok || (requireComplete.set && requireComplete.value == "") {
		fmt.Fprintln(env.Err, "--require-complete= needs a source name, like uv,npm")
		return ExitUsage
	}
	if *inProject {
		if *require != "" {
			fmt.Fprintln(env.Err, "--require names machine package managers; with --project, use --require-complete")
			return ExitUsage
		}
		if len(completeSources) > 0 {
			fmt.Fprintln(env.Err, "--require-complete takes a source list only for a machine check")
			return ExitUsage
		}
		return env.checkProject(rest, *refresh, *prodOnly, *asJSON, completeOn, *requireImages, *scanImages)
	}
	required, unknown := splitSources(*require)
	if len(unknown) > 0 {
		fmt.Fprintf(env.Err, "unknown source in --require: %s\n", strings.Join(unknown, ", "))
		return ExitUsage
	}
	var unknownComplete []string
	for _, name := range completeSources {
		if !provider.IsSource(name) && !slices.Contains(unknownComplete, name) {
			unknownComplete = append(unknownComplete, name)
		}
	}
	if len(unknownComplete) > 0 {
		fmt.Fprintf(env.Err, "unknown source in --require-complete: %s\n", strings.Join(unknownComplete, ", "))
		return ExitUsage
	}
	ctx := context.Background()
	if *refresh && env.RefreshImages != nil {
		env.RefreshImages()
	}
	pkgs, errs := env.inventory(ctx)
	secErrs, lifeErrs := env.secure(ctx, pkgs, *refresh)
	for key, why := range secErrs {
		errs[key] = why
	}
	r := env.report(pkgs, errs, lifeErrs)
	if *asJSON {
		env.printJSON(r)
	} else {
		env.printReport(r)
	}
	missingRequired := env.unreadable(r, required)
	var completeMissing []string
	if completeOn {
		if completeAll {
			if !r.Complete {
				completeMissing = []string{whyIncomplete(r)}
			}
		} else {
			completeMissing = env.incompleteFor(r, completeSources)
		}
	}
	partial := len(missingRequired) > 0 || len(completeMissing) > 0
	if partial {
		// Say what was not read even when the scan is also at risk, so a partial
		// answer never looks like a complete one.
		switch {
		case len(missingRequired) > 0:
			fmt.Fprintf(env.Err, "scan was not complete for %s\n", strings.Join(missingRequired, ", "))
		case completeAll:
			fmt.Fprintf(env.Err, "scan was not complete: %s\n", whyIncomplete(r))
		default:
			fmt.Fprintf(env.Err, "scan was not complete for %s: %s\n", strings.Join(completeSources, ", "), strings.Join(completeMissing, ", "))
		}
	}
	if !r.Safe {
		return ExitAtRisk
	}
	if partial {
		return ExitIncomplete
	}
	return ExitOK
}

// It never pulls, builds or runs anything, so a state here is never a claim
// about what is inside an image.
func (env Env) images(ctx context.Context, dir string) ([]image.Ref, map[string]string) {
	errs := map[string]string{}
	if env.FindImages == nil {
		return nil, errs
	}
	scan, err := env.FindImages(ctx, dir)
	if err != nil {
		errs["images"] = err.Error()
		return nil, errs
	}
	if scan.Capped != "" {
		errs["images"] = scan.Capped
	}
	if len(scan.Refs) == 0 {
		return nil, errs
	}
	var local []image.LocalImage
	asked := false
	if env.LocalImages != nil {
		if l, err := env.LocalImages(ctx); err == nil {
			local, asked = l, true
		}
	}
	if env.InspectImages == nil {
		return scan.Refs, errs
	}
	return env.InspectImages(ctx, scan.Refs, local, asked), errs
}

// A closed line or an unpublished tag is a real problem; a stale tag is a
// hint, unless the caller asked for it to count.
func imageRisk(refs []image.Ref, staleCounts bool) (atRisk, incomplete bool) {
	for _, r := range refs {
		switch {
		case r.Unresolved:
			incomplete = true
		case r.State == image.EOL || r.State == image.Gone:
			atRisk = true
		case r.State == image.Unknown:
			incomplete = true
		case staleCounts && r.State == image.Stale:
			atRisk = true
		}
	}
	return atRisk, incomplete
}

// An image named twice is scanned once. One built here has no registry copy, and
// one chosen at build time has no name yet, so neither can be scanned.
func (env Env) scanImages(ctx context.Context, refs []image.Ref, errs map[string]string, quiet bool) (found []ImageFinding, unscanned []string) {
	files := map[string][]string{}
	var names []string
	for _, r := range refs {
		at := r.File + ":" + itoa(r.Line)
		switch {
		case r.Unresolved:
			unscanned = append(unscanned, r.Image+" ("+at+", chosen at build time)")
		case r.State == image.Local:
			unscanned = append(unscanned, r.Image+" ("+at+", built on this machine)")
		case r.State == image.None, r.State == image.Gone:
		default:
			if files[r.Image] == nil {
				names = append(names, r.Image)
			}
			files[r.Image] = append(files[r.Image], at)
		}
	}
	for i, name := range names {
		if !quiet {
			fmt.Fprintf(env.Err, "scanning image %d of %d with trivy: %s\n", i+1, len(names), name)
		}
		vulns, err := env.ScanImage(ctx, name)
		if err != nil {
			errs["trivy "+name] = err.Error()
			continue
		}
		if len(vulns) == 0 {
			continue
		}
		f := ImageFinding{Image: name, Files: files[name], Advisories: vulns}
		for _, v := range vulns {
			if v.Fixed != "" {
				f.Fixable++
			}
		}
		found = append(found, f)
	}
	return found, unscanned
}

// A lockfile that could not be read, a manifest with no lockfile, or a scan
// that stopped early leaves the report incomplete, so a clean verdict never
// covers what wasn't read.
func (env Env) checkProject(args []string, refresh, prodOnly, asJSON, requireComplete, requireImages, scanImages bool) int {
	dir := "."
	if len(args) > 0 {
		dir = args[0]
	}
	ctx := context.Background()
	scan, err := env.FindProject(ctx, dir)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return ExitError
	}
	pr := &ProjectReport{Root: scan.Root, Capped: scan.Capped, Lockfiles: []LockfileReport{}}
	errs := map[string]string{}
	var unread []string
	var pkgs []provider.Package
	for _, p := range scan.Projects {
		for _, lf := range p.Lockfiles {
			pr.Lockfiles = append(pr.Lockfiles, LockfileReport{lf.Path, lf.Manager, len(lf.Packages), lf.Missing, lf.Err})
			if lf.Err != "" {
				errs[lf.Path] = lf.Err
			}
			if lf.Missing != "" {
				unread = append(unread, lf.Path+" ("+lf.Missing+")")
			}
			for _, pkg := range lf.Packages {
				if !prodOnly || !pkg.Dev {
					pkgs = append(pkgs, pkg)
				}
			}
		}
	}
	if scan.Capped != "" {
		errs["scan"] = scan.Capped
	}
	for _, dir := range scan.Shallow {
		unread = append(unread, dir+" (kho doesn't look deeper than this)")
	}
	pkgs = env.Latest(ctx, pkgs)
	secErrs, lifeErrs := env.secure(ctx, pkgs, refresh)
	for key, why := range secErrs {
		errs[key] = why
	}
	if refresh && env.RefreshImages != nil {
		env.RefreshImages()
	}
	refs, imageErrs := env.images(ctx, dir)
	for k, v := range imageErrs {
		errs[k] = v
	}
	var inside []ImageFinding
	if scanImages {
		var unscanned []string
		inside, unscanned = env.scanImages(ctx, refs, errs, asJSON)
		unread = append(unread, unscanned...)
	}
	r := env.report(pkgs, errs, lifeErrs)
	r.Images, r.VulnerableImages = refs, inside
	for _, f := range inside {
		if f.Fixable > 0 {
			r.Summary.ImagesVulnerable++
			r.Safe = false
		}
	}
	r.Summary.Images = len(refs)
	for _, ref := range refs {
		switch ref.State {
		case image.Stale:
			r.Summary.ImagesStale++
		case image.EOL:
			r.Summary.ImagesEOL++
		case image.Gone:
			r.Summary.ImagesGone++
		}
	}
	atRisk, imageIncomplete := imageRisk(refs, requireImages)
	if atRisk {
		r.Safe = false
	}
	r.Skipped, r.Project = nil, pr
	r.NotCovered = append(r.NotCovered, unread...)
	if len(pr.Lockfiles) == 0 {
		unread = append(unread, "no lockfiles found in "+scan.Root)
		r.NotCovered = append(r.NotCovered, unread[len(unread)-1])
	}
	packageComplete := len(errs) == 0 && len(unread) == 0 && coverageComplete(r.Coverage)
	imageComplete := len(errs) == 0 && len(unread) == 0 && !imageIncomplete
	r.Complete = packageComplete && !(requireImages && imageIncomplete)
	if asJSON {
		env.printJSON(r)
	} else {
		env.printReport(r)
	}
	if requireComplete && !packageComplete || requireImages && !imageComplete {
		fmt.Fprintf(env.Err, "check was not complete: %s\n", whyProjectIncomplete(r, unread))
	}
	switch {
	case !r.Safe:
		return ExitAtRisk
	case requireComplete && !packageComplete, requireImages && !imageComplete:
		return ExitIncomplete
	}
	return ExitOK
}

func whyProjectIncomplete(r Report, unread []string) string {
	reasons := slices.Clone(unread)
	reasons = append(reasons, coverageText(r.Coverage)...)
	for _, src := range slices.Sorted(maps.Keys(r.Errors)) {
		reasons = append(reasons, src+": "+r.Errors[src])
	}
	return strings.Join(reasons, ", ")
}

// splitSources reads the --require list as provider names, so "cask" from the
// JSON means brew, and returns the names kho does not know, so a typo fails
// loudly instead of passing as "nothing to check".
func splitSources(list string) (known, unknown []string) {
	sources := map[string]bool{}
	for _, p := range provider.All() {
		sources[p.Name()] = true
	}
	for _, name := range strings.Split(list, ",") {
		name = provider.ProviderOf(provider.Package{Source: strings.TrimSpace(name)})
		if name == "" {
			continue
		}
		if !sources[name] {
			unknown = append(unknown, name)
		} else if !slices.Contains(known, name) {
			known = append(known, name)
		}
	}
	return known, unknown
}

func (env Env) unreadable(r Report, required []string) []string {
	var missing []string
	for _, name := range required {
		switch {
		case r.Skipped[name] != "":
			missing = append(missing, name+" ("+r.Skipped[name]+")")
		case r.Errors[name] != "":
			missing = append(missing, name+" failed: "+r.Errors[name])
		case !env.reads(name):
			missing = append(missing, name+" ("+noProvider+")")
		}
	}
	return missing
}

func whyIncomplete(r Report) string {
	var reasons []string
	for _, src := range slices.Sorted(maps.Keys(r.Skipped)) {
		reasons = append(reasons, src+" ("+r.Skipped[src]+")")
	}
	for _, src := range slices.Sorted(maps.Keys(r.Errors)) {
		reasons = append(reasons, src+" failed: "+r.Errors[src])
	}
	reasons = append(reasons, r.NotCovered...)
	if len(reasons) == 0 {
		return "nothing to read"
	}
	return strings.Join(reasons, ", ")
}

func (env Env) printReport(r Report) {
	w := env.Out
	verdict := "✓ safe: no known advisories affect what's installed"
	if r.Project != nil {
		fmt.Fprintf(w, "project %s, %s\n", r.Project.Root, plural(len(r.Project.Lockfiles), "lockfile"))
		verdict = "✓ safe: no known advisories affect what the lockfiles pin"
	}
	if !r.Safe {
		verdict = atRiskVerdict(r)
	}
	if r.Safe && !r.Complete {
		verdict = "✓ safe for what was read: part of the machine could not be checked"
		if r.Project != nil {
			verdict = "✓ safe for what was read: part of the project could not be checked"
		}
	}
	fmt.Fprintf(w, "%s\n%d packages · %d outdated · %d pinned · %d with vulnerable dependencies\n",
		verdict, r.Summary.Packages, r.Summary.Outdated, r.Summary.Pinned, r.Summary.WithVulnerableDeps)
	for _, f := range r.Vulnerable {
		fmt.Fprintf(w, "\n%s/%s %s%s\n", f.Source, f.Name, f.Version, where(f))
		for _, a := range f.Advisories {
			fmt.Fprintf(w, "  %-8s %s  %s (fixed in %s)\n", cmp.Or(a.Severity, "UNKNOWN"), a.ID, a.Summary, cmp.Or(a.FixedIn, "no fix yet"))
		}
		if f.Fix != "" && f.Lockfile != "" && path.Dir(f.Lockfile) != "." {
			fmt.Fprintf(w, "  fix, in %s: %s\n", path.Dir(f.Lockfile), f.Fix)
		} else if f.Fix != "" {
			fmt.Fprintf(w, "  fix: %s\n", f.Fix)
		}
	}
	for _, s := range r.RiskySkills {
		fmt.Fprintf(w, "\nskill %s (%s): Gen %s, Socket %s, Snyk %s\n  report: %s\n", s.Name, s.Repo, s.Gen, s.Socket, s.Snyk, s.Report)
	}
	for _, s := range r.FlaggedSkills {
		fmt.Fprintf(w, "\nskill %s needs a look: %s\n", s.Name, s.Path)
		for _, n := range s.Notes {
			fmt.Fprintf(w, "  %s\n", n.Text)
		}
	}
	for _, e := range r.EOL {
		line := fmt.Sprintf("\n%s/%s %s is past its line", e.Source, e.Name, e.Version)
		if !e.EOL.IsZero() {
			line += ", since " + e.EOL.Format("2006-01-02")
		}
		if e.Supported != "" {
			line += "; a supported line is " + e.Supported
		}
		fmt.Fprintln(w, line)
	}
	if len(r.Images) > 0 {
		fmt.Fprintf(w, "\n%d images · %d stale · %d past their line · %d gone\n", len(r.Images), r.Summary.ImagesStale, r.Summary.ImagesEOL, r.Summary.ImagesGone)
		for _, img := range r.Images {
			line := fmt.Sprintf("  %s %-34s %-13s", img.Presence.Mark(), img.Image, stateWord(img))
			if img.Upstream != "" {
				line += " " + img.Upstream
			}
			if img.File != "" {
				line += "  (" + img.File + ":" + itoa(img.Line) + ")"
			}
			fmt.Fprintln(w, line)
			if img.Unresolved {
				fmt.Fprintf(w, "    chosen at build time by %s, so kho cannot say which image this is\n", img.Via)
			}
			if img.State == image.EOL {
				if img.EOL.IsZero() {
					fmt.Fprintf(w, "    %s is past its end of life\n", img.Repo)
				} else {
					fmt.Fprintf(w, "    %s stopped getting fixes on %s\n", img.Repo, img.EOL.Format("2006-01-02"))
				}
			}
		}
	}
	for _, f := range r.VulnerableImages {
		fmt.Fprintf(w, "\n%s (%s): %s, %d with a fix\n", f.Image, strings.Join(f.Files, ", "), plural(len(f.Advisories), "advisory"), f.Fixable)
		shown := 0
		for _, v := range f.Advisories {
			if v.Fixed == "" {
				continue
			}
			if shown == imageAdvisoriesShown {
				fmt.Fprintf(w, "  and %d more with a fix; --json lists every one\n", f.Fixable-shown)
				break
			}
			shown++
			fmt.Fprintf(w, "  %-8s %s  %s %s (fixed in %s)\n", v.Severity, v.ID, v.Package, v.Installed, v.Fixed)
		}
	}
	if len(r.NotCovered) > 0 {
		fmt.Fprintf(w, "\nnot covered: %s\n", strings.Join(r.NotCovered, ", "))
	}
	if len(r.Skipped) > 0 {
		var skipped []string
		for src, why := range r.Skipped {
			skipped = append(skipped, src+" ("+why+")")
		}
		slices.Sort(skipped)
		fmt.Fprintf(w, "\nnot checked, %s left out: %s\n", plural(len(skipped), "manager"), strings.Join(skipped, ", "))
	}
	for src, err := range r.Errors {
		fmt.Fprintf(w, "error from %s: %s\n", src, err)
	}
}

// An old base image can carry hundreds.
const imageAdvisoriesShown = 10

func atRiskVerdict(r Report) string {
	var parts []string
	if r.Summary.EOL > 0 {
		parts = append(parts, plural(r.Summary.EOL, "package")+" past "+pastLine(r.Summary.EOL))
	}
	if r.Summary.ImagesEOL > 0 {
		parts = append(parts, plural(r.Summary.ImagesEOL, "image")+" past "+pastLine(r.Summary.ImagesEOL))
	}
	if r.Summary.ImagesGone > 0 {
		parts = append(parts, plural(r.Summary.ImagesGone, "image tag")+" gone")
	}
	if r.Summary.ImagesVulnerable > 0 {
		parts = append(parts, plural(r.Summary.ImagesVulnerable, "vulnerable image"))
	}
	if r.Summary.Vulnerable > 0 {
		parts = append(parts, plural(r.Summary.Vulnerable, "vulnerable package"))
	}
	if r.Summary.RiskySkills > 0 {
		parts = append(parts, plural(r.Summary.RiskySkills, "risky skill"))
	}
	if r.Summary.UnsafeSkills > 0 {
		parts = append(parts, plural(r.Summary.UnsafeSkills, "unsafe skill"))
	}
	if len(parts) == 0 {
		parts = append(parts, plural(r.Summary.Vulnerable, "vulnerable package"))
		if r.Project == nil {
			parts = append(parts, plural(r.Summary.RiskySkills, "risky skill"))
		}
	}
	return "⚠ at risk: " + strings.Join(parts, ", ")
}

func pastLine(n int) string {
	if n == 1 {
		return "its line"
	}
	return "their line"
}

func where(f Finding) string {
	if f.Lockfile == "" {
		return ""
	}
	parts := []string{f.Lockfile}
	if f.Dev {
		parts = append(parts, "dev")
	}
	if len(f.Via) > 0 {
		parts = append(parts, "via "+strings.Join(f.Via, " > "))
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

func stateWord(r image.Ref) string {
	switch r.State {
	case image.Fresh:
		return "fresh"
	case image.Stale:
		return "stale"
	case image.EOL:
		return "past its line"
	case image.Gone:
		return "tag gone"
	case image.Pinned:
		return "pinned"
	case image.Local:
		return "built here"
	case image.None:
		return "nothing to ask"
	case image.Unknown:
		return "could not ask"
	}
	return "build time"
}

func itoa(n int) string { return strconv.Itoa(n) }

func plural(n int, thing string) string {
	if n == 1 {
		return "1 " + thing
	}
	if stem, ok := strings.CutSuffix(thing, "y"); ok {
		thing = stem + "ie"
	}
	return fmt.Sprintf("%d %ss", n, thing)
}

func find(pkgs []provider.Package, ref string) (provider.Package, error) {
	source, name, ok := strings.Cut(ref, "/")
	if !ok {
		return provider.Package{}, fmt.Errorf("%q is not source/name, like pipx/ruff", ref)
	}
	for _, p := range pkgs {
		if p.Source == source && p.Name == name {
			return p, nil
		}
	}
	return provider.Package{}, fmt.Errorf("%s is not installed", ref)
}

func namedVersions(pkgs []provider.Package, ref string) []string {
	source, name, ok := strings.Cut(ref, "/")
	if !ok {
		return nil
	}
	var versions []string
	for _, p := range pkgs {
		if p.Source == source && p.Name == name && !slices.Contains(versions, p.Version) {
			versions = append(versions, p.Version)
		}
	}
	return versions
}

func (env Env) provider(p provider.Package) provider.Provider {
	for _, pr := range env.Providers {
		if pr.Name() == provider.ProviderOf(p) {
			return pr
		}
	}
	return nil
}

type Detail struct {
	provider.Package
	Advisories     []Advisory  `json:"advisories"`
	VulnerableDeps []Finding   `json:"vulnerableDeps"`
	Audit          *RiskySkill `json:"audit,omitempty"`
	Fix            string      `json:"fix,omitempty"`
}

func (env Env) show(args []string) int {
	fs := env.flags("show")
	asJSON := fs.Bool("json", false, "print as JSON")
	rest, err := parse(fs, args)
	if err != nil || len(rest) != 1 {
		fmt.Fprintln(env.Err, "usage: kho show <source>/<name> [--json]")
		return ExitUsage
	}
	ctx := context.Background()
	pkgs, _ := env.inventory(ctx)
	if versions := namedVersions(pkgs, rest[0]); len(versions) > 1 {
		fmt.Fprintf(env.Err, "%s is installed at more than one version (%s), so kho show cannot pick one\n", rest[0], strings.Join(versions, ", "))
		return ExitError
	}
	p, err := find(pkgs, rest[0])
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return ExitError
	}
	one := []provider.Package{p}
	env.secure(ctx, one, false)
	p = one[0]
	r := env.report(one, nil, nil)
	d := Detail{Package: p, Advisories: []Advisory{}, VulnerableDeps: r.VulnerableDeps}
	if len(r.Vulnerable) > 0 {
		d.Advisories, d.Fix = r.Vulnerable[0].Advisories, r.Vulnerable[0].Fix
	}
	if a, ok := env.DB.Audits[vuln.AuditKey(p.Repo, p.Name)]; ok {
		d.Audit = &RiskySkill{p.Name, p.Repo, a.Gen, a.Socket, a.Snyk, vuln.SkillPage(p.Repo, p.Name)}
	}
	if *asJSON {
		env.printJSON(d)
		return ExitOK
	}
	fmt.Fprintf(env.Out, "%s/%s %s (latest %s)\n%s\n", p.Source, p.Name, p.Version, cmp.Or(p.Latest, "unknown"), p.Desc)
	for _, a := range d.Advisories {
		fmt.Fprintf(env.Out, "  %-8s %s  %s (fixed in %s)\n  %s\n", cmp.Or(a.Severity, "UNKNOWN"), a.ID, a.Summary, cmp.Or(a.FixedIn, "no fix yet"), a.URL)
	}
	if len(d.Advisories) == 0 {
		if why := env.coverage(p); why != "" {
			fmt.Fprintf(env.Out, "not covered: %s\n", why)
		}
	}
	if d.Fix != "" {
		fmt.Fprintf(env.Out, "fix: %s\n", d.Fix)
	}
	return ExitOK
}

// searchTimeout bounds a search, so one slow registry cannot hold the command
// open. A registry answers in a second or two; twenty is generous.
const searchTimeout = 20 * time.Second

// noProvider is the report's reason for a requested manager that is neither
// ready nor listed as skipped. That is an inconsistent Env, but the report says
// something instead of dropping the source silently.
const noProvider = "not on this machine"

// Version is empty in every result, because search lists what the machine does
// not have. Latest is empty when the registry gave none.
type SearchReport struct {
	Query       string             `json:"query"`
	Results     []provider.Package `json:"results"`
	NotSearched []string           `json:"notSearched"`
	Skipped     map[string]string  `json:"skipped"`
	Errors      map[string]string  `json:"errors"`
}

type searchTask struct {
	manager  string
	labels   []string
	find     bool
	label    string
	provider provider.Provider
	fail     error
}

type searchAnswer struct {
	pkgs []provider.Package
	err  error
}

// One source that fails never hides the ones that answered: its error goes to
// stderr and into the JSON, and the exit is 1 only when nothing answered.
func (env Env) search(args []string) int {
	fs := env.flags("search")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	source := fs.String("source", "", "comma separated sources to search, like brew,npm")
	limit := fs.Int("limit", provider.DefaultSearchLimit, "how many results to ask each source for")
	rest, err := parse(fs, args)
	if err != nil {
		return ExitUsage
	}
	query := strings.TrimSpace(strings.Join(rest, " "))
	if query == "" {
		fmt.Fprintln(env.Err, "usage: kho search <query...> [--source brew,npm] [--limit N] [--json]")
		return ExitUsage
	}
	// One character is too broad to be a search; registries would answer with
	// hundreds of names nobody asked for.
	if utf8.RuneCountInString(query) < 2 {
		fmt.Fprintln(env.Err, "search needs at least 2 characters")
		return ExitUsage
	}
	if *limit < 1 {
		fmt.Fprintln(env.Err, "--limit must be at least 1")
		return ExitUsage
	}
	if docker, ok := dockerSource(env.Err, *source); !ok {
		return ExitUsage
	} else if docker {
		return env.searchDocker(query, min(*limit, provider.MaxSearchLimit), *asJSON)
	}
	labels, ok := env.searchLabels(*source)
	if !ok {
		return ExitUsage
	}
	ones, skipped := env.searchPlan(labels)
	start := env.Now()
	answers := runSearch(ones, query, *limit)
	report := SearchReport{Query: query, Results: []provider.Package{}, NotSearched: []string{}, Skipped: skipped, Errors: map[string]string{}}
	var searched []string
	answered := 0
	for i, one := range ones {
		if answers[i].err != nil {
			report.Errors[one.manager] = answers[i].err.Error()
			continue
		}
		answered++
		searched = append(searched, one.labels...)
		report.Results = append(report.Results, answers[i].pkgs...)
	}
	if labels == nil {
		// A manager with only an exact-name lookup is still useful, so name it
		// rather than dropping it silently.
		for _, p := range provider.Finders(env.Providers) {
			if _, ok := p.(provider.Searcher); ok {
				continue
			}
			report.NotSearched = append(report.NotSearched, p.Name())
		}
	}
	if *asJSON {
		env.printJSON(report)
	} else {
		env.printSearch(report, searched, env.Now().Sub(start))
	}
	for _, manager := range slices.Sorted(maps.Keys(report.Errors)) {
		fmt.Fprintf(env.Err, "%s could not search: %s\n", manager, report.Errors[manager])
	}
	if labels != nil {
		env.printNotOnMachine(labels, report.Skipped)
	}
	switch {
	case answered > 0:
		return ExitOK
	case len(ones) == 0 && labels == nil:
		fmt.Fprintln(env.Err, "no package manager on this machine can search by keyword")
	default:
		fmt.Fprintln(env.Err, "could not search any package manager")
	}
	return ExitError
}

// Docker Hub holds images, not packages, so it is searched on its own.
func dockerSource(errOut io.Writer, list string) (docker, ok bool) {
	var labels []string
	for _, raw := range strings.Split(list, ",") {
		if label := strings.TrimSpace(raw); label != "" {
			labels = append(labels, label)
		}
	}
	if !slices.Contains(labels, dockerHubSource) {
		return false, true
	}
	if len(labels) > 1 {
		fmt.Fprintln(errOut, "--source docker searches Docker Hub alone; search package sources separately")
		return false, false
	}
	return true, true
}

const dockerHubSource = "docker"

type ImageSearchReport struct {
	Query   string            `json:"query"`
	Results []ImageResult     `json:"results"`
	Errors  map[string]string `json:"errors"`
}

// Tag is the one docker pull fetches when none is named.
type ImageResult struct {
	Source string `json:"source"`
	registry.HubRepo
	Tag string `json:"tag"`
}

func (env Env) searchDocker(query string, limit int, asJSON bool) int {
	report := ImageSearchReport{Query: query, Results: []ImageResult{}, Errors: map[string]string{}}
	start := env.Now()
	var repos []registry.HubRepo
	err := errors.New("no Docker Hub client")
	if env.SearchHub != nil {
		ctx, cancel := context.WithTimeout(context.Background(), searchTimeout)
		repos, err = env.SearchHub(ctx, query, limit)
		cancel()
	}
	if err != nil {
		report.Errors[dockerHubSource] = err.Error()
	}
	for _, r := range repos {
		report.Results = append(report.Results, ImageResult{Source: dockerHubSource, HubRepo: r, Tag: "latest"})
	}
	switch {
	case asJSON:
		env.printJSON(report)
	case err == nil && len(report.Results) == 0:
		fmt.Fprintf(env.Out, "no images match %q on Docker Hub\n", query)
		fmt.Fprintf(env.Out, "searched Docker Hub in %s\n", secs(env.Now().Sub(start)))
	case err == nil:
		env.printImageRows(report.Results)
		fmt.Fprintf(env.Out, "\nsearched Docker Hub in %s\n", secs(env.Now().Sub(start)))
	}
	if err != nil {
		fmt.Fprintf(env.Err, "Docker Hub could not search: %s\n", err)
		return ExitError
	}
	return ExitOK
}

func (env Env) printImageRows(rows []ImageResult) {
	refs, pulls := make([]string, len(rows)), make([]string, len(rows))
	refW, pullW := 0, 0
	for i, r := range rows {
		refs[i] = oneLine(r.Name + ":" + r.Tag)
		pulls[i] = registry.Count(r.Pulls) + " pulls"
		refW = max(refW, utf8.RuneCountInString(refs[i]))
		pullW = max(pullW, utf8.RuneCountInString(pulls[i]))
	}
	for i, r := range rows {
		line := fmt.Sprintf("%-*s  %-*s", refW, refs[i], pullW, pulls[i])
		if r.Official {
			line += "  official"
		}
		if d := oneLine(r.Description); d != "" {
			line += "  " + d
		}
		fmt.Fprintln(env.Out, strings.TrimRight(line, " "))
	}
}

func (env Env) searchLabels(list string) ([]string, bool) {
	if strings.TrimSpace(list) == "" {
		return nil, true
	}
	var labels, unknown, deferred []string
	for _, raw := range strings.Split(list, ",") {
		label := strings.TrimSpace(raw)
		if label == "" {
			continue
		}
		if !provider.IsSource(label) {
			if !slices.Contains(unknown, label) {
				unknown = append(unknown, label)
			}
			continue
		}
		manager := provider.ProviderOf(provider.Package{Source: label})
		if provider.DeferredSource(manager) {
			if !slices.Contains(deferred, label) {
				deferred = append(deferred, label)
			}
			continue
		}
		if !slices.Contains(labels, label) {
			labels = append(labels, label)
		}
	}
	if len(unknown) > 0 {
		fmt.Fprintf(env.Err, "unknown source in --source: %s\n", strings.Join(unknown, ", "))
		return nil, false
	}
	if len(deferred) > 0 {
		fmt.Fprintf(env.Err, "--source %s is not supported yet\n", strings.Join(deferred, ", "))
		return nil, false
	}
	if len(labels) == 0 {
		fmt.Fprintln(env.Err, "no source named in --source")
		return nil, false
	}
	return labels, true
}

func (env Env) searchPlan(labels []string) ([]searchTask, map[string]string) {
	skipped := map[string]string{}
	if labels == nil {
		for name, why := range env.Skipped {
			skipped[name] = why
		}
		var ones []searchTask
		for _, p := range provider.Searchers(env.Providers) {
			ones = append(ones, searchTask{manager: p.Name(), labels: sourceLabels(p.Name()), provider: p})
		}
		return ones, skipped
	}
	var ones []searchTask
	seen := map[string]bool{}
	for _, label := range labels {
		manager := provider.ProviderOf(provider.Package{Source: label})
		if seen[manager] {
			continue
		}
		seen[manager] = true
		var group []string
		for _, other := range labels {
			if provider.ProviderOf(provider.Package{Source: other}) == manager {
				group = append(group, other)
			}
		}
		p := provider.ProviderNamed(env.Providers, manager)
		if p == nil {
			if why, ok := env.Skipped[manager]; ok {
				skipped[manager] = why
			} else {
				skipped[manager] = noProvider
			}
			continue
		}
		one := searchTask{manager: manager, labels: group, provider: p}
		if _, ok := p.(provider.Searcher); ok {
		} else if _, ok := p.(provider.Finder); ok {
			one.find, one.label = true, group[0]
		} else {
			one.fail = fmt.Errorf("%s cannot search yet", manager)
		}
		ones = append(ones, one)
	}
	return ones, skipped
}

// One deadline for every source, so a single slow manager cannot hold the
// command open. Answers keep the plan's order.
func runSearch(ones []searchTask, query string, limit int) []searchAnswer {
	ctx, cancel := context.WithTimeout(context.Background(), searchTimeout)
	defer cancel()
	answers := make([]searchAnswer, len(ones))
	var wg sync.WaitGroup
	for i, one := range ones {
		if one.fail != nil {
			answers[i] = searchAnswer{err: one.fail}
			continue
		}
		wg.Go(func() {
			answers[i] = askSource(ctx, one, query, limit)
		})
	}
	wg.Wait()
	return answers
}

// A keyword manager may return packages for more than one label, as brew does
// for formulae and casks, so its answer is narrowed to the labels asked for.
func askSource(ctx context.Context, one searchTask, query string, limit int) searchAnswer {
	if one.find {
		f, ok := one.provider.(provider.Finder)
		if !ok {
			return searchAnswer{err: fmt.Errorf("%s cannot resolve an exact name yet", one.manager)}
		}
		p, err := f.Find(ctx, one.label, query)
		if err != nil || p.Name == "" {
			// A name-only manager either resolves the name or does not; a miss
			// is no match, as the panel shows, not a failed source.
			return searchAnswer{}
		}
		return searchAnswer{pkgs: []provider.Package{p}}
	}
	s, ok := one.provider.(provider.Searcher)
	if !ok {
		return searchAnswer{err: fmt.Errorf("%s cannot search by keyword yet", one.manager)}
	}
	pkgs, err := s.Search(ctx, query, limit)
	if err != nil {
		return searchAnswer{err: err}
	}
	out := make([]provider.Package, 0, len(pkgs))
	for _, p := range pkgs {
		if slices.Contains(one.labels, p.Source) {
			out = append(out, p)
		}
	}
	return searchAnswer{pkgs: out}
}

func sourceLabels(manager string) []string {
	if manager == "brew" {
		return []string{"brew", "cask"}
	}
	return []string{manager}
}

func (env Env) printSearch(r SearchReport, searched []string, took time.Duration) {
	if len(searched) > 0 {
		if len(r.Results) > 0 {
			env.printSearchRows(r.Results)
			fmt.Fprintln(env.Out)
		} else {
			fmt.Fprintf(env.Out, "no packages match %q\n", r.Query)
		}
		fmt.Fprintf(env.Out, "searched %s in %s\n", strings.Join(searched, ", "), secs(took))
	}
	if len(r.NotSearched) > 0 {
		fmt.Fprintf(env.Out, "%s cannot search by keyword; install one by exact name, like kho install %s/ruff@latest\n",
			joinWords(r.NotSearched), r.NotSearched[0])
	}
}

func (env Env) printSearchRows(pkgs []provider.Package) {
	refs, versions, descs := make([]string, len(pkgs)), make([]string, len(pkgs)), make([]string, len(pkgs))
	refW, verW := 0, 0
	for i, p := range pkgs {
		refs[i] = oneLine(p.Source + "/" + p.Name)
		versions[i] = cmp.Or(oneLine(p.Latest), "?")
		descs[i] = oneLine(p.Desc)
		refW = max(refW, utf8.RuneCountInString(refs[i]))
		verW = max(verW, utf8.RuneCountInString(versions[i]))
	}
	for i := range pkgs {
		line := fmt.Sprintf("%-*s  %-*s", refW, refs[i], verW, versions[i])
		if descs[i] != "" {
			line += "  " + descs[i]
		}
		fmt.Fprintln(env.Out, strings.TrimRight(line, " "))
	}
}

func (env Env) printNotOnMachine(labels []string, skipped map[string]string) {
	seen := map[string]bool{}
	for _, label := range labels {
		manager := provider.ProviderOf(provider.Package{Source: label})
		if seen[manager] {
			continue
		}
		seen[manager] = true
		why, ok := skipped[manager]
		if !ok {
			continue
		}
		if why == noProvider {
			fmt.Fprintf(env.Err, "%s is not on this machine\n", manager)
			continue
		}
		fmt.Fprintf(env.Err, "%s is not on this machine (%s)\n", manager, why)
	}
}

func secs(d time.Duration) string {
	return strconv.FormatFloat(d.Seconds(), 'f', 1, 64) + "s"
}

func joinWords(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// ansiEscape matches the terminal escape sequences a registry can slip into a
// name or a description: colour codes, cursor moves and title settings.
var ansiEscape = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]|\x1b\\][^\x07]*\x07|\x1b.")

// oneLine strips terminal escapes and control characters and folds text from a
// registry to one line, so a description can never move the cursor or redraw
// the terminal.
func oneLine(s string) string {
	s = ansiEscape.ReplaceAllString(s, "")
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case unicode.IsControl(r):
		default:
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

type InstallResult struct {
	Package string   `json:"package"`
	From    string   `json:"from"`
	To      string   `json:"to"`
	Command []string `json:"command"`
	Ran     bool     `json:"ran"`
	Error   string   `json:"error,omitempty"`
	// New is true when kho installs a package the machine did not have, so
	// From is empty and the command came from InstallNewCmd.
	New       bool      `json:"new,omitempty"`
	Published time.Time `json:"published,omitzero"`
	Notes     []string  `json:"notes,omitempty"`
	// Checks is what kho saw in a new skill before installing it.
	Checks []provider.SkillNote `json:"checks,omitempty"`
}

// Nothing but a version the registry lists reaches the package manager, and
// it runs only with --yes.
func (env Env) install(args []string) int {
	fs := env.flags("install")
	yes := fs.Bool("yes", false, "run it; without this kho only prints what it would run")
	deep := fs.Bool("deep", false, "for a new skill, also read every script it bundles")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	rest, err := parse(fs, args)
	if err != nil || len(rest) != 1 {
		fmt.Fprintln(env.Err, "usage: kho install <source>/<name>@<version|latest> [--yes] [--deep] [--json]")
		return ExitUsage
	}
	// Split on the last @, because a scoped npm or Go module name carries one
	// of its own: npm/@scope/tool@1.2.3 is one ref and one version, not two.
	at := strings.LastIndex(rest[0], "@")
	ref, version := rest[0], ""
	if at > 0 {
		ref, version = rest[0][:at], rest[0][at+1:]
	}
	if version == "" {
		fmt.Fprintln(env.Err, "say which version: kho install <source>/<name>@<version|latest>")
		return ExitUsage
	}
	ctx := context.Background()
	pkgs, errs := env.inventory(ctx)
	var res InstallResult
	var cmd *exec.Cmd
	if p, err := find(pkgs, ref); err == nil {
		if version == "latest" {
			version = p.Latest
		}
		cmd, err = provider.InstallCmd(p, version)
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return ExitError
		}
		rel, err := env.release(ctx, p, version)
		if err != nil && listsVersions(p) {
			fmt.Fprintln(env.Err, err)
			return ExitError
		}
		res = InstallResult{Package: ref, From: p.Version, To: version, Command: cmd.Args, Published: rel.Date}
	} else {
		var code int
		res, cmd, code = env.installNew(ctx, ref, version, errs, *deep)
		if code != ExitOK {
			return code
		}
	}
	if note := provider.AgeNote(res.Published, env.Now()); note != "" {
		res.Notes = append(res.Notes, note)
		if !*asJSON {
			fmt.Fprintf(env.Err, "note: %s\n", note)
		}
	}
	refused := false
	for _, c := range res.Checks {
		if !*asJSON {
			mark := map[string]string{provider.NoteWarn: "⚠ ", provider.NoteCaution: "⚠ ", provider.NoteOK: "✓ "}[c.Level]
			fmt.Fprintf(env.Err, "%s%s\n", mark, c.Text)
		}
		refused = refused || c.Blocks()
	}
	switch {
	case *yes && refused:
		res.Error = "not installed: this skill looks unsafe, so only a person can install it, from the kho terminal app"
	case *yes:
		env.runInstall(cmd, &res)
	}
	if *asJSON {
		env.printJSON(res)
	} else if !res.Ran && res.Error == "" {
		fmt.Fprintf(env.Out, "would run: %s\nadd --yes to run it\n", strings.Join(cmd.Args, " "))
	}
	if res.Error != "" {
		if !*asJSON {
			fmt.Fprintln(env.Err, res.Error)
		}
		return ExitError
	}
	return ExitOK
}

func (env Env) runInstall(cmd *exec.Cmd, res *InstallResult) {
	start := env.Now()
	out, err := env.Run(cmd)
	res.Ran = true
	e := history.Entry{At: start, Kind: history.Change, Command: cmd.Args, Took: env.Now().Sub(start), Output: out}
	if err != nil {
		res.Error, e.Err = err.Error(), err.Error()
	}
	env.Log.Add(e)
}

// The version is resolved and checked before the command is printed, as for
// an installed package.
func (env Env) installNew(ctx context.Context, ref, version string, errs map[string]string, deep bool) (InstallResult, *exec.Cmd, int) {
	res := InstallResult{Package: ref, New: true}
	source, name, ok := strings.Cut(ref, "/")
	if !ok {
		fmt.Fprintf(env.Err, "%q is not source/name, like pipx/ruff\n", ref)
		return res, nil, ExitError
	}
	if !provider.IsSource(source) {
		fmt.Fprintf(env.Err, "%q is not a source kho knows; try %s\n", source, provider.SourceList())
		return res, nil, ExitError
	}
	manager := provider.ProviderOf(provider.Package{Source: source})
	// A manager that failed to read may hold the package already, so this is
	// not the moment to install over it.
	if why := errs[manager]; why != "" {
		fmt.Fprintf(env.Err, "%s could not be read: %s\n", source, why)
		return res, nil, ExitError
	}
	if why, ok := env.Skipped[manager]; ok {
		fmt.Fprintf(env.Err, "%s is not on this machine (%s)\n", source, why)
		return res, nil, ExitError
	}
	p := provider.ProviderNamed(env.Providers, manager)
	if p == nil {
		fmt.Fprintf(env.Err, "%s is not on this machine\n", source)
		return res, nil, ExitError
	}
	finder, ok := p.(provider.Finder)
	if !ok {
		fmt.Fprintf(env.Err, "kho can't install new %s packages yet\n", source)
		return res, nil, ExitError
	}
	candidate, err := finder.Find(ctx, source, name)
	if err != nil {
		fmt.Fprintf(env.Err, "could not find %s in %s: %s\n", name, source, err)
		return res, nil, ExitError
	}
	if candidate.Name == "" {
		candidate.Name = name
	}
	if candidate.Source == "" {
		candidate.Source = source
	}
	if version == "latest" {
		if candidate.Latest == "" {
			fmt.Fprintf(env.Err, "no latest version known for %s\n", name)
			return res, nil, ExitError
		}
		version = candidate.Latest
	}
	cmd, err := provider.InstallNewCmd(candidate, version)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return res, nil, ExitError
	}
	res.To = version
	rel, err := env.release(ctx, candidate, version)
	if err != nil && listsVersions(candidate) {
		if candidate.Source != "go" {
			fmt.Fprintln(env.Err, err)
			return res, nil, ExitError
		}
		// A Go package path is not a module path, so the proxy may not
		// list the version kho asked for. go install changes nothing when
		// that check fails, so the command is the final check.
		fmt.Fprintf(env.Err, "note: %s; go install is the final check\n", err)
	}
	res.Command, res.Published = cmd.Args, rel.Date
	if candidate.Source == "skills" {
		res.Checks = env.checkSkill(ctx, candidate, deep)
	}
	return res, cmd, ExitOK
}

func (env Env) checkSkill(ctx context.Context, p provider.Package, deep bool) []provider.SkillNote {
	quick, cancel := context.WithTimeout(ctx, provider.SkillCheckTimeout)
	defer cancel()
	var audit, age provider.SkillNote
	var doc provider.SkillDoc
	var docErr error
	var g errgroup.Group
	g.Go(func() error {
		got, err := env.Audits(quick, map[string][]string{p.Repo: {provider.SkillSlug(p)}})
		audit = provider.AuditNote(p, got, err)
		return nil
	})
	g.Go(func() error {
		doc, docErr = env.ReadSkill(quick, p)
		return nil
	})
	g.Go(func() error {
		created, err := env.RepoCreated(quick, p.Repo)
		if err != nil {
			age = provider.NotChecked(provider.CheckRepoAge, err)
		} else {
			age = provider.RepoAgeNote(created, env.Now())
		}
		return nil
	})
	g.Wait()
	notes := []provider.SkillNote{audit}
	if docErr != nil {
		notes = append(notes, provider.NotChecked(provider.CheckInside, docErr))
	} else {
		notes = append(notes, provider.InspectSkill(p, doc)...)
	}
	notes = append(notes, age)
	if deep {
		if docErr != nil {
			notes = append(notes, provider.NotChecked(provider.CheckScripts, docErr))
		} else {
			notes = append(notes, env.ScanScripts(ctx, p, doc)...)
		}
	}
	for i := range notes {
		notes[i].Text = oneLine(notes[i].Text)
	}
	return notes
}

type RemoveResult struct {
	Package string   `json:"package"`
	Version string   `json:"version"`
	Command []string `json:"command"`
	Ran     bool     `json:"ran"`
	Error   string   `json:"error,omitempty"`
	Notes   []string `json:"notes,omitempty"`
}

// Like install, it changes nothing without --yes, and a package it cannot see
// is an error rather than a silent success.
func (env Env) remove(args []string) int {
	fs := env.flags("remove")
	// The flag package would print its own error and a flag dump to stderr;
	// kho prints one line instead, and none of it when JSON was asked for.
	fs.SetOutput(io.Discard)
	yes := fs.Bool("yes", false, "run it; without this kho only prints what it would run")
	force := fs.Bool("force", false, "override Homebrew's refusal when another installed formula needs it")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	rest, err := parse(fs, args)
	if err != nil || len(rest) != 1 {
		// A caller that asked for JSON gets JSON even when the arguments are
		// wrong, so nothing has to parse the usage text.
		reason := "usage: kho remove <source>/<name> [--yes] [--force] [--json]"
		if err != nil && !errors.Is(err, flag.ErrHelp) {
			reason = err.Error()
		}
		// A flag parse stops at the first unknown flag, so --json may not have
		// been read yet when the arguments are already wrong.
		return env.removeFail(*asJSON || hasFlag(args, "--json"), "", "", reason, ExitUsage)
	}
	ref := rest[0]
	source, _, hasSource := strings.Cut(ref, "/")
	switch {
	case !hasSource:
		return env.removeFail(*asJSON, ref, "", fmt.Sprintf("%q is not source/name, like pipx/ruff", ref), ExitUsage)
	case !provider.IsSource(source):
		return env.removeFail(*asJSON, ref, "", fmt.Sprintf("%q is not a source kho knows; try %s", source, provider.SourceList()), ExitUsage)
	case *force && source != "brew":
		return env.removeFail(*asJSON, ref, "", fmt.Sprintf("--force is for Homebrew formulae; %s has no dependency check to override", source), ExitUsage)
	}
	packages, errs := env.inventoryList(context.Background())
	p, err := find(packages, ref)
	if err != nil {
		reason, code := env.removeMiss(ref, packages, errs)
		return env.removeFail(*asJSON, ref, "", reason, code)
	}
	cmd, err := provider.RemoveCmd(p, *force)
	if err != nil {
		return env.removeFail(*asJSON, ref, p.Version, err.Error(), ExitError)
	}
	var notes []string
	if p.Dependency {
		switch {
		case *force:
			notes = append(notes, fmt.Sprintf("%s is installed as another package's dependency; removing it leaves that package broken until it is installed again", p.Name))
		case p.Source == "brew":
			notes = append(notes, fmt.Sprintf("%s is installed as another package's dependency; the manager may refuse, and --force goes ahead anyway", p.Name))
		default:
			notes = append(notes, fmt.Sprintf("%s is installed as another package's dependency", p.Name))
		}
	}
	if p.Source == "mise" {
		// mise keeps what mise.toml asks for, so an uninstall alone can be
		// undone by the next `mise install`.
		notes = append(notes, "kho can't remove it from mise.toml, so mise may install it again")
		var others []string
		for _, v := range p.Versions {
			if v != p.Version {
				others = append(others, v)
			}
		}
		if len(others) > 0 {
			notes = append(notes, fmt.Sprintf("%s also has %s installed; kho removes only %s", p.Name, strings.Join(others, ", "), p.Version))
		}
	}
	// Notes are for a person reading a terminal; a caller that asked for JSON
	// gets the object, notes included.
	if !*asJSON {
		for _, n := range notes {
			fmt.Fprintf(env.Err, "note: %s\n", n)
		}
	}
	res := RemoveResult{Package: ref, Version: p.Version, Command: cmd.Args, Notes: notes}
	if *yes {
		start := env.Now()
		out, err := env.Run(cmd)
		res.Ran = true
		e := history.Entry{At: start, Kind: history.Change, Command: cmd.Args, Took: env.Now().Sub(start), Output: out}
		if err != nil {
			res.Error, e.Err = err.Error(), err.Error()
		}
		env.Log.Add(e)
	}
	switch {
	case *asJSON:
		env.printJSON(res)
	case !res.Ran:
		fmt.Fprintf(env.Out, "would run: %s\nadd --yes to run it\n", joinArgs(cmd.Args))
	case res.Error != "":
		// the manager's failure is the whole story, and it goes to stderr
	case p.Version == "":
		fmt.Fprintf(env.Out, "removed %s\n", ref)
	default:
		fmt.Fprintf(env.Out, "removed %s %s\n", ref, p.Version)
	}
	if res.Error != "" {
		if !*asJSON {
			fmt.Fprintln(env.Err, res.Error)
		}
		return ExitError
	}
	return ExitOK
}

// sameVersion says whether a version typed in a ref names what is installed.
// A bare prefix is not enough: "2" is not the installed 26.13.0, and telling a
// person to remove node would remove a package they did not name.
func sameVersion(installed, typed string) bool {
	if installed == typed {
		return true
	}
	for _, sep := range []string{".", "-", "_", "+"} {
		if strings.HasPrefix(installed, typed+sep) {
			return true
		}
	}
	return false
}

// hasFlag reports whether args name flag before any "--", since a flag after it
// is a positional argument.
func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		// Go's flag package takes --json and -json, but a bare "json" is a
		// positional argument and must not switch the output on.
		if a == name || a == "-"+strings.TrimLeft(name, "-") {
			return true
		}
	}
	return false
}

// A failure is JSON when that was asked for, so a caller never parses prose.
func (env Env) removeFail(asJSON bool, ref, version, reason string, code int) int {
	if asJSON {
		env.printJSON(RemoveResult{Package: ref, Version: version, Error: reason})
		return code
	}
	fmt.Fprintln(env.Err, reason)
	return code
}

// joinArgs prints argv quoted the way a shell would need it, so the dry run
// line can be copied and still be the one command kho would run.
func joinArgs(args []string) string {
	out := make([]string, len(args))
	for i, a := range args {
		if a != "" && strings.IndexFunc(a, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("@%_+=:,./-", r))
		}) < 0 {
			out[i] = a
			continue
		}
		out[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(out, " ")
}

// A manager that failed or is not on this machine is not the same as a package
// that isn't installed, a version in the ref is a usage error rather than a
// missing package, and a name installed under another manager is worth naming.
func (env Env) removeMiss(ref string, packages []provider.Package, errs map[string]string) (string, int) {
	source, name, _ := strings.Cut(ref, "/")
	manager := provider.ProviderOf(provider.Package{Source: source})
	if why := errs[manager]; why != "" {
		return source + " could not be read: " + why, ExitError
	}
	if why := env.Skipped[manager]; why != "" {
		return source + " is not on this machine (" + why + ")", ExitError
	}
	// A scoped npm name carries an @ of its own, so the version is the last one.
	if at := strings.LastIndex(ref, "@"); at > 0 {
		base, suffix := ref[:at], ref[at+1:]
		if p, err := find(packages, base); err == nil {
			// Homebrew names carry an @ of their own (node@24, python@3.12), so
			// a suffix that is not the installed version is part of the name,
			// and naming the base would point at a different package.
			if (p.Version != "" && sameVersion(p.Version, suffix)) || (source != "brew" && source != "cask") {
				return "remove takes the installed version, so leave @version off: kho remove " + base, ExitUsage
			}
		}
	}
	for _, other := range packages {
		if other.Name == name && other.Source != source {
			return fmt.Sprintf("%s is installed as %s/%s, not %s/%s", name, other.Source, other.Name, source, name), ExitUsage
		}
	}
	return ref + " is not installed", ExitError
}

// Homebrew and the skills CLI install only their newest, and their version
// lists come from GitHub, so a version missing there is no reason to refuse.
func listsVersions(p provider.Package) bool {
	return p.Source != "brew" && p.Source != "cask" && p.Source != "skills"
}

func (env Env) release(ctx context.Context, p provider.Package, version string) (provider.Release, error) {
	pr := env.provider(p)
	if pr == nil {
		return provider.Release{}, fmt.Errorf("no provider for %s", p.Source)
	}
	rels, err := pr.Versions(ctx, p)
	if err != nil {
		return provider.Release{}, fmt.Errorf("could not list %s versions: %w", p.Name, err)
	}
	// A skill's version is a folder hash and its releases are commits, so they
	// never match by name.
	if p.Source == "skills" && len(rels) > 0 {
		return rels[0], nil
	}
	if p.Source == "brew" {
		version = provider.BrewVersion(version)
	}
	for _, r := range rels {
		if r.Version == version || provider.TagVersion(r.Version) == provider.TagVersion(version) {
			return r, nil
		}
	}
	if p.Source == "go" && env.Major != nil {
		if path := env.Major(ctx, p.Origin, version); path != "" {
			return provider.Release{}, fmt.Errorf("%s has no published version %q in %s, but %s does; kho cannot install across a major module yet",
				p.Name, version, p.Origin, path)
		}
	}
	return provider.Release{}, fmt.Errorf("%s has no published version %q", p.Name, version)
}

func (env Env) history(args []string) int {
	fs := env.flags("history")
	asJSON := fs.Bool("json", false, "print as JSON")
	changes := fs.Bool("changes", false, "only commands that changed the machine")
	n := fs.Int("n", 50, "how many to show")
	if _, err := parse(fs, args); err != nil {
		return ExitUsage
	}
	var es []history.Entry
	for _, e := range env.Log.Entries() {
		if (!*changes || e.Kind == history.Change) && len(es) < *n {
			es = append(es, e)
		}
	}
	if *asJSON {
		if es == nil {
			es = []history.Entry{}
		}
		env.printJSON(es)
		return ExitOK
	}
	for _, e := range es {
		result := "ok"
		if e.Err != "" {
			result = e.Err
		}
		fmt.Fprintf(env.Out, "%s  %-6s  %s  (%s)\n", e.At.Format("2006-01-02 15:04:05"), e.Kind, strings.Join(e.Command, " "), result)
	}
	return ExitOK
}

type ListedPackage struct {
	provider.Package
	Status string `json:"status"`
}

func (env Env) list() int {
	pkgs, errs := env.inventory(context.Background())
	if pkgs == nil {
		pkgs = []provider.Package{}
	}
	listed := make([]ListedPackage, 0, len(pkgs))
	for _, p := range pkgs {
		listed = append(listed, ListedPackage{Package: p, Status: provider.StatusWord(p)})
	}
	env.printJSON(listed)
	for src, err := range errs {
		fmt.Fprintf(env.Err, "%s: %s\n", src, err)
	}
	if len(errs) > 0 {
		return ExitError
	}
	return ExitOK
}

func RunCommand(w io.Writer) func(*exec.Cmd) (string, error) {
	return func(cmd *exec.Cmd) (string, error) {
		pr, pw := io.Pipe()
		cmd.Stdout, cmd.Stderr = pw, pw
		var out strings.Builder
		done := make(chan struct{})
		go func() {
			sc := bufio.NewScanner(pr)
			for sc.Scan() {
				fmt.Fprintln(w, sc.Text())
				out.WriteString(sc.Text() + "\n")
			}
			close(done)
		}()
		err := cmd.Run()
		pw.Close()
		<-done
		s := out.String()
		if len(s) > history.MaxOutput {
			s = s[len(s)-history.MaxOutput:]
		}
		return s, err
	}
}
