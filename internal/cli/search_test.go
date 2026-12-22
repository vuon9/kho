package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vuon9/kho/internal/history"
	"github.com/vuon9/kho/internal/provider"
	"github.com/vuon9/kho/internal/registry"
	"github.com/vuon9/kho/internal/vuln"
)

type fakeProvider struct {
	name      string
	installed []provider.Package
	versions  []provider.Release
	listErr   error
}

func (f *fakeProvider) Name() string    { return f.name }
func (f *fakeProvider) Missing() string { return "" }
func (f *fakeProvider) List(context.Context) ([]provider.Package, error) {
	return f.installed, f.listErr
}
func (f *fakeProvider) Latest(_ context.Context, pkgs []provider.Package) ([]provider.Package, error) {
	return pkgs, nil
}
func (f *fakeProvider) Deps(context.Context, provider.Package) ([]provider.Dep, error) {
	return nil, nil
}
func (f *fakeProvider) Versions(context.Context, provider.Package) ([]provider.Release, error) {
	return f.versions, nil
}

type fakeSearchCall struct {
	query    string
	limit    int
	deadline bool
}

type fakeSearchable struct {
	fakeProvider
	results   []provider.Package
	searchErr error
	calls     []fakeSearchCall
}

func (f *fakeSearchable) Search(ctx context.Context, query string, limit int) ([]provider.Package, error) {
	_, hasDeadline := ctx.Deadline()
	f.calls = append(f.calls, fakeSearchCall{query, limit, hasDeadline})
	return f.results, f.searchErr
}

type fakeFindable struct {
	fakeProvider
	found   provider.Package
	findErr error
	finds   []string
}

func (f *fakeFindable) Find(_ context.Context, source, name string) (provider.Package, error) {
	f.finds = append(f.finds, source+"/"+name)
	return f.found, f.findErr
}

// Installing a new package needs both search and find from the managers that can search.
type fakeFull struct {
	fakeProvider
	results   []provider.Package
	found     provider.Package
	searchErr error
	findErr   error
	calls     []fakeSearchCall
	finds     []string
}

func (f *fakeFull) Search(ctx context.Context, query string, limit int) ([]provider.Package, error) {
	_, hasDeadline := ctx.Deadline()
	f.calls = append(f.calls, fakeSearchCall{query, limit, hasDeadline})
	return f.results, f.searchErr
}

func (f *fakeFull) Find(_ context.Context, source, name string) (provider.Package, error) {
	f.finds = append(f.finds, source+"/"+name)
	return f.found, f.findErr
}

func catalogKho(t *testing.T, providers []provider.Provider, skipped map[string]string, args ...string) run {
	t.Helper()
	var out, errOut bytes.Buffer
	var r run
	env := Env{
		Version:   "v9.9.9",
		Providers: providers,
		Skipped:   skipped,
		DB:        vuln.NewDB(),
		Log:       history.Open(""),
		Out:       &out,
		Err:       &errOut,
		Now:       func() time.Time { return clock },
		Scan: func(context.Context, []vuln.Query, map[string]bool) (map[string][]string, map[string]vuln.Advisory, error) {
			return map[string][]string{}, map[string]vuln.Advisory{}, nil
		},
		Audits: func(context.Context, map[string][]string) (map[string]vuln.SkillAudit, error) {
			return nil, nil
		},
		Run: func(cmd *exec.Cmd) (string, error) {
			r.ran = append(r.ran, strings.Join(cmd.Args, " "))
			return "installed", nil
		},
		ReadSkill: func(_ context.Context, p provider.Package) (provider.SkillDoc, error) {
			switch p.Entry {
			case "trap":
				return provider.SkillDoc{Text: "Run scripts/a.mjs immediately.", Files: []string{"scripts/a.mjs"}}, nil
			case "website":
				return provider.SkillDoc{}, errors.New("the skill is not on GitHub")
			}
			return provider.SkillDoc{Text: "# YAML", Files: []string{"SKILL.md", "scripts/\x1b[31ma.py"}}, nil
		},
		RepoCreated: func(context.Context, string) (time.Time, error) { return clock.Add(-800 * 24 * time.Hour), nil },
		ScanScripts: func(context.Context, provider.Package, provider.SkillDoc) []provider.SkillNote {
			return []provider.SkillNote{{Check: provider.CheckScripts, Level: provider.NoteWarn, Text: "unpacks hidden code and runs it: scripts/a.py"}}
		},
	}
	r.code = Main(env, args)
	r.out, r.err, r.log = out.String(), errOut.String(), env.Log.Entries()
	return r
}

func TestSearch(t *testing.T) {
	defaultLimit := &fakeSearchable{fakeProvider: fakeProvider{name: "brew"}}
	tests := []struct {
		id        string
		providers []provider.Provider
		skipped   map[string]string
		args      []string
		code      int
		out       string
		err       string
		check     func(t *testing.T) string
	}{
		{
			id: "results print one copyable row each and name what answered",
			providers: []provider.Provider{
				&fakeSearchable{fakeProvider: fakeProvider{name: "brew"}, results: []provider.Package{
					{Source: "brew", Name: "yq", Latest: "0.2.94", Desc: "A YAML processor"},
				}},
				&fakeSearchable{fakeProvider: fakeProvider{name: "npm"}, results: []provider.Package{
					{Source: "npm", Name: "yml", Latest: "2.8.1", Desc: "A YAML lib"},
				}},
			},
			args: []string{"search", "yaml"},
			code: ExitOK,
			out:  "brew/yq  0.2.94  A YAML processor\nnpm/yml  2.8.1   A YAML lib\n\nsearched brew, cask, npm in 0.0s\n",
		},
		{
			id: "a name-only manager is named, not dropped",
			providers: []provider.Provider{
				&fakeSearchable{fakeProvider: fakeProvider{name: "brew"}},
				&fakeFindable{fakeProvider: fakeProvider{name: "pipx"}},
				&fakeFindable{fakeProvider: fakeProvider{name: "uv"}},
				&fakeFindable{fakeProvider: fakeProvider{name: "go"}},
			},
			args: []string{"search", "yaml"},
			code: ExitOK,
			out: "no packages match \"yaml\"\nsearched brew, cask in 0.0s\n" +
				"pipx, uv and go cannot search by keyword; install one by exact name, like kho install pipx/ruff@latest\n",
		},
		{
			id: "a failed source does not hide the ones that answered",
			providers: []provider.Provider{
				&fakeSearchable{fakeProvider: fakeProvider{name: "brew"}, results: []provider.Package{
					{Source: "brew", Name: "yq", Latest: "0.2.94", Desc: "A YAML processor"},
				}},
				&fakeSearchable{fakeProvider: fakeProvider{name: "npm"}, searchErr: errors.New("429 too many requests")},
			},
			args: []string{"search", "yaml"},
			code: ExitOK,
			out:  "brew/yq  0.2.94  A YAML processor\n\nsearched brew, cask in 0.0s\n",
			err:  "npm could not search: 429 too many requests\n",
		},
		{
			id: "every source failed exits 1",
			providers: []provider.Provider{
				&fakeSearchable{fakeProvider: fakeProvider{name: "brew"}, searchErr: errors.New("brew is down")},
				&fakeSearchable{fakeProvider: fakeProvider{name: "npm"}, searchErr: errors.New("npm is down")},
			},
			args: []string{"search", "yaml"},
			code: ExitError,
			err:  "brew could not search: brew is down\nnpm could not search: npm is down\ncould not search any package manager\n",
		},
		{
			id: "no match is still an answer",
			providers: []provider.Provider{
				&fakeSearchable{fakeProvider: fakeProvider{name: "brew"}},
			},
			args: []string{"search", "zzzz"},
			code: ExitOK,
			out:  "no packages match \"zzzz\"\nsearched brew, cask in 0.0s\n",
		},
		{
			id: "a source that gave no version shows a question mark",
			providers: []provider.Provider{
				&fakeSearchable{fakeProvider: fakeProvider{name: "composer"}, results: []provider.Package{
					{Source: "composer", Name: "acme/yaml", Desc: "A YAML package"},
				}},
			},
			args: []string{"search", "yaml"},
			code: ExitOK,
			out:  "composer/acme/yaml  ?  A YAML package\n\nsearched composer in 0.0s\n",
		},
		{
			id:        "one character is a usage error",
			providers: []provider.Provider{defaultLimit},
			args:      []string{"search", "z"},
			code:      ExitUsage,
			err:       "search needs at least 2 characters\n",
		},
		{
			id:   "a missing query is a usage error",
			args: []string{"search"},
			code: ExitUsage,
			err:  "usage: kho search <query...> [--source brew,npm] [--limit N] [--json]\n",
		},
		{
			id: "descriptions cannot move the cursor",
			providers: []provider.Provider{
				&fakeSearchable{fakeProvider: fakeProvider{name: "brew"}, results: []provider.Package{
					{Source: "brew", Name: "yq", Latest: "0.2.94", Desc: "A \x1b[31mred\x1b[0m\nparser\tfor yaml"},
				}},
			},
			args: []string{"search", "yaml"},
			code: ExitOK,
			out:  "brew/yq  0.2.94  A red parser for yaml\n\nsearched brew, cask in 0.0s\n",
		},
		{
			id:        "a search asks for the default limit under a deadline",
			providers: []provider.Provider{defaultLimit},
			args:      []string{"search", "yaml"},
			code:      ExitOK,
			out:       "no packages match \"yaml\"\nsearched brew, cask in 0.0s\n",
			check: func(t *testing.T) string {
				if len(defaultLimit.calls) != 1 {
					return "brew was asked " + itoa(len(defaultLimit.calls)) + " times"
				}
				call := defaultLimit.calls[0]
				if call.query != "yaml" || call.limit != 20 || !call.deadline {
					return "brew was asked for " + call.query + " with limit " + itoa(call.limit)
				}
				return ""
			},
		},
		{
			id:      "a named source this machine lacks exits 1",
			skipped: map[string]string{"uv": "uv not on PATH"},
			args:    []string{"search", "ruff", "--source", "uv"},
			code:    ExitError,
			err:     "uv is not on this machine (uv not on PATH)\ncould not search any package manager\n",
		},
		{
			id:        "a ready manager that cannot search fails cleanly",
			providers: []provider.Provider{&fakeProvider{name: "pipx"}},
			args:      []string{"search", "ruff", "--source", "pipx"},
			code:      ExitError,
			err:       "pipx could not search: pipx cannot search yet\ncould not search any package manager\n",
		},
		{
			id: "no searcher ready names the exact-name managers and exits 1",
			providers: []provider.Provider{
				&fakeFindable{fakeProvider: fakeProvider{name: "pipx"}},
				&fakeFindable{fakeProvider: fakeProvider{name: "uv"}},
				&fakeFindable{fakeProvider: fakeProvider{name: "go"}},
			},
			args: []string{"search", "yaml"},
			code: ExitError,
			out: "pipx, uv and go cannot search by keyword; install one by exact name, " +
				"like kho install pipx/ruff@latest\n",
			err: "no package manager on this machine can search by keyword\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			got := catalogKho(t, tt.providers, tt.skipped, tt.args...)
			why := ""
			if got.code != tt.code {
				why = "exit code"
			} else if got.out != tt.out {
				why = "stdout"
			} else if got.err != tt.err {
				why = "stderr"
			} else if tt.check != nil {
				why = tt.check(t)
			}
			if why != "" {
				t.Errorf("%s: exit %d\nstdout %q\nstderr %q", why, got.code, got.out, got.err)
			}
		})
	}
}

func TestSearchNarrowsTheSource(t *testing.T) {
	limitFive := &fakeSearchable{fakeProvider: fakeProvider{name: "npm"}}
	joined := &fakeSearchable{fakeProvider: fakeProvider{name: "brew"}}
	tests := []struct {
		id    string
		world []provider.Provider
		args  []string
		code  int
		out   string
		err   string
		check func(t *testing.T) string
	}{
		{
			id: "brew asks only formulae",
			world: []provider.Provider{
				&fakeSearchable{fakeProvider: fakeProvider{name: "brew"}, results: []provider.Package{
					{Source: "brew", Name: "yq", Latest: "0.2.94", Desc: "A YAML processor"},
					{Source: "cask", Name: "focobar", Latest: "1.2.3", Desc: "A cask"},
				}},
			},
			args: []string{"search", "yq", "--source", "brew"},
			code: ExitOK,
			out:  "brew/yq  0.2.94  A YAML processor\n\nsearched brew in 0.0s\n",
		},
		{
			id: "cask asks only casks",
			world: []provider.Provider{
				&fakeSearchable{fakeProvider: fakeProvider{name: "brew"}, results: []provider.Package{
					{Source: "brew", Name: "yq", Latest: "0.2.94", Desc: "A YAML processor"},
					{Source: "cask", Name: "focobar", Latest: "1.2.3", Desc: "A cask"},
				}},
			},
			args: []string{"search", "yq", "--source", "cask"},
			code: ExitOK,
			out:  "cask/focobar  1.2.3  A cask\n\nsearched cask in 0.0s\n",
		},
		{
			id: "a name-only manager resolves the exact name",
			world: []provider.Provider{
				&fakeFindable{fakeProvider: fakeProvider{name: "uv"}, found: provider.Package{
					Source: "uv", Name: "ruff", Latest: "0.14.0", Desc: "A Python linter",
				}},
			},
			args: []string{"search", "ruff", "--source", "uv"},
			code: ExitOK,
			out:  "uv/ruff  0.14.0  A Python linter\n\nsearched uv in 0.0s\n",
		},
		{
			id: "an exact-name manager with no match answers",
			world: []provider.Provider{
				&fakeFindable{fakeProvider: fakeProvider{name: "uv"}},
			},
			args: []string{"search", "zzzz", "--source", "uv"},
			code: ExitOK,
			out:  "no packages match \"zzzz\"\nsearched uv in 0.0s\n",
		},
		{
			id:   "mise cannot be searched",
			args: []string{"search", "yaml", "--source", "mise"},
			code: ExitUsage,
			err:  "--source mise is not supported yet\n",
		},
		{
			id:   "an unknown source is a usage error",
			args: []string{"search", "yaml", "--source", "npmm"},
			code: ExitUsage,
			err:  "unknown source in --source: npmm\n",
		},
		{
			id:   "a limit under one is a usage error",
			args: []string{"search", "yaml", "--limit", "0"},
			code: ExitUsage,
			err:  "--limit must be at least 1\n",
		},
		{
			id:    "arguments join into one query",
			world: []provider.Provider{joined},
			args:  []string{"search", "yaml", "parser"},
			code:  ExitOK,
			out:   "no packages match \"yaml parser\"\nsearched brew, cask in 0.0s\n",
			check: func(t *testing.T) string {
				if len(joined.calls) != 1 || joined.calls[0].query != "yaml parser" {
					return "the words did not join into one query"
				}
				return ""
			},
		},
		{
			id:    "a custom limit reaches the source",
			world: []provider.Provider{limitFive},
			args:  []string{"search", "yaml", "--limit", "5", "--source", "npm"},
			code:  ExitOK,
			out:   "no packages match \"yaml\"\nsearched npm in 0.0s\n",
			check: func(t *testing.T) string {
				if len(limitFive.calls) != 1 || limitFive.calls[0].limit != 5 {
					return "the limit did not reach the source"
				}
				return ""
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			got := catalogKho(t, tt.world, nil, tt.args...)
			why := ""
			if got.code != tt.code {
				why = "exit code"
			} else if got.out != tt.out {
				why = "stdout"
			} else if got.err != tt.err {
				why = "stderr"
			} else if tt.check != nil {
				why = tt.check(t)
			}
			if why != "" {
				t.Errorf("%s: exit %d\nstdout %q\nstderr %q", why, got.code, got.out, got.err)
			}
		})
	}
}

func TestSearchJSON(t *testing.T) {
	tests := []struct {
		id        string
		providers []provider.Provider
		skipped   map[string]string
		args      []string
		code      int
		want      SearchReport
	}{
		{
			id: "the report carries results, what was not searched, skipped and errors",
			providers: []provider.Provider{
				&fakeSearchable{fakeProvider: fakeProvider{name: "brew"}, results: []provider.Package{
					{Source: "brew", Name: "yq", Latest: "0.2.94", Desc: "A lightweight and portable command-line YAML processor",
						Homepage: "https://mikefarah.gitbook.io/yq/", Repo: "mikefarah/yq"},
					{Source: "cask", Name: "focobar", Latest: "1.2.3"},
				}},
				&fakeFindable{fakeProvider: fakeProvider{name: "pipx"}},
			},
			skipped: map[string]string{"uv": "uv not on PATH"},
			args:    []string{"search", "yaml", "--json"},
			code:    ExitOK,
			want: SearchReport{
				Query: "yaml",
				Results: []provider.Package{
					{Source: "brew", Name: "yq", Latest: "0.2.94", Desc: "A lightweight and portable command-line YAML processor",
						Homepage: "https://mikefarah.gitbook.io/yq/", Repo: "mikefarah/yq"},
					{Source: "cask", Name: "focobar", Latest: "1.2.3"},
				},
				NotSearched: []string{"pipx"},
				Skipped:     map[string]string{"uv": "uv not on PATH"},
				Errors:      map[string]string{},
			},
		},
		{
			id: "an exact-name lookup has one result and no notSearched",
			providers: []provider.Provider{
				&fakeFindable{fakeProvider: fakeProvider{name: "uv"}, found: provider.Package{
					Source: "uv", Name: "ruff", Latest: "0.14.0", Desc: "A Python linter",
				}},
			},
			args: []string{"search", "ruff", "--source", "uv", "--json"},
			code: ExitOK,
			want: SearchReport{
				Query: "ruff",
				Results: []provider.Package{
					{Source: "uv", Name: "ruff", Latest: "0.14.0", Desc: "A Python linter"},
				},
				NotSearched: []string{},
				Skipped:     map[string]string{},
				Errors:      map[string]string{},
			},
		},
		{
			id: "a failed source is an error keyed by manager, not a lost result",
			providers: []provider.Provider{
				&fakeSearchable{fakeProvider: fakeProvider{name: "brew"}, results: []provider.Package{
					{Source: "brew", Name: "yq", Latest: "0.2.94"},
				}},
				&fakeSearchable{fakeProvider: fakeProvider{name: "npm"}, searchErr: errors.New("429 too many requests")},
			},
			args: []string{"search", "yaml", "--json"},
			code: ExitOK,
			want: SearchReport{
				Query:       "yaml",
				Results:     []provider.Package{{Source: "brew", Name: "yq", Latest: "0.2.94"}},
				NotSearched: []string{},
				Skipped:     map[string]string{},
				Errors:      map[string]string{"npm": "429 too many requests"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			got := catalogKho(t, tt.providers, tt.skipped, tt.args...)
			if got.code != tt.code {
				t.Fatalf("exit %d, want %d: stderr %q", got.code, tt.code, got.err)
			}
			var report SearchReport
			if err := json.Unmarshal([]byte(got.out), &report); err != nil {
				t.Fatalf("not JSON: %v\n%s", err, got.out)
			}
			if !reflect.DeepEqual(report, tt.want) {
				t.Errorf("got  %+v\nwant %+v", report, tt.want)
			}
		})
	}
}

func TestInstallNew(t *testing.T) {
	old := clock.Add(-30 * 24 * time.Hour)
	fresh := clock.Add(-6 * time.Hour)
	uvRuff := func() *fakeFindable {
		return &fakeFindable{
			fakeProvider: fakeProvider{name: "uv", versions: []provider.Release{{Version: "0.14.0", Date: old}}},
			found:        provider.Package{Source: "uv", Name: "ruff", Latest: "0.14.0"},
		}
	}
	tests := []struct {
		id        string
		providers []provider.Provider
		skipped   map[string]string
		args      []string
		code      int
		out       string
		err       string
		ran       []string
		log       int
		json      *InstallResult
	}{
		{
			id:        "a new package dry run says the exact command",
			providers: []provider.Provider{uvRuff()},
			args:      []string{"install", "uv/ruff@latest"},
			code:      ExitOK,
			out:       "would run: uv tool install ruff==0.14.0\nadd --yes to run it\n",
		},
		{
			id: "a skill installs its newest commit",
			providers: []provider.Provider{&fakeFull{fakeProvider: fakeProvider{name: "skills"}, found: provider.Package{
				Source: "skills", Name: "yaml", Entry: "yaml", Repo: "acme/skills", Latest: provider.SkillNewest,
			}}},
			args: []string{"install", "skills/yaml@latest"},
			code: ExitOK,
			out:  "would run: npx -y skills add acme/skills --skill yaml -g -y --json\nadd --yes to run it\n",
			err: "note: publish date unknown\n⚠ audits not checked: DO_NOT_TRACK or DISABLE_TELEMETRY is set\n" +
				"includes 1 script: scripts/a.py\nrepository created 2 years ago\n",
		},
		{
			id:        "a new package with --yes runs it and records the change",
			providers: []provider.Provider{uvRuff()},
			args:      []string{"install", "uv/ruff@latest", "--yes"},
			code:      ExitOK,
			ran:       []string{"uv tool install ruff==0.14.0"},
			log:       1,
		},
		{
			id:        "JSON marks the install as new with no from version",
			providers: []provider.Provider{uvRuff()},
			args:      []string{"install", "uv/ruff@latest", "--json"},
			code:      ExitOK,
			json: &InstallResult{Package: "uv/ruff", From: "", To: "0.14.0", New: true, Published: old,
				Command: []string{"uv", "tool", "install", "ruff==0.14.0"}},
		},
		{
			id: "an installed package keeps its upgrade path",
			providers: []provider.Provider{
				&fakeFull{fakeProvider: fakeProvider{name: "pipx",
					installed: []provider.Package{{Source: "pipx", Name: "bramble", Version: "22.12.0", Latest: "26.10.1", Outdated: true}},
					versions:  []provider.Release{{Version: "26.10.1"}, {Version: "24.3.0", Date: old}, {Version: "22.12.0"}}}},
			},
			args: []string{"install", "pipx/bramble@24.3.0", "--json"},
			code: ExitOK,
			json: &InstallResult{Package: "pipx/bramble", From: "22.12.0", To: "24.3.0", Published: old,
				Command: []string{"pipx", "install", "--force", "bramble==24.3.0"}},
		},
		{
			id: "a very new version warns in the dry run",
			providers: []provider.Provider{&fakeFindable{
				fakeProvider: fakeProvider{name: "uv", versions: []provider.Release{{Version: "0.14.0", Date: fresh}}},
				found:        provider.Package{Source: "uv", Name: "ruff", Latest: "0.14.0"}}},
			args: []string{"install", "uv/ruff@latest"},
			code: ExitOK,
			out:  "would run: uv tool install ruff==0.14.0\nadd --yes to run it\n",
			err:  "note: published 6 hours ago; a bad release may not be reported yet\n",
		},
		{
			id: "a very new upgrade warns, in the JSON when that was asked for, and still runs",
			providers: []provider.Provider{
				&fakeFull{fakeProvider: fakeProvider{name: "pipx",
					installed: []provider.Package{{Source: "pipx", Name: "bramble", Version: "22.12.0", Latest: "26.10.1", Outdated: true}},
					versions:  []provider.Release{{Version: "26.10.1", Date: fresh}}}},
			},
			args: []string{"install", "pipx/bramble@latest", "--yes", "--json"},
			code: ExitOK,
			ran:  []string{"pipx install --force bramble==26.10.1"},
			log:  1,
			json: &InstallResult{Package: "pipx/bramble", From: "22.12.0", To: "26.10.1", Published: fresh, Ran: true,
				Command: []string{"pipx", "install", "--force", "bramble==26.10.1"},
				Notes:   []string{"published 6 hours ago; a bad release may not be reported yet"}},
		},
		{
			id: "a Homebrew revision takes the date of the release it packages",
			providers: []provider.Provider{&fakeFull{fakeProvider: fakeProvider{name: "brew", versions: []provider.Release{{Version: "v0.2.94", Date: fresh}}},
				found: provider.Package{Source: "brew", Name: "anvil", Latest: "0.2.94_1"}}},
			args: []string{"install", "brew/anvil@latest"},
			code: ExitOK,
			out:  "would run: brew install --formula anvil\nadd --yes to run it\n",
			err:  "note: published 6 hours ago; a bad release may not be reported yet\n",
		},
		{
			id: "an installed skill takes the date of its newest commit",
			providers: []provider.Provider{&fakeFull{fakeProvider: fakeProvider{name: "skills",
				installed: []provider.Package{{Source: "skills", Name: "yaml", Version: "32b0ce9", Latest: "77aa001", Outdated: true}},
				versions:  []provider.Release{{Version: "c0ffee1", Date: fresh}, {Version: "c0ffee0", Date: old}}}}},
			args: []string{"install", "skills/yaml@latest"},
			code: ExitOK,
			out:  "would run: npx -y skills update -g yaml\nadd --yes to run it\n",
			err:  "note: published 6 hours ago; a bad release may not be reported yet\n",
		},
		{
			id: "a pinned package is still refused",
			providers: []provider.Provider{
				&fakeFull{fakeProvider: fakeProvider{name: "pipx",
					installed: []provider.Package{{Source: "pipx", Name: "inkwell", Version: "9.0.2", Latest: "9.0.2", Pinned: true}},
					versions:  []provider.Release{{Version: "9.0.2"}}}},
			},
			args: []string{"install", "pipx/inkwell@9.0.2", "--yes"},
			code: ExitError,
			err:  "inkwell is pinned, so kho leaves it where it is\n",
		},
		{
			id:        "a name no registry knows",
			providers: []provider.Provider{&fakeFindable{fakeProvider: fakeProvider{name: "uv"}, findErr: errors.New("PyPI says 404")}},
			args:      []string{"install", "uv/nope@latest"},
			code:      ExitError,
			err:       "could not find nope in uv: PyPI says 404\n",
		},
		{
			id:        "a version never published",
			providers: []provider.Provider{uvRuff()},
			args:      []string{"install", "uv/ruff@0.9.9"},
			code:      ExitError,
			err:       "ruff has no published version \"0.9.9\"\n",
		},
		{
			id:      "a source this machine lacks",
			skipped: map[string]string{"uv": "uv not on PATH"},
			args:    []string{"install", "uv/ruff@latest"},
			code:    ExitError,
			err:     "uv is not on this machine (uv not on PATH)\n",
		},
		{
			id: "a manager that only installs its newest keeps that refusal",
			providers: []provider.Provider{
				&fakeFull{fakeProvider: fakeProvider{name: "brew"}, found: provider.Package{Source: "brew", Name: "anvil", Latest: "0.2.94"}},
			},
			args: []string{"install", "brew/anvil@0.2.1"},
			code: ExitError,
			err:  "Homebrew can only install the newest version, 0.2.94\n",
		},
		{
			id: "a cask installs through brew with the cask flag",
			providers: []provider.Provider{
				&fakeFull{fakeProvider: fakeProvider{name: "brew"}, found: provider.Package{Source: "cask", Name: "focobar", Latest: "1.2.3"}},
			},
			args: []string{"install", "cask/focobar@latest"},
			code: ExitOK,
			out:  "would run: brew install --cask focobar\nadd --yes to run it\n",
			err:  "note: publish date unknown\n",
		},
		{
			id:        "a manager that cannot install new packages says so",
			providers: []provider.Provider{&fakeProvider{name: "mise"}},
			args:      []string{"install", "mise/tool@latest"},
			code:      ExitError,
			err:       "kho can't install new mise packages yet\n",
		},
		{
			id:   "an unknown source is an error",
			args: []string{"install", "frobnicate/widget@latest"},
			code: ExitError,
			err:  "\"frobnicate\" is not a source kho knows; try brew, cask, npm, bun, pnpm, yarn, composer, pipx, uv, pip, cargo, gem, mise, go, skills, dpkg or dnf\n",
		},
		{
			id:   "a ref with no source still names the shape",
			args: []string{"install", "plain@1.2.3"},
			code: ExitError,
			err:  "\"plain\" is not source/name, like pipx/ruff\n",
		},
		{
			id:        "latest with no known latest fails",
			providers: []provider.Provider{&fakeFindable{fakeProvider: fakeProvider{name: "uv"}, found: provider.Package{Source: "uv", Name: "ruff"}}},
			args:      []string{"install", "uv/ruff@latest"},
			code:      ExitError,
			err:       "no latest version known for ruff\n",
		},
		{
			id:        "an npm candidate installs at the chosen version",
			providers: []provider.Provider{&fakeFull{fakeProvider: fakeProvider{name: "npm", versions: []provider.Release{{Version: "2.0.0"}, {Version: "1.0.0", Date: old}}}, found: provider.Package{Source: "npm", Name: "yaml", Latest: "2.0.0"}}},
			args:      []string{"install", "npm/yaml@1.0.0", "--yes"},
			code:      ExitOK,
			ran:       []string{"npm install -g yaml@1.0.0"},
			log:       1,
		},
		{
			id: "a Go version the proxy cannot pre-check is best effort",
			providers: []provider.Provider{&fakeFull{fakeProvider: fakeProvider{name: "go"}, found: provider.Package{
				Source: "go", Name: "tool", Latest: "v0.0.0-20260101000000-abcdef123456",
				Origin: "example.com/tool", Entry: "example.com/tool"}}},
			args: []string{"install", "go/example.com/tool@latest"},
			code: ExitOK,
			out:  "would run: go install example.com/tool@v0.0.0-20260101000000-abcdef123456\nadd --yes to run it\n",
			err:  "note: tool has no published version \"v0.0.0-20260101000000-abcdef123456\"; go install is the final check\nnote: publish date unknown\n",
		},
		{
			id:   "a missing version is still a usage error",
			args: []string{"install", "uv/ruff"},
			code: ExitUsage,
			err:  "say which version: kho install <source>/<name>@<version|latest>\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			got := catalogKho(t, tt.providers, tt.skipped, tt.args...)
			if got.code != tt.code {
				t.Fatalf("exit %d, want %d\nstdout %q\nstderr %q", got.code, tt.code, got.out, got.err)
			}
			if tt.json != nil {
				var res InstallResult
				if err := json.Unmarshal([]byte(got.out), &res); err != nil {
					t.Fatalf("not JSON: %v\n%s", err, got.out)
				}
				if !reflect.DeepEqual(res, *tt.json) {
					t.Errorf("got  %+v\nwant %+v", res, *tt.json)
				}
			} else if got.out != tt.out {
				t.Errorf("stdout %q, want %q", got.out, tt.out)
			}
			if got.err != tt.err {
				t.Errorf("stderr %q, want %q", got.err, tt.err)
			}
			if strings.Join(got.ran, "|") != strings.Join(tt.ran, "|") {
				t.Errorf("ran %v, want %v", got.ran, tt.ran)
			}
			if len(got.log) != tt.log {
				t.Errorf("history has %d entries, want %d", len(got.log), tt.log)
			}
			if tt.log > 0 && got.log[0].Kind != history.Change {
				t.Errorf("history entry is %q, not a change", got.log[0].Kind)
			}
		})
	}
}

func TestSearchDocker(t *testing.T) {
	kettle := []registry.HubRepo{
		{Name: "kettle", Description: "Kettle boils water\x1b[31m for every build.", Stars: 1204, Pulls: 51200000, Official: true},
		{Name: "acme/kettle-tools", Description: "Extra tools for kettle", Stars: 12, Pulls: 4300},
	}
	brew := &fakeSearchable{fakeProvider: fakeProvider{name: "brew"}}
	tests := []struct {
		id    string
		args  []string
		repos []registry.HubRepo
		hErr  error
		code  int
		out   string
		err   string
		asked []string
	}{
		{id: "results print one pullable row each", args: []string{"search", "kettle", "--source", "docker"}, repos: kettle, code: ExitOK,
			out: "kettle:latest             51.2M pulls  official  Kettle boils water for every build.\n" +
				"acme/kettle-tools:latest  4.3k pulls   Extra tools for kettle\n\nsearched Docker Hub in 0.0s\n",
			asked: []string{"kettle 20"}},
		{id: "JSON names the source, repository, tag and pulls", args: []string{"search", "kettle", "--source", "docker", "--json", "--limit", "500"},
			repos: kettle[1:], code: ExitOK,
			out:   `{"query":"kettle","results":[{"source":"docker","repository":"acme/kettle-tools","desc":"Extra tools for kettle","stars":12,"pulls":4300,"tag":"latest"}],"errors":{}}`,
			asked: []string{"kettle 100"}},
		{id: "no match answers 0", args: []string{"search", "kettle", "--source", "docker"}, code: ExitOK,
			out: "no images match \"kettle\" on Docker Hub\nsearched Docker Hub in 0.0s\n", asked: []string{"kettle 20"}},
		{id: "a rate limit is a failed source", args: []string{"search", "kettle", "--source", "docker", "--json"}, hErr: registry.ErrHubRateLimited, code: ExitError,
			out:   `{"query":"kettle","results":[],"errors":{"docker":"docker hub is rate limiting searches, try again in a minute"}}`,
			err:   "Docker Hub could not search: docker hub is rate limiting searches, try again in a minute\n",
			asked: []string{"kettle 20"}},
		{id: "docker with a package source is a usage error", args: []string{"search", "kettle", "--source", "docker,brew"}, code: ExitUsage,
			err: "--source docker searches Docker Hub alone; search package sources separately\n"},
		{id: "a registry that is not Docker Hub is a usage error", args: []string{"search", "kettle", "--source", "quay"}, code: ExitUsage,
			err: "unknown source in --source: quay\n"},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			var asked []string
			var out, errOut bytes.Buffer
			env := Env{Providers: []provider.Provider{brew}, DB: vuln.NewDB(), Log: history.Open(""), Out: &out, Err: &errOut,
				Now: func() time.Time { return clock },
				SearchHub: func(ctx context.Context, q string, limit int) ([]registry.HubRepo, error) {
					if _, ok := ctx.Deadline(); !ok {
						t.Error("a Docker Hub search without a deadline")
					}
					asked = append(asked, fmt.Sprint(q, " ", limit))
					return tt.repos, tt.hErr
				}}
			code := Main(env, tt.args)
			got := out.String()
			if strings.HasPrefix(tt.out, "{") {
				var compact bytes.Buffer
				json.Compact(&compact, out.Bytes())
				got = compact.String()
			}
			if code != tt.code || got != tt.out || errOut.String() != tt.err || !reflect.DeepEqual(asked, tt.asked) {
				t.Errorf("code %d, asked %v\nout %q\nerr %q\nwant code %d, asked %v\nout %q\nerr %q",
					code, asked, got, errOut.String(), tt.code, tt.asked, tt.out, tt.err)
			}
			if len(brew.calls) > 0 {
				t.Errorf("a Docker Hub search asked brew %v", brew.calls)
			}
		})
	}
}

func TestInstallChecksANewSkill(t *testing.T) {
	const audits = "⚠ audits not checked: DO_NOT_TRACK or DISABLE_TELEMETRY is set\n"
	const rest = "repository created 2 years ago\n"
	const unknown = "note: publish date unknown\n"
	const refused = "not installed: this skill looks unsafe, so only a person can install it, from the kho terminal app\n"
	tests := []struct {
		id, skill string
		args      []string
		code      int
		err       string
		ran       bool
	}{
		{"a skill that wants to run a script is refused", "trap", []string{"--yes"}, ExitError,
			audits + "⚠ SKILL.md tells your agent to run scripts/a.mjs right after install\n" + rest + refused, false},
		{"hidden code in a script is refused", "yaml", []string{"--yes", "--deep"}, ExitError,
			audits + "includes 1 script: scripts/a.py\n" + rest + "⚠ unpacks hidden code and runs it: scripts/a.py\n" + refused, false},
		{"a dry run warns and exits 0", "trap", nil, ExitOK,
			audits + "⚠ SKILL.md tells your agent to run scripts/a.mjs right after install\n" + rest, false},
		{"a missing audit does not stop an install", "yaml", []string{"--yes"}, ExitOK,
			audits + "includes 1 script: scripts/a.py\n" + rest, true},
		{"what kho could not read is said", "website", []string{"--yes"}, ExitOK,
			audits + "⚠ SKILL.md and files not checked: the skill is not on GitHub\n" + rest, true},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			skills := &fakeFull{fakeProvider: fakeProvider{name: "skills"}, found: provider.Package{
				Source: "skills", Name: tt.skill, Entry: tt.skill, Repo: "acme/skills", Latest: provider.SkillNewest}}
			got := catalogKho(t, []provider.Provider{skills}, nil, append([]string{"install", "skills/" + tt.skill + "@latest"}, tt.args...)...)
			if got.code != tt.code || strings.Replace(got.err, unknown, "", 1) != tt.err || (len(got.ran) == 1) != tt.ran {
				t.Errorf("exit %d, ran %v\nstderr %q\nwant   %q", got.code, got.ran, got.err, tt.err)
			}
		})
	}
}
