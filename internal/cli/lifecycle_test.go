package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/vuon9/kho/internal/history"
	"github.com/vuon9/kho/internal/image"
	"github.com/vuon9/kho/internal/provider"
	"github.com/vuon9/kho/internal/vuln"
)

func miseCheck(t *testing.T, pkgs []provider.Package, life func(context.Context, string, string, bool) (image.Life, error), args ...string) (int, Report, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	env := Env{
		Version:   "v9.9.9",
		Providers: []provider.Provider{fake{name: "mise", pkgs: pkgs}},
		DB:        vuln.NewDB(),
		Log:       history.Open(""),
		Out:       &out,
		Err:       &errOut,
		Now:       func() time.Time { return clock },
		Scan: func(context.Context, []vuln.Query, map[string]bool) (map[string][]string, map[string]vuln.Advisory, error) {
			return map[string][]string{}, map[string]vuln.Advisory{}, nil
		},
		Audits:   func(context.Context, map[string][]string) (map[string]vuln.SkillAudit, error) { return nil, nil },
		MiseLife: life,
	}
	code := Main(env, append([]string{"check", "--json"}, args...))
	var r Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatalf("not JSON: %v\n%s\n%s", err, out.String(), errOut.String())
	}
	return code, r, errOut.String()
}

func TestCheckMiseLifecycle(t *testing.T) {
	node := provider.Package{Source: "mise", Name: "node", Version: "22.1.0", Latest: "24.2.0", Outdated: true}
	helm := provider.Package{Source: "mise", Name: "helm", Version: "3.16.0", Latest: "3.16.0"}
	tests := []struct {
		id       string
		pkgs     []provider.Package
		life     func(context.Context, string, string, bool) (image.Life, error)
		args     []string
		code     int
		safe     bool
		complete bool
		check    func(Report) bool
	}{
		{
			id: "an ended line is a real eol finding", pkgs: []provider.Package{node},
			life: foundLife(image.Life{Cycle: "22", EOL: time.Date(2025, 4, 30, 0, 0, 0, 0, time.UTC), Found: true, Supported: "24"}),
			code: ExitAtRisk, safe: false, complete: true,
			check: func(r Report) bool {
				return len(r.EOL) == 1 && r.EOL[0].Name == "node" && r.EOL[0].Version == "22.1.0" &&
					r.EOL[0].EOL.Equal(time.Date(2025, 4, 30, 0, 0, 0, 0, time.UTC)) && r.EOL[0].Supported == "24" &&
					r.Summary.EOL == 1 && r.Summary.Outdated == 1
			},
		},
		{
			id: "a supported line is checked and stays safe", pkgs: []provider.Package{node},
			life: foundLife(image.Life{Cycle: "22", EOL: time.Date(2099, 4, 30, 0, 0, 0, 0, time.UTC), Found: true, Supported: "24"}),
			code: ExitOK, safe: true, complete: true,
			check: func(r Report) bool {
				return len(r.EOL) == 0 && len(r.Coverage) == 1 && r.Coverage[0].Source == "mise" &&
					r.Coverage[0].Total == 1 && r.Coverage[0].Checked == 1
			},
		},
		{
			id: "an unmapped tool is still not covered", pkgs: []provider.Package{helm},
			life: func(context.Context, string, string, bool) (image.Life, error) {
				t.Error("endoflife.date was asked about an unmapped tool")
				return image.Life{}, nil
			},
			code: ExitOK, safe: true, complete: true,
			check: func(r Report) bool {
				return len(r.Coverage) == 1 && r.Coverage[0].Checked == 0 &&
					r.Coverage[0].Gaps[0].Reason == "endoflife.date has no lifecycle for this tool"
			},
		},
		{
			id: "a cycle the page does not list is a gap", pkgs: []provider.Package{node},
			life: func(context.Context, string, string, bool) (image.Life, error) {
				return image.Life{Cycle: "22"}, nil
			},
			code: ExitOK, safe: true, complete: true,
			check: func(r Report) bool {
				return r.Coverage[0].Checked == 0 && r.Coverage[0].Gaps[0].Reason == "endoflife.date has no lifecycle for this release"
			},
		},
		{
			id: "a failed lifecycle lookup is an error and a gap", pkgs: []provider.Package{node},
			life: func(context.Context, string, string, bool) (image.Life, error) {
				return image.Life{}, errors.New("endoflife.date is down")
			},
			args: []string{"--require-complete"},
			code: ExitIncomplete, safe: true, complete: false,
			check: func(r Report) bool {
				return r.Errors["mise lifecycle"] == "endoflife.date is down" && len(r.EOL) == 0 &&
					len(r.Coverage) == 1 && r.Coverage[0].Checked == 0 && len(r.Coverage[0].Gaps) == 1 &&
					r.Coverage[0].Gaps[0].Reason == "endoflife.date lookup failed" &&
					slices.Contains(r.NotCovered, "mise: 1 of 1 package not covered (endoflife.date lookup failed)")
			},
		},
		{
			id: "without a lifecycle lookup the mapped tool is a gap", pkgs: []provider.Package{node},
			code: ExitOK, safe: true, complete: true,
			check: func(r Report) bool {
				return r.Coverage[0].Checked == 0 && r.Coverage[0].Gaps[0].Reason == "endoflife.date has no lifecycle for this release"
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			var calls []string
			life := tt.life
			if life != nil {
				inner := life
				life = func(ctx context.Context, product, cycle string, refresh bool) (image.Life, error) {
					calls = append(calls, product+"/"+cycle)
					return inner(ctx, product, cycle, refresh)
				}
			}
			code, r, _ := miseCheck(t, tt.pkgs, life, tt.args...)
			if code != tt.code || r.Safe != tt.safe || r.Complete != tt.complete {
				t.Fatalf("exit %d safe %v complete %v\nreport %+v", code, r.Safe, r.Complete, r)
			}
			if !tt.check(r) {
				t.Errorf("report %+v", r)
			}
			if len(tt.pkgs) == 1 && tt.pkgs[0].Name == "node" && tt.life != nil {
				if len(calls) != 1 || calls[0] != "nodejs/22.1.0" {
					t.Errorf("lifecycle calls %v, want nodejs/22.1.0 once", calls)
				}
			}
		})
	}
}

func TestStructuralCoverageGapsStayInJSONButNotComplete(t *testing.T) {
	tests := []struct {
		id       string
		provider provider.Provider
		source   string
		reason   string
	}{
		{"dnf has no advisory data", fake{name: "dnf", pkgs: []provider.Package{
			{Source: "dnf", Name: "anvil", Version: "1.2.3-1.fc45"},
		}}, "dnf", "dnf has no security advisories here, and OSV has no Fedora ecosystem"},
		{"a skill without a repository cannot be audited", fake{name: "skills", pkgs: []provider.Package{
			{Source: "skills", Name: "lone", Version: "abc123"},
		}}, "skills", "no repository to audit"},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			var out, errOut bytes.Buffer
			env := Env{
				Version:   "v9.9.9",
				Providers: []provider.Provider{tt.provider},
				DB:        vuln.NewDB(),
				Log:       history.Open(""),
				Out:       &out,
				Err:       &errOut,
				Now:       func() time.Time { return clock },
				Scan: func(context.Context, []vuln.Query, map[string]bool) (map[string][]string, map[string]vuln.Advisory, error) {
					return map[string][]string{}, map[string]vuln.Advisory{}, nil
				},
				Audits: func(context.Context, map[string][]string) (map[string]vuln.SkillAudit, error) { return nil, nil },
			}
			code := Main(env, []string{"check", "--json", "--require-complete"})
			var r Report
			if err := json.Unmarshal(out.Bytes(), &r); err != nil {
				t.Fatalf("not JSON: %v\n%s\n%s", err, out.String(), errOut.String())
			}
			if code != ExitOK || !r.Complete || !r.Safe {
				t.Fatalf("exit %d safe %v complete %v\nreport %+v\nstderr %s", code, r.Safe, r.Complete, r, errOut.String())
			}
			if len(r.Coverage) != 1 || r.Coverage[0].Source != tt.source || r.Coverage[0].Checked != 0 ||
				len(r.Coverage[0].Gaps) != 1 || r.Coverage[0].Gaps[0].Reason != tt.reason {
				t.Errorf("coverage %+v", r.Coverage)
			}
		})
	}
}

func TestCheckRefreshPassesToTheLifecycleLookup(t *testing.T) {
	var refreshes []bool
	node := provider.Package{Source: "mise", Name: "node", Version: "22.1.0"}
	_, _, _ = miseCheck(t, []provider.Package{node}, func(_ context.Context, _, _ string, refresh bool) (image.Life, error) {
		refreshes = append(refreshes, refresh)
		return image.Life{Cycle: "22", Found: true}, nil
	}, "--refresh")
	if !slices.Equal(refreshes, []bool{true}) {
		t.Errorf("lifecycle lookup refresh %v, want [true]", refreshes)
	}
}

func foundLife(l image.Life) func(context.Context, string, string, bool) (image.Life, error) {
	return func(context.Context, string, string, bool) (image.Life, error) { return l, nil }
}

func TestRequireCompleteCanNameSources(t *testing.T) {
	anvil := provider.Package{Source: "brew", Name: "anvil", Version: "1.2.3", Latest: "1.2.4"}
	cask := provider.Package{Source: "cask", Name: "focusbar", Version: "2.0.3", Latest: "2.0.3"}
	newEnv := func() (*Env, *bytes.Buffer, *bytes.Buffer) {
		var out, errOut bytes.Buffer
		env := &Env{
			Version:   "v9.9.9",
			Providers: []provider.Provider{fake{name: "brew", pkgs: []provider.Package{anvil, cask}}},
			DB:        vuln.NewDB(),
			Log:       history.Open(""),
			Out:       &out,
			Err:       &errOut,
			Now:       func() time.Time { return clock },
			Scan: func(context.Context, []vuln.Query, map[string]bool) (map[string][]string, map[string]vuln.Advisory, error) {
				return map[string][]string{}, map[string]vuln.Advisory{}, nil
			},
			Audits: func(context.Context, map[string][]string) (map[string]vuln.SkillAudit, error) { return nil, nil },
			BrewScan: func(context.Context) (vuln.BrewResult, error) {
				return vuln.BrewResult{Checked: 1, Complete: true}, nil
			},
		}
		return env, &out, &errOut
	}
	tests := []struct {
		id     string
		args   []string
		code   int
		stderr string
	}{
		{"a cask gap leaves the bare flag complete", []string{"--require-complete"}, ExitOK, ""},
		{"a named source without a gap passes", []string{"--require-complete=brew"}, ExitOK, ""},
		{"a named source with a gap fails", []string{"--require-complete=cask"}, ExitIncomplete, "cask: 1 of 1 package not covered"},
		{"an unknown source is a usage error", []string{"--require-complete=nmpp"}, ExitUsage, "unknown source in --require-complete: nmpp"},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			env, out, errOut := newEnv()
			code := Main(*env, append([]string{"check", "--json"}, tt.args...))
			if code != tt.code {
				t.Fatalf("exit %d, want %d\nstdout %s\nstderr %s", code, tt.code, out.String(), errOut.String())
			}
			if tt.stderr != "" && !bytes.Contains(errOut.Bytes(), []byte(tt.stderr)) {
				t.Errorf("stderr %q lacks %q", errOut.String(), tt.stderr)
			}
			if tt.stderr == "" && errOut.Len() != 0 {
				t.Errorf("unexpected stderr %q", errOut.String())
			}
		})
	}
}

func TestRequireCompleteNamedSourceUsesItsCoverage(t *testing.T) {
	cask := provider.Package{Source: "cask", Name: "focusbar", Version: "2.0.3", Latest: "2.0.3"}
	var out, errOut bytes.Buffer
	env := Env{
		Version:   "v9.9.9",
		Providers: []provider.Provider{fake{name: "brew", pkgs: []provider.Package{cask}}},
		DB:        vuln.NewDB(),
		Log:       history.Open(""),
		Out:       &out,
		Err:       &errOut,
		Now:       func() time.Time { return clock },
		Scan: func(context.Context, []vuln.Query, map[string]bool) (map[string][]string, map[string]vuln.Advisory, error) {
			return map[string][]string{}, map[string]vuln.Advisory{}, nil
		},
		Audits: func(context.Context, map[string][]string) (map[string]vuln.SkillAudit, error) { return nil, nil },
	}
	if code := Main(env, []string{"check", "--json", "--require-complete=cask"}); code != ExitIncomplete {
		t.Fatalf("exit %d, want %d\n%s", code, ExitIncomplete, errOut.String())
	}
	if !bytes.Contains(errOut.Bytes(), []byte("cask: 1 of 1 package not covered")) {
		t.Errorf("stderr %q", errOut.String())
	}
}

func TestScopedRequireCompleteIgnoresAnUnrelatedLookupFailure(t *testing.T) {
	var out, errOut bytes.Buffer
	env := Env{
		Version: "v9.9.9",
		Providers: []provider.Provider{
			fake{name: "uv", pkgs: []provider.Package{{Source: "uv", Name: "anvil", Version: "1.2.3"}}},
			fake{name: "mise", pkgs: []provider.Package{{Source: "mise", Name: "node", Version: "22.1.0"}}},
		},
		DB:  vuln.NewDB(),
		Log: history.Open(""),
		Out: &out,
		Err: &errOut,
		Now: func() time.Time { return clock },
		Scan: func(context.Context, []vuln.Query, map[string]bool) (map[string][]string, map[string]vuln.Advisory, error) {
			return map[string][]string{}, map[string]vuln.Advisory{}, nil
		},
		Audits: func(context.Context, map[string][]string) (map[string]vuln.SkillAudit, error) { return nil, nil },
		MiseLife: func(context.Context, string, string, bool) (image.Life, error) {
			return image.Life{}, errors.New("endoflife.date is down")
		},
	}
	code := Main(env, []string{"check", "--json", "--require-complete=uv"})
	var r Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatalf("not JSON: %v\n%s\n%s", err, out.String(), errOut.String())
	}
	if code != ExitOK {
		t.Fatalf("exit %d, want %d\nstderr %s\nreport %+v", code, ExitOK, errOut.String(), r)
	}
	if r.Complete || r.Errors["mise lifecycle"] != "endoflife.date is down" {
		t.Errorf("report %+v", r)
	}
}

func TestIncompleteForCountsOnlyFailuresThatCoverTheSource(t *testing.T) {
	env := Env{Providers: []provider.Provider{
		fake{name: "uv"}, fake{name: "skills"}, fake{name: "mise"}, fake{name: "brew"},
	}}
	tests := []struct {
		id      string
		errors  map[string]string
		sources []string
		want    []string
	}{
		{"a mise failure does not fail uv", map[string]string{"mise lifecycle": "endoflife.date is down"}, []string{"uv"}, nil},
		{"an osv failure fails an OSV source", map[string]string{"osv": "osv: down"}, []string{"uv"}, []string{"osv failed: osv: down"}},
		{"a skill audit failure does not fail uv", map[string]string{"skills audit": "skills.sh: down"}, []string{"uv"}, nil},
		{"a skill audit failure fails skills", map[string]string{"skills audit": "skills.sh: down"}, []string{"skills"}, []string{"skills audit failed: skills.sh: down"}},
		{"a mise failure fails mise", map[string]string{"mise lifecycle": "endoflife.date is down"}, []string{"mise"}, []string{"mise lifecycle failed: endoflife.date is down"}},
		{"a brew failure fails brew", map[string]string{"brew vulns": "brew vulns: down"}, []string{"brew"}, []string{"brew vulns failed: brew vulns: down"}},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			got := env.incompleteFor(Report{Errors: tt.errors}, tt.sources)
			if !slices.Equal(got, tt.want) {
				t.Errorf("incompleteFor = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseRequireComplete(t *testing.T) {
	tests := []struct {
		in      string
		on, all bool
		sources []string
		ok      bool
	}{
		{"", false, false, nil, true},
		{"false", false, false, nil, true},
		{"true", true, true, nil, true},
		{"1", true, true, nil, true},
		{"all", true, true, nil, true},
		{"uv", true, false, []string{"uv"}, true},
		{"uv, npm,uv", true, false, []string{"uv", "npm"}, true},
		{" , ", false, false, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			on, all, sources, ok := parseRequireComplete(tt.in)
			if on != tt.on || all != tt.all || !slices.Equal(sources, tt.sources) || ok != tt.ok {
				t.Errorf("parseRequireComplete(%q) = %v, %v, %v, %v", tt.in, on, all, sources, ok)
			}
		})
	}
}

func TestRequireNeedsTheSourceToBeRead(t *testing.T) {
	newEnv := func(skipped map[string]string) (*Env, *bytes.Buffer, *bytes.Buffer) {
		var out, errOut bytes.Buffer
		env := &Env{
			Version: "v9.9.9",
			DB:      vuln.NewDB(),
			Log:     history.Open(""),
			Out:     &out,
			Err:     &errOut,
			Now:     func() time.Time { return clock },
			Skipped: skipped,
			Scan: func(context.Context, []vuln.Query, map[string]bool) (map[string][]string, map[string]vuln.Advisory, error) {
				return map[string][]string{}, map[string]vuln.Advisory{}, nil
			},
			Audits: func(context.Context, map[string][]string) (map[string]vuln.SkillAudit, error) { return nil, nil },
		}
		return env, &out, &errOut
	}
	tests := []struct {
		id      string
		skipped map[string]string
		args    []string
		stderr  string
	}{
		{"a required source with no provider on this host is unreadable",
			nil, []string{"--require", "dpkg"}, "scan was not complete for dpkg (not on this machine)"},
		{"a scoped completeness check on an unread source fails",
			nil, []string{"--require-complete=dpkg"}, "scan was not complete for dpkg: dpkg (not on this machine)"},
		{"cask inherits brew's skipped state",
			map[string]string{"brew": "brew not on PATH"}, []string{"--require-complete=cask"}, "brew (brew not on PATH)"},
		{"cask inherits brew's skipped state for --require too",
			map[string]string{"brew": "brew not on PATH"}, []string{"--require", "cask"}, "scan was not complete for brew (brew not on PATH)"},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			env, _, errOut := newEnv(tt.skipped)
			code := Main(*env, append([]string{"check", "--json"}, tt.args...))
			if code != ExitIncomplete {
				t.Fatalf("exit %d, want %d\nstderr %s", code, ExitIncomplete, errOut.String())
			}
			if !bytes.Contains(errOut.Bytes(), []byte(tt.stderr)) {
				t.Errorf("stderr %q lacks %q", errOut.String(), tt.stderr)
			}
		})
	}
}

func TestExplicitEmptyRequireCompleteIsAUsageError(t *testing.T) {
	var out, errOut bytes.Buffer
	env := Env{
		Version: "v9.9.9",
		DB:      vuln.NewDB(),
		Log:     history.Open(""),
		Out:     &out,
		Err:     &errOut,
		Now:     func() time.Time { return clock },
	}
	if code := Main(env, []string{"check", "--json", "--require-complete="}); code != ExitUsage {
		t.Fatalf("exit %d, want %d", code, ExitUsage)
	}
	if !bytes.Contains(errOut.Bytes(), []byte("--require-complete= needs a source name")) {
		t.Errorf("stderr %q", errOut.String())
	}
}

func TestShowRefusesTwoVersionsOfASourcePackage(t *testing.T) {
	var out, errOut bytes.Buffer
	env := Env{
		Version: "v9.9.9",
		Providers: []provider.Provider{fake{name: "dpkg", pkgs: []provider.Package{
			{Source: "dpkg", Name: "anvil", Version: "1.0-1"},
			{Source: "dpkg", Name: "anvil", Version: "2.0-1"},
		}}},
		DB:  vuln.NewDB(),
		Log: history.Open(""),
		Out: &out,
		Err: &errOut,
		Now: func() time.Time { return clock },
	}
	if code := Main(env, []string{"show", "dpkg/anvil"}); code != ExitError {
		t.Fatalf("exit %d, want %d", code, ExitError)
	}
	if !bytes.Contains(errOut.Bytes(), []byte("dpkg/anvil is installed at more than one version")) {
		t.Errorf("stderr %q", errOut.String())
	}
}

func TestNamedVersionsCountsArchitectureCopiesOnce(t *testing.T) {
	pkgs := []provider.Package{
		{Source: "dnf", Name: "anvil", Version: "1.2.3-1.fc45"},
		{Source: "dnf", Name: "anvil", Version: "1.2.3-1.fc45"},
	}
	if got := namedVersions(pkgs, "dnf/anvil"); !slices.Equal(got, []string{"1.2.3-1.fc45"}) {
		t.Errorf("namedVersions = %v", got)
	}
}

func TestDnfAdvisories(t *testing.T) {
	pkgs := []provider.Package{{Source: "dnf", Name: "anvil", Version: "1.2.3-1.fc45"}, {Source: "dnf", Name: "widget", Version: "2.0-1.fc45"}}
	q, _ := provider.DnfQuery(pkgs[0])
	clean, _ := provider.DnfQuery(pkgs[1])
	tests := []struct {
		id       string
		hits     map[string][]string
		err      error
		code     int
		found    int
		checked  int
		complete bool
	}{
		{"a fixed build in the updates is at risk", map[string][]string{q.Key(): {"adv"}, clean.Key(): nil}, nil, ExitAtRisk, 1, 2, true},
		{"nothing to apply is safe", map[string][]string{q.Key(): nil, clean.Key(): nil}, nil, ExitOK, 0, 2, true},
		{"a failed lookup is incomplete", nil, errors.New("no mirror"), ExitIncomplete, 0, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			var out, errOut bytes.Buffer
			env := Env{
				Providers: []provider.Provider{fake{name: "dnf", pkgs: pkgs}},
				DB:        vuln.NewDB(),
				Log:       history.Open(""),
				Out:       &out,
				Err:       &errOut,
				Now:       func() time.Time { return clock },
				DnfScan: func(context.Context, []vuln.Query) (map[string][]string, map[string]vuln.Advisory, error) {
					return tt.hits, map[string]vuln.Advisory{"adv": {ID: "FEDORA-2099-aa", Ranges: []vuln.Range{{Introduced: "0"}, {Fixed: "1.2.4-1.fc45"}}}}, tt.err
				},
			}
			code := Main(env, []string{"check", "--json", "--require-complete=dnf"})
			var r Report
			if err := json.Unmarshal(out.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
			if code != tt.code || len(r.Vulnerable) != tt.found || r.Coverage[0].Checked != tt.checked || r.Complete != tt.complete {
				t.Fatalf("exit %d, report %+v", code, r)
			}
			if tt.found > 0 && r.Vulnerable[0].FixedIn != "1.2.4-1.fc45" {
				t.Errorf("fixed in %q", r.Vulnerable[0].FixedIn)
			}
		})
	}
}
