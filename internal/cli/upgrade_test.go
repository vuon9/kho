package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vuon9/kho/internal/history"
	"github.com/vuon9/kho/internal/provider"
	"github.com/vuon9/kho/internal/vuln"
)

func TestUpgrade(t *testing.T) {
	old, fresh := clock.AddDate(0, -1, 0), clock.Add(-time.Hour)
	npm := func(name, version, latest string) provider.Package {
		return provider.Package{Source: "npm", Name: name, Version: version, Latest: latest, Outdated: latest != "" && latest != version}
	}
	pip := func(p provider.Package, dependency bool) provider.Package {
		p.Source, p.Dependency = "pip", dependency
		return p
	}
	pinned := npm("anvil", "1.0.0", "1.2.0")
	pinned.Pinned = true
	fixedIn := func(v string) []vuln.Advisory {
		return []vuln.Advisory{{ID: "GHSA-anvil", Ranges: []vuln.Range{{Introduced: "0"}, {Fixed: v}}}}
	}
	tests := []struct {
		id        string
		pkg       provider.Package
		advs      []vuln.Advisory
		published time.Time
		plain     string
		safe      string
		held      string
	}{
		{id: "a newer version on the same major", pkg: npm("anvil", "1.0.0", "1.2.0"), published: old, plain: "1.2.0", safe: "1.2.0"},
		{id: "a new major is listed by --safe, not run", pkg: npm("anvil", "1.0.0", "2.0.0"), published: old, plain: "2.0.0", held: "not on the same major version"},
		{id: "a fix on the same major is taken before a new major", pkg: npm("anvil", "1.0.0", "2.0.0"), advs: fixedIn("1.0.5"), published: old, plain: "2.0.0", safe: "1.0.5"},
		{id: "a fix only on a new major is not safe", pkg: npm("anvil", "1.0.0", "2.0.0"), advs: fixedIn("2.0.0"), published: old, plain: "2.0.0", held: "not on the same major version"},
		{id: "a version from an hour ago waits", pkg: npm("anvil", "1.0.0", "1.2.0"), published: fresh, held: "published 1 hour ago"},
		{id: "a pinned package stays", pkg: pinned, published: old, held: "is pinned"},
		{id: "a package ahead of its registry stays", pkg: npm("anvil", "3.0.0-rc.1", "2.0.0"), published: old, held: "the installed version is newer"},
		{id: "a pip package someone asked for", pkg: pip(npm("anvil", "1.0.0", "1.2.0"), false), published: old, plain: "1.2.0", safe: "1.2.0"},
		{id: "a pip dependency stays without an advisory", pkg: pip(npm("anvil", "1.0.0", "1.2.0"), true), published: old, held: "another package needs it"},
		{id: "a pip dependency goes only as far as its fix", pkg: pip(npm("anvil", "1.0.0", "1.2.0"), true), advs: fixedIn("1.0.5"), published: old, plain: "1.0.5", safe: "1.0.5"},
		{id: "a current package is not mentioned", pkg: npm("anvil", "1.2.0", "1.2.0"), published: old},
	}
	for _, tt := range tests {
		for _, mode := range []struct{ flag, want string }{{"", tt.plain}, {"--safe", tt.safe}} {
			t.Run(strings.TrimSpace(tt.id+" "+mode.flag), func(t *testing.T) {
				db := vuln.NewDB()
				if q, ok := provider.Query(tt.pkg); ok {
					hits, advs := map[string][]string{q.Key(): nil}, map[string]vuln.Advisory{}
					for _, a := range tt.advs {
						hits[q.Key()] = append(hits[q.Key()], a.ID)
						advs[a.ID] = a
					}
					db.Merge(hits, advs, clock)
				}
				var releases []provider.Release
				for _, v := range []string{"1.0.5", "1.2.0", "2.0.0"} {
					releases = append(releases, provider.Release{Version: v, Date: tt.published})
				}
				var out, errOut bytes.Buffer
				var ran []string
				log := history.Open("")
				env := Env{
					Providers: []provider.Provider{fake{name: tt.pkg.Source, pkgs: []provider.Package{tt.pkg}, versions: releases}},
					DB:        db, Log: log, Out: &out, Err: &errOut,
					Now: func() time.Time { return clock },
					Run: func(cmd *exec.Cmd) (string, error) {
						ran = append(ran, cmd.Args[len(cmd.Args)-1])
						return "", nil
					},
				}
				args := []string{"upgrade", "--yes", "--json"}
				if mode.flag != "" {
					args = append(args, mode.flag)
				}
				if code := Main(env, args); code != ExitOK {
					t.Fatalf("exit %d, stderr %s", code, errOut.String())
				}
				var r UpgradeResult
				if err := json.Unmarshal(out.Bytes(), &r); err != nil {
					t.Fatal(err)
				}
				if mode.want != "" {
					sep := "@"
					if tt.pkg.Source == "pip" {
						sep = "=="
					}
					if !slices.Equal(ran, []string{"anvil" + sep + mode.want}) || len(r.Held) != 0 {
						t.Errorf("ran %v, want %s; %+v", ran, mode.want, r)
					}
					if es := log.Entries(); len(es) != 1 || es[0].Kind != history.Change {
						t.Errorf("history %+v", es)
					}
					return
				}
				if len(ran) > 0 {
					t.Errorf("ran %v, want nothing", ran)
				}
				if got := len(r.Held) > 0; got != (tt.held != "") || got && !strings.Contains(r.Held[0].Reason, tt.held) {
					t.Errorf("held %+v, want %q", r.Held, tt.held)
				}
			})
		}
	}
}

func TestUpgradeRuns(t *testing.T) {
	pkgs := []provider.Package{
		{Source: "npm", Name: "anvil", Version: "1.0.0", Latest: "1.2.0", Outdated: true},
		{Source: "npm", Name: "bramble", Version: "1.0.0", Latest: "1.2.0", Outdated: true},
	}
	tests := []struct {
		id    string
		args  []string
		fail  bool
		code  int
		ran   int
		print string
	}{
		{"without --yes it prints the commands", []string{"upgrade"}, false, ExitOK, 0, "would run: npm install -g anvil@1.2.0"},
		{"one that fails does not stop the next", []string{"upgrade", "--yes"}, true, ExitError, 2, "upgraded npm/bramble 1.0.0 to 1.2.0"},
		{"it takes no package name", []string{"upgrade", "npm/anvil", "--yes"}, false, ExitUsage, 0, ""},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			var out, errOut bytes.Buffer
			ran := 0
			env := Env{
				Providers: []provider.Provider{fake{name: "npm", pkgs: pkgs, versions: []provider.Release{{Version: "1.2.0", Date: clock.AddDate(-1, 0, 0)}}}},
				DB:        vuln.NewDB(), Log: history.Open(""), Out: &out, Err: &errOut,
				Now: func() time.Time { return clock },
				Scan: func(context.Context, []vuln.Query, map[string]bool) (map[string][]string, map[string]vuln.Advisory, error) {
					return nil, nil, nil
				},
				Run: func(cmd *exec.Cmd) (string, error) {
					ran++
					if tt.fail && ran == 1 {
						return "", errors.New("exit status 1")
					}
					return "", nil
				},
			}
			if code := Main(env, tt.args); code != tt.code || ran != tt.ran || !strings.Contains(out.String(), tt.print) {
				t.Errorf("exit %d, ran %d\n%s\n%s", code, ran, out.String(), errOut.String())
			}
		})
	}
}

func TestPlural(t *testing.T) {
	for n, want := range map[int]string{1: "1 advisory", 2: "2 advisories"} {
		if got := plural(n, "advisory"); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
