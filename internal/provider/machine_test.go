package provider

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// These tools run code that the current folder names, so starting one in the
// folder kho was opened on would run a stranger's code.
func TestToolsStartAtHome(t *testing.T) {
	home, bin, evil := t.TempDir(), t.TempDir(), t.TempDir()
	home, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(bin, "log")
	t.Setenv("HOME", home)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Chdir(evil)
	for _, p := range []Provider{Cargo{}, Gem{}, Bun{}, Pnpm{}, Yarn{}, Pip{}} {
		t.Run(p.Name(), func(t *testing.T) {
			os.Remove(log)
			script := "#!/bin/sh\necho \"$(pwd -P) $PWD\" >> " + log + "\n"
			tool := p.Name()
			if tool == "pip" {
				tool = "python3"
			}
			if err := os.WriteFile(filepath.Join(bin, tool), []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			_, _ = p.List(context.Background())
			got, _ := os.ReadFile(log)
			lines := strings.Split(strings.TrimSpace(string(got)), "\n")
			for _, l := range lines {
				if l != home+" "+home {
					t.Errorf("list ran in %q, want %q", l, home)
				}
			}
			pkg := Package{Source: p.Name(), Name: "widget", Version: "1.0.0"}
			install, err1 := InstallCmd(pkg, "1.1.0")
			fresh, err2 := InstallNewCmd(pkg, "1.1.0")
			remove, err3 := RemoveCmd(pkg, false)
			if err1 != nil || err2 != nil || err3 != nil {
				t.Fatal(err1, err2, err3)
			}
			for _, cmd := range []*exec.Cmd{install, fresh, remove} {
				if cmd.Dir != home {
					t.Errorf("%v runs in %q, want %q", cmd.Args, cmd.Dir, home)
				}
			}
		})
	}
}

func TestParseCargoList(t *testing.T) {
	tests := []struct {
		id   string
		in   string
		want []Package
	}{
		{"nothing installed", "", nil},
		{
			"crates keep where they came from",
			"tidyup v0.15.0:\n    tidy\n    tidyup\nbramble v1.2.0-rc.1 (https://github.com/acme/bramble?branch=main#0123abcd):\n    bramble\nlocaltool v0.1.0 (/home/dev/localtool):\n    localtool\n",
			[]Package{
				{Source: "cargo", Name: "bramble", Version: "1.2.0-rc.1", Origin: "https://github.com/acme/bramble?branch=main#0123abcd", Repo: "acme/bramble", Desc: "apps: bramble"},
				{Source: "cargo", Name: "localtool", Version: "0.1.0", Origin: "/home/dev/localtool", Desc: "apps: localtool"},
				{Source: "cargo", Name: "tidyup", Version: "0.15.0", Origin: "crates.io", Desc: "apps: tidy, tidyup"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			if got := parseCargoList(tt.in); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestParseGems(t *testing.T) {
	tests := []struct {
		id         string
		list, deps string
		want       []Package
	}{
		{"nothing installed", "\n*** LOCAL GEMS ***\n\n", "", nil},
		{
			id:   "Ruby's own gems, several versions, platforms and the graph",
			list: "\n*** LOCAL GEMS ***\n\nbyteview (default: 0.3.0)\ninkpot (3.1.0 arm64-darwin x86_64-linux)\nledger (2.4.0, default: 2.1.0)\ntinyhash (0.4.1)\n",
			deps: "Gem byteview-0.3.0\n\nGem inkpot-3.1.0-arm64-darwin\n  byteview (>= 0.2)\n  missing (>= 0)\n  tinyhash (>= 0, development)\n\nGem ledger-2.1.0\n  tinyhash (>= 0)\n\nGem ledger-2.4.0\n  inkpot (~> 3.0, >= 3.0.1)\n\nGem tinyhash-0.4.1\n\n",
			want: []Package{
				{Source: "gem", Name: "byteview", Version: "0.3.0", Origin: "Ruby", Dependency: true},
				{Source: "gem", Name: "inkpot", Version: "3.1.0", Origin: "rubygems.org", Dependency: true, Deps: []Dep{{Name: "byteview", Version: "0.3.0", Direct: true}}},
				{Source: "gem", Name: "ledger", Version: "2.4.0", Origin: "rubygems.org", Versions: []string{"2.4.0", "2.1.0"}, Deps: []Dep{{Name: "inkpot", Version: "3.1.0", Direct: true}}},
				{Source: "gem", Name: "tinyhash", Version: "0.4.1", Origin: "rubygems.org"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			if got := parseGems(tt.list, tt.deps); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestParsePipInspect(t *testing.T) {
	got, err := parsePipInspect([]byte(`{"version":"1","pip_version":"26.3","installed":[
		{"metadata":{"name":"Tiny_Hash","version":"0.4.1"},"installer":"pip","requested":false},
		{"metadata":{"name":"inkpot","version":"3.1.0","summary":"Ink","requires_dist":["tiny-hash (>=0.4)","byteview>=1; extra == 'fast'","absent; python_version < '3'","wheel"]},"installer":"pip","requested":true},
		{"metadata":{"name":"byteview","version":"0.3.0"},"installer":"brew","requested":true},
		{"metadata":{"name":"wheel","version":"0.45.0"},"metadata_location":"/usr/lib/python3"},
		{"metadata":{"name":"ledger","version":"2.4.0"},"installer":"pip","requested":true,"direct_url":{"url":"file:///home/dev/ledger","dir_info":{"editable":true}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := []Package{
		{Source: "pip", Name: "Tiny_Hash", Version: "0.4.1", Origin: "pypi.org", Dependency: true},
		{Source: "pip", Name: "inkpot", Version: "3.1.0", Origin: "pypi.org", Desc: "Ink",
			Deps: []Dep{{Name: "tiny-hash", Version: "0.4.1", Direct: true}, {Name: "wheel", Version: "0.45.0", Direct: true}}},
		{Source: "pip", Name: "ledger", Version: "2.4.0", Origin: "file:///home/dev/ledger"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if _, ok := Query(want[2]); ok {
		t.Error("a package from a folder was checked against PyPI")
	}
	if _, err := parsePipInspect([]byte("Usage: pip")); err == nil {
		t.Error("output that is not JSON was read as nothing installed")
	}
}

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, data := range files {
		file := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGlobalFolder(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"package.json":                        `{"dependencies":{"left-trim":"^1.2.0","@acme/diffkit":"github:acme/diffkit"}}`,
		"node_modules/left-trim/package.json": `{"version":"1.2.3","dependencies":{"tinyhash":"^0.5.0","byteview":"*","absent":"*"}}`,
		"node_modules/left-trim/node_modules/tinyhash/package.json": `{"version":"0.5.0"}`,
		"node_modules/tinyhash/package.json":                        `{"version":"0.4.1"}`,
		"node_modules/byteview/package.json":                        `{"version":"0.3.0"}`,
		"node_modules/@acme/diffkit/package.json":                   `{"version":"0.23.0"}`,
	})
	got, err := globalFolder("yarn", dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []Package{
		{Source: "yarn", Name: "@acme/diffkit", Version: "0.23.0", Origin: "github:acme/diffkit"},
		{Source: "yarn", Name: "left-trim", Version: "1.2.3", Origin: "npmjs.com",
			Deps: []Dep{{Name: "byteview", Version: "0.3.0", Direct: true}, {Name: "tinyhash", Version: "0.5.0", Direct: true}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if got, err := globalFolder("bun", filepath.Join(dir, "never")); got != nil || err != nil {
		t.Errorf("a folder never created: got %+v %v", got, err)
	}
	os.RemoveAll(filepath.Join(dir, "node_modules", "left-trim"))
	if _, err := globalFolder("yarn", dir); err == nil {
		t.Error("a package missing from node_modules was dropped without an error")
	}
}

func TestParsePnpmGlobals(t *testing.T) {
	want := []Package{
		{Source: "pnpm", Name: "left-trim", Version: "1.2.3", Origin: "npmjs.com", Deps: []Dep{{Name: "tinyhash", Version: "0.4.1", Direct: true}}},
		{Source: "pnpm", Name: "trim-old", Version: "1.0.9", Origin: "npm:left-trim@1.0.9"},
	}
	tests := []struct {
		id    string
		files map[string]string
		links map[string]string
		in    string
		want  []Package
		err   string
	}{
		{
			id: "pnpm 10 keeps one global folder and links into its store",
			files: map[string]string{
				"5/package.json": `{"dependencies":{"left-trim":"1.2.3","trim-old":"npm:left-trim@1.0.9"}}`,
				"5/.pnpm/left-trim@1.2.3/node_modules/left-trim/package.json": `{"version":"1.2.3","dependencies":{"tinyhash":"*"}}`,
				"5/.pnpm/left-trim@1.2.3/node_modules/tinyhash/package.json":  `{"version":"0.4.1"}`,
				"5/.pnpm/left-trim@1.0.9/node_modules/left-trim/package.json": `{"version":"1.0.9"}`,
			},
			in: `[{"path":"ROOT/5","dependencies":{
				"left-trim":{"path":"ROOT/5/.pnpm/left-trim@1.2.3/node_modules/left-trim"},
				"trim-old":{"path":"ROOT/5/.pnpm/left-trim@1.0.9/node_modules/left-trim"}}}]`,
			want: want,
		},
		{
			id: "pnpm 11 gives each package its own folder",
			files: map[string]string{
				"v11/a/package.json": `{"dependencies":{"left-trim":"1.2.3"}}`,
				"v11/a/.pnpm/left-trim@1.2.3/node_modules/left-trim/package.json": `{"version":"1.2.3","dependencies":{"tinyhash":"*"}}`,
				"v11/a/.pnpm/left-trim@1.2.3/node_modules/tinyhash/package.json":  `{"version":"0.4.1"}`,
				"v11/b/package.json":                       `{"dependencies":{"trim-old":"npm:left-trim@1.0.9"}}`,
				"v11/b/node_modules/trim-old/package.json": `{"version":"1.0.9"}`,
			},
			links: map[string]string{"v11/a/node_modules/left-trim": "../.pnpm/left-trim@1.2.3/node_modules/left-trim"},
			in: `[{"path":"ROOT/v11","dependencies":{
				"left-trim":{"path":"ROOT/v11/a/node_modules/left-trim"},
				"trim-old":{"path":"ROOT/v11/b/node_modules/trim-old"}}}]`,
			want: want,
		},
		{id: "nothing installed", in: `[{"path":"ROOT/5","private":false}]`},
		{id: "an error object is an error", in: `{"error":{"code":"ERR_PNPM"}}`, err: "pnpm ls: "},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			root := t.TempDir()
			writeFiles(t, root, tt.files)
			for from, to := range tt.links {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(root, from)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(to, filepath.Join(root, from)); err != nil {
					t.Fatal(err)
				}
			}
			got, err := parsePnpmGlobals([]byte(strings.ReplaceAll(tt.in, "ROOT", root)))
			if (err != nil) != (tt.err != "") || err != nil && !strings.HasPrefix(err.Error(), tt.err) {
				t.Fatalf("got error %v, want %q", err, tt.err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestBunGlobalDir(t *testing.T) {
	if dir, ok := bunGlobalDir("/home/dev/.bun/install/global node_modules (2 installed)\n├── left-trim@1.2.3\n"); !ok || dir != "/home/dev/.bun/install/global" {
		t.Errorf("got %q %v", dir, ok)
	}
	if dir, ok := bunGlobalDir("something else\n"); ok {
		t.Errorf("got %q from output that names no folder", dir)
	}
}

func TestCrateReleases(t *testing.T) {
	older, newer := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC), time.Date(2026, 3, 4, 0, 0, 0, 0, time.UTC)
	doc := crateDoc{Crate: crate{Name: "tidyup"}}
	for _, v := range []struct {
		num    string
		at     time.Time
		yanked bool
	}{{"0.1.0", older, false}, {"0.2.0", newer, false}, {"0.1.9", newer, true}} {
		doc.Versions = append(doc.Versions, struct {
			Num       string    `json:"num"`
			CreatedAt time.Time `json:"created_at"`
			Yanked    bool      `json:"yanked"`
		}{v.num, v.at, v.yanked})
	}
	want := []Release{
		{Version: "0.2.0", Date: newer, URL: "https://crates.io/crates/tidyup/0.2.0"},
		{Version: "0.1.0", Date: older, URL: "https://crates.io/crates/tidyup/0.1.0"},
	}
	if got := doc.releases(); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestGemReleases(t *testing.T) {
	at := time.Date(2026, 3, 4, 0, 0, 0, 0, time.UTC)
	rels, repo := gemReleases("inkpot", []gemVersion{
		{Number: "3.1.0", CreatedAt: at, Metadata: map[string]string{"source_code_uri": "https://github.com/acme/inkpot/tree/v3.1.0"}},
		{Number: "3.1.0", CreatedAt: at},
	})
	want := []Release{{Version: "3.1.0", Date: at, URL: "https://rubygems.org/gems/inkpot/versions/3.1.0"}}
	if !reflect.DeepEqual(rels, want) || repo != "acme/inkpot" {
		t.Errorf("got %+v %q, want %+v", rels, repo, want)
	}
}
