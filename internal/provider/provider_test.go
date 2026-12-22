package provider

import (
	"cmp"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vuon9/kho/internal/vuln"
)

func TestParseBrew(t *testing.T) {
	tests := []struct {
		id   string
		json string
		want []Package
	}{
		{
			id: "outdated formula installed on request",
			json: `{"formulae":[{"name":"anvil","tap":"homebrew/core","desc":"Run your build jobs locally","homepage":"https://anvil.example",
				"pinned":false,"outdated":true,"linked_keg":"0.2.89","revision":0,"versions":{"stable":"0.2.94"},
				"urls":{"stable":{"url":"https://github.com/example/anvil/archive/refs/tags/v0.2.94.tar.gz"}},
				"installed":[{"version":"0.2.89","installed_on_request":true,"runtime_dependencies":[
					{"full_name":"openssl@4","pkg_version":"4.1.0","declared_directly":true},
					{"full_name":"ca-certificates","pkg_version":"2026-10-20","declared_directly":false}]}]}],"casks":[]}`,
			want: []Package{{Source: "brew", Name: "anvil", Version: "0.2.89", Latest: "0.2.94", Outdated: true,
				Origin: "homebrew/core", Desc: "Run your build jobs locally", Homepage: "https://anvil.example", Repo: "example/anvil",
				Deps: []Dep{{Name: "openssl@4", Version: "4.1.0", Direct: true}, {Name: "ca-certificates", Version: "2026-10-20"}}}},
		},
		{
			id: "dependency with three kegs keeps every version",
			json: `{"formulae":[{"name":"libauth","tap":"homebrew/core","outdated":true,"linked_keg":"1.0.2","versions":{"stable":"1.0.3"},
				"installed":[{"version":"1.0.0"},{"version":"1.0.1"},{"version":"1.0.2"}]}],"casks":[]}`,
			want: []Package{{Source: "brew", Name: "libauth", Version: "1.0.2", Latest: "1.0.3", Outdated: true, Dependency: true,
				Versions: []string{"1.0.0", "1.0.1", "1.0.2"}, Origin: "homebrew/core"}},
		},
		{
			id: "revision is part of the latest version",
			json: `{"formulae":[{"name":"autobuild","pinned":true,"linked_keg":"1.18.1_1","revision":1,"versions":{"stable":"1.19"},
				"installed":[{"version":"1.18.1_1","installed_on_request":true}]}],"casks":[]}`,
			want: []Package{{Source: "brew", Name: "autobuild", Version: "1.18.1_1", Latest: "1.19_1", Pinned: true}},
		},
		{
			id: "unlinked keg falls back to newest installed",
			json: `{"formulae":[{"name":"python@3.12","linked_keg":null,"versions":{"stable":"3.12.9"},
				"installed":[{"version":"3.12.9","installed_on_request":true}]}],"casks":[]}`,
			want: []Package{{Source: "brew", Name: "python@3.12", Version: "3.12.9", Latest: "3.12.9"}},
		},
		{
			id: "self-updating cask",
			json: `{"formulae":[],"casks":[{"token":"focusbar","tap":"homebrew/cask","desc":"Tool to manage periodic breaks",
				"homepage":"https://focusbar.example/","version":"2.0.3","installed":"2.0.3","outdated":false,"auto_updates":true}]}`,
			want: []Package{{Source: "cask", Name: "focusbar", Version: "2.0.3", Latest: "2.0.3", Origin: "homebrew/cask",
				Desc: "Tool to manage periodic breaks", Homepage: "https://focusbar.example/", Note: "updates itself"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			got, err := parseBrew([]byte(tt.json))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestParseLists(t *testing.T) {
	tests := []struct {
		id    string
		parse func([]byte) ([]Package, error)
		in    string
		want  []Package
	}{
		{
			id:    "npm globals sorted by name",
			parse: parseNpmList,
			in: `{"name":"lib","dependencies":{"npm":{"version":"11.19.0"},"diffkit":{"version":"0.23.0","overridden":false,
				"dependencies":{"commander":{"version":"14.0.3"},"chokidar":{"version":"4.0.3"}}}}}`,
			want: []Package{
				{Source: "npm", Name: "diffkit", Version: "0.23.0", Origin: "npmjs.com",
					Deps: []Dep{{Name: "chokidar", Version: "4.0.3", Direct: true}, {Name: "commander", Version: "14.0.3", Direct: true}}},
				{Source: "npm", Name: "npm", Version: "11.19.0", Origin: "npmjs.com"},
			},
		},
		{
			id:    "pipx keeps its native pin",
			parse: parsePipx,
			in: `{"pipx_spec_version":"0.1","venvs":{"bramble":{"metadata":{"python_version":"Python 3.12.1",
				"main_package":{"package":"bramble","package_version":"22.12.0","pinned":true,"apps":["bramble","brambled"]}}}}}`,
			want: []Package{{Source: "pipx", Name: "bramble", Version: "22.12.0", Pinned: true, Origin: "pypi.org",
				Desc: "apps: bramble, brambled · Python 3.12.1"}},
		},
		{
			id:    "uv tools skip executable lines",
			parse: func(b []byte) ([]Package, error) { return parseUvList(string(b)), nil },
			in:    "ruff v0.15.2\n- ruff\nbramble v26.10.1\n- bramble\n- brambled\n",
			want: []Package{
				{Source: "uv", Name: "ruff", Version: "0.15.2", Origin: "pypi.org"},
				{Source: "uv", Name: "bramble", Version: "26.10.1", Origin: "pypi.org"},
			},
		},
		{
			id:    "uv with nothing installed",
			parse: func(b []byte) ([]Package, error) { return parseUvList(string(b)), nil },
			in:    "No tools installed\n",
			want:  nil,
		},
		{
			id:    "mise prefers the active version and lists all",
			parse: parseMiseList,
			in: `{"node":[{"version":"22.1.0","install_path":"/m/node/22.1.0","installed":true,"active":false},
				{"version":"24.2.0","install_path":"/m/node/24.2.0","installed":true,"active":true}],
				"zig":[{"version":"0.13.0","requested_version":"0.13.0","install_path":"/m/zig/0.13.0","installed":true,"active":true}],
				"ruby":[{"version":"3.3.1","requested_version":"3.3","install_path":"/m/ruby/3.3.1","installed":true,"active":true}],
				"java":[{"version":"temurin-21.0.4+7.LTS","install_path":"/m/java/t25","installed":true,"active":false}],
				"go":[{"version":"1.27.0","installed":false,"active":true}]}`,
			want: []Package{
				{Source: "mise", Name: "java", Version: "temurin-21.0.4+7.LTS", Path: "/m/java/t25"},
				{Source: "mise", Name: "node", Version: "24.2.0", Path: "/m/node/24.2.0", Versions: []string{"22.1.0", "24.2.0"}},
				{Source: "mise", Name: "ruby", Version: "3.3.1", Path: "/m/ruby/3.3.1", Requested: "3.3"},
				{Source: "mise", Name: "zig", Version: "0.13.0", Path: "/m/zig/0.13.0", Requested: "0.13.0", Pinned: true},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			got, err := tt.parse([]byte(tt.in))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestParseComposer(t *testing.T) {
	tests := []struct {
		id         string
		flat, tree string
		want       []Package
	}{
		{
			id: "dependencies are rows with the shortest chain that pulls them in, without platform requirements",
			flat: `{"installed":[
				{"name":"acme/cli","direct-dependency":true,"homepage":"https://cli.example","source":"https://github.com/example/cli/tree/v5.4.2",
					"version":"v5.4.2","description":"Build command line tools","abandoned":false},
				{"name":"acme/console","direct-dependency":false,"homepage":null,"source":"https://github.com/example/console/tree/v2.3.0",
					"version":"v2.3.0","description":"Read input and write output","abandoned":false},
				{"name":"acme/container","direct-dependency":false,"homepage":null,"source":"https://github.com/example/container/tree/2.0.2",
					"version":"2.0.2","description":"Common container interface","abandoned":false},
				{"name":"acme/lexer","direct-dependency":false,"homepage":null,"source":"https://github.com/example/lexer/tree/v1.2.0",
					"version":"v1.2.0","description":"Split PHP code into tokens","abandoned":false},
				{"name":"acme/parser","direct-dependency":true,"homepage":null,"source":"https://github.com/example/parser/tree/v4.1.0",
					"version":"v4.1.0","description":"A parser for PHP code","abandoned":false},
				{"name":"acme/polyfill","direct-dependency":false,"homepage":null,"source":"https://github.com/example/polyfill/tree/v1.30.0",
					"version":"v1.30.0","description":"Backport newer string functions","abandoned":false}]}`,
			tree: `{"installed":[
				{"name":"acme/cli","version":"v5.4.2","description":"Build command line tools","requires":[
					{"name":"php","version":">=7.2.5"},
					{"name":"acme/console","version":"^2.1","installed":"v2.3.0","requires":[
						{"name":"php","version":">=8.1"},
						{"name":"acme/container","version":"^1.1|^2.0","installed":"2.0.2","requires":[{"name":"php","version":">=7.4.0"}]},
						{"name":"acme/polyfill","version":"~1.0","installed":"v1.30.0","requires":[{"name":"ext-iconv","version":"*"}]}]},
					{"name":"acme/polyfill","version":"~1.0","installed":"v1.30.0","requires":[{"name":"ext-iconv","version":"*"}]}]},
				{"name":"acme/parser","version":"v4.1.0","description":"A parser for PHP code","requires":[
					{"name":"acme/lexer","version":"^1.2","installed":"v1.2.0","requires":[
						{"name":"acme/polyfill","version":"~1.0","installed":"v1.30.0","requires":[{"name":"ext-iconv","version":"*"}]}]},
					{"name":"ext-tokenizer","version":"*"},{"name":"php","version":">=7.1"}]}]}`,
			want: []Package{
				{Source: "composer", Name: "acme/cli", Version: "v5.4.2", Origin: "packagist.org", Desc: "Build command line tools",
					Deps: []Dep{{Name: "acme/console", Version: "v2.3.0", Direct: true}, {Name: "acme/polyfill", Version: "v1.30.0", Direct: true}}},
				{Source: "composer", Name: "acme/console", Version: "v2.3.0", Dependency: true, Origin: "packagist.org", Desc: "Read input and write output",
					Via: []string{"acme/cli"}},
				{Source: "composer", Name: "acme/container", Version: "2.0.2", Dependency: true, Origin: "packagist.org", Desc: "Common container interface",
					Via: []string{"acme/cli", "acme/console"}},
				{Source: "composer", Name: "acme/lexer", Version: "v1.2.0", Dependency: true, Origin: "packagist.org", Desc: "Split PHP code into tokens",
					Via: []string{"acme/parser"}},
				{Source: "composer", Name: "acme/parser", Version: "v4.1.0", Origin: "packagist.org", Desc: "A parser for PHP code",
					Deps: []Dep{{Name: "acme/lexer", Version: "v1.2.0", Direct: true}}},
				{Source: "composer", Name: "acme/polyfill", Version: "v1.30.0", Dependency: true, Origin: "packagist.org", Desc: "Backport newer string functions",
					Via: []string{"acme/cli"}},
			},
		},
		{
			id: "before 2.11 the tree names no installed versions, and dependency rows still get theirs",
			flat: `{"installed":[
				{"name":"acme/cli","direct-dependency":true,"version":"v5.4.2","description":"Build command line tools"},
				{"name":"acme/console","direct-dependency":false,"version":"v2.3.0","description":"Read input and write output"},
				{"name":"acme/container","direct-dependency":false,"version":"2.0.2","description":"Common container interface"}]}`,
			tree: `{"installed":[{"name":"acme/cli","version":"v5.4.2","description":"Build command line tools","requires":[
				{"name":"php","version":">=7.2.5"},
				{"name":"acme/console","version":"^2.1","requires":[
					{"name":"php","version":">=8.1"},{"name":"acme/container","version":"^1.1|^2.0","requires":[{"name":"php","version":">=7.4.0"}]}]}]}]}`,
			want: []Package{
				{Source: "composer", Name: "acme/cli", Version: "v5.4.2", Origin: "packagist.org", Desc: "Build command line tools",
					Deps: []Dep{{Name: "acme/console", Version: "v2.3.0", Direct: true}}},
				{Source: "composer", Name: "acme/console", Version: "v2.3.0", Dependency: true, Origin: "packagist.org", Desc: "Read input and write output",
					Via: []string{"acme/cli"}},
				{Source: "composer", Name: "acme/container", Version: "2.0.2", Dependency: true, Origin: "packagist.org", Desc: "Common container interface",
					Via: []string{"acme/cli", "acme/console"}},
			},
		},
		{
			id: "a package required directly is not a dependency row too",
			flat: `{"installed":[{"name":"acme/cli","version":"v5.4.2"},{"name":"acme/ctype","version":"v1.30.0"},
				{"name":"acme/strings","version":"v6.4.1"}]}`,
			tree: `{"installed":[
				{"name":"acme/cli","version":"v5.4.2","requires":[{"name":"acme/strings","version":"^6.0","installed":"v6.4.1","requires":[
					{"name":"acme/ctype","version":"~1.8","installed":"v1.30.0"}]}]},
				{"name":"acme/strings","version":"v6.4.1","requires":[{"name":"acme/ctype","version":"~1.8","installed":"v1.30.0"}]}]}`,
			want: []Package{
				{Source: "composer", Name: "acme/cli", Version: "v5.4.2", Origin: "packagist.org", Deps: []Dep{{Name: "acme/strings", Version: "v6.4.1", Direct: true}}},
				{Source: "composer", Name: "acme/ctype", Version: "v1.30.0", Dependency: true, Origin: "packagist.org", Via: []string{"acme/strings"}},
				{Source: "composer", Name: "acme/strings", Version: "v6.4.1", Origin: "packagist.org", Deps: []Dep{{Name: "acme/ctype", Version: "v1.30.0", Direct: true}}},
			},
		},
		{
			id: "a package nothing requires any more is still a dependency row",
			flat: `{"installed":[{"name":"acme/cli","version":"v5.4.2","description":"Build command line tools"},
				{"name":"acme/leftover","version":"0.9.1","description":"Once needed by an older acme/cli"}]}`,
			tree: `{"installed":[{"name":"acme/cli","version":"v5.4.2","description":"Build command line tools","requires":[{"name":"php","version":">=8.1"}]}]}`,
			want: []Package{
				{Source: "composer", Name: "acme/cli", Version: "v5.4.2", Origin: "packagist.org", Desc: "Build command line tools"},
				{Source: "composer", Name: "acme/leftover", Version: "0.9.1", Dependency: true, Origin: "packagist.org", Desc: "Once needed by an older acme/cli"},
			},
		},
		{
			id:   "nothing required prints an empty array",
			flat: `[]`,
			tree: `{"installed":[]}`,
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			got, err := parseComposer([]byte(tt.flat), []byte(tt.tree))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestParseOutdated(t *testing.T) {
	tests := []struct {
		id    string
		parse func([]byte) (map[string]string, error)
		in    string
		want  map[string]string
	}{
		{"npm outdated", parseNpmOutdated, `{"npm":{"current":"11.19.0","wanted":"12.2.1","latest":"12.2.1","dependent":"global"}}`, map[string]string{"npm": "12.2.1"}},
		{"npm nothing outdated", parseNpmOutdated, ``, nil},
		{"composer outdated", parseComposerOutdated, `{"installed":[{"name":"acme/parser","direct-dependency":true,"homepage":null,
			"source":"https://github.com/acme/parser/tree/v4.1.0","version":"v4.1.0","release-age":"10 months old","release-date":"2026-01-06T11:45:25+00:00",
			"latest":"v5.2.0","latest-release-date":"2026-09-13T18:51:52+00:00","latest-status":"update-possible","description":"A parser for PHP code",
			"abandoned":false}]}`, map[string]string{"acme/parser": "v5.2.0"}},
		{"composer nothing outdated", parseComposerOutdated, `{"installed":[]}`, map[string]string{}},
		{"mise outdated", parseMiseOutdated, `{"node":{"requested":"24","current":"24.2.0","latest":"24.3.0"}}`, map[string]string{"node": "24.3.0"}},
		{"mise nothing outdated", parseMiseOutdated, `{}`, map[string]string{}},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			got, err := tt.parse([]byte(tt.in))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// clearAgentEnv drops the env settings that move an agent's folders, so a
// test sees only the home it builds.
func clearAgentEnv(t *testing.T) {
	for _, a := range skillAgents {
		for _, p := range slices.Concat(a.Dirs, a.Detect) {
			if m := envDefault.FindStringSubmatch(p); m != nil {
				t.Setenv(m[1], "")
			}
		}
	}
}

func TestExpandPath(t *testing.T) {
	tests := []struct{ id, path, env, want string }{
		{"home", "~/.cursor/skills", "", "/h/.cursor/skills"},
		{"env unset falls back to its default", "${XDG_CONFIG_HOME:-~/.config}/goose/skills", "", "/h/.config/goose/skills"},
		{"env set wins", "${XDG_CONFIG_HOME:-~/.config}/goose/skills", "/x", "/x/goose/skills"},
		{"a blank CLAUDE_CONFIG_DIR falls back to its default, as the CLI trims it", "${CLAUDE_CONFIG_DIR:-~/.claude}/skills", " ", "/h/.claude/skills"},
		{"spaces around it are dropped", "${CLAUDE_CONFIG_DIR:-~/.claude}/skills", " /x\n", "/x/skills"},
		{"absolute", "/etc/codex", "", "/etc/codex"},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			if m := envDefault.FindStringSubmatch(tt.path); m != nil {
				t.Setenv(m[1], tt.env)
			}
			if got := expandPath("/h", tt.path); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestAgentDir(t *testing.T) {
	tests := []struct {
		id, agent string
		dirs      []string
		want      string
	}{
		{"OpenClaw keeps its skills in ~/.clawdbot when only that exists", "openclaw", []string{".clawdbot"}, ".clawdbot/skills"},
		{"and in ~/.moltbot when only that exists", "openclaw", []string{".moltbot"}, ".moltbot/skills"},
		{"~/.openclaw wins over the old names", "openclaw", []string{".moltbot", ".clawdbot", ".openclaw"}, ".openclaw/skills"},
		{"~/.clawdbot wins over ~/.moltbot", "openclaw", []string{".moltbot", ".clawdbot"}, ".clawdbot/skills"},
		{"with none of them it is ~/.openclaw", "openclaw", nil, ".openclaw/skills"},
		{"an agent whose folder is ~/.agents/skills has none of its own", "codex", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			clearAgentEnv(t)
			home := t.TempDir()
			for _, d := range tt.dirs {
				os.Mkdir(filepath.Join(home, d), 0o755)
			}
			i := slices.IndexFunc(skillAgents, func(a skillAgent) bool { return a.Name == tt.agent })
			want := ""
			if tt.want != "" {
				want = filepath.Join(home, tt.want)
			}
			if got := skillAgents[i].dir(home); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

func TestAgentInstalled(t *testing.T) {
	tests := []struct {
		id    string
		agent string
		files []string
		want  bool
	}{
		{id: "a file beside the skills folder is the agent's own", agent: "aider-desk", files: []string{".aider-desk/skills/", ".aider-desk/config.json"}, want: true},
		{id: "a folder holding only the links folder the CLI made is not an install", agent: "aider-desk",
			files: []string{".agents/skills/workflow/SKILL.md", ".aider-desk/skills/workflow -> ../../.agents/skills/workflow"}},
		{id: "nor is a chain of folders on the way to that skills folder", agent: "astrbot", files: []string{".astrbot/data/skills/workflow/SKILL.md"}},
		{id: "an empty folder is an install, since the CLI never leaves one behind", agent: "aider-desk", files: []string{".aider-desk/"}, want: true},
		{id: "one installed folder among the agent's several is enough", agent: "openclaw", files: []string{".openclaw/skills/", ".clawdbot/config.json"}, want: true},
		{id: "an agent with none of its folders is not installed", agent: "aider-desk"},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			clearAgentEnv(t)
			home := t.TempDir()
			build(t, home, tt.files...)
			i := slices.IndexFunc(skillAgents, func(a skillAgent) bool { return a.Name == tt.agent })
			if got := skillAgents[i].installed(home); got != tt.want {
				t.Errorf("installed %v, want %v", got, tt.want)
			}
		})
	}
}

func TestLinksOnly(t *testing.T) {
	tests := []struct {
		id    string
		files []string
		dir   string
		want  bool
	}{
		{id: "an empty folder is someone's, not the CLI's", files: []string{".x/"}},
		{id: "a folder holding only a skills folder is the CLI's", files: []string{".x/skills/"}, want: true},
		{id: "a chain of one folder each down to skills is too", files: []string{".x/a/b/skills/"}, want: true},
		{id: "the skills folder itself is the CLI's too", files: []string{".x/skills/"}, dir: ".x/skills", want: true},
		{id: "a second folder beside the chain is someone's", files: []string{".x/skills/", ".x/notes/"}},
		{id: "two chains sharing a parent are both the CLI's", files: []string{".x/antigravity/skills/", ".x/antigravity-cli/skills/"}, want: true},
		{id: "a skills folder beside another agent's chain is the CLI's", files: []string{".x/skills/", ".x/antigravity/skills/"}, want: true},
		{id: "a file beside two chains is someone's", files: []string{".x/a/skills/", ".x/b/skills/", ".x/settings.json"}},
		{id: "a file where the chain would go is someone's", files: []string{".x/a"}},
		{id: "a link named skills is the CLI's, wherever it points", files: []string{".real/skills/", ".x/skills -> ../.real/skills"}, want: true},
		{id: "a chain through a linked folder is still the CLI's", files: []string{".real/skills/", ".x/data -> ../.real"}, want: true},
		{id: "but a broken one named skills is not", files: []string{".x/skills -> ../nowhere"}},
		{id: "a file named skills is not", files: []string{".x/skills"}},
		{id: "a link where a folder would go is someone's", files: []string{".x/a -> ../b"}},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			home := t.TempDir()
			build(t, home, tt.files...)
			if got := linksOnly(filepath.Join(home, cmp.Or(tt.dir, ".x"))); got != tt.want {
				t.Errorf("linksOnly %v, want %v", got, tt.want)
			}
		})
	}
}

func TestScanSkills(t *testing.T) {
	clearAgentEnv(t)
	home := t.TempDir()
	mkdirs := func(paths ...string) {
		for _, p := range paths {
			if err := os.MkdirAll(filepath.Join(home, p), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	skills := func(paths ...string) {
		mkdirs(paths...)
		for _, p := range paths {
			os.WriteFile(filepath.Join(home, p, "SKILL.md"), []byte("---\nname: x\n---\n"), 0o644)
		}
	}
	skills(
		".agents/skills/tracked", ".agents/skills/untracked", ".agents/skills/claude-off",
		".claude/skills/tracked", ".claude/skills/untracked", ".claude/skills/agent-only",
		".cursor/skills/cursor-only", ".cursor/skills/agent-only", ".clawdbot/skills/claw-only",
	)
	mkdirs(".pi/agent", ".config/opencode")
	// Files the agents wrote themselves, so kho reads their folders as
	// installs and not as the folders `skills add` makes for its links.
	for _, f := range []string{".claude/settings.json", ".cursor/notes.txt", ".clawdbot/config.json"} {
		os.WriteFile(filepath.Join(home, f), nil, 0o644)
	}
	// Not skills: a link left behind after its skill was removed, and a
	// category folder like the ones Hermes keeps its bundled skills in.
	os.Symlink("../../.agents/skills/removed", filepath.Join(home, ".cursor/skills/removed"))
	skills(".claude/skills/notes/obsidian")
	os.WriteFile(filepath.Join(home, ".claude/skills/notes/DESCRIPTION.md"), nil, 0o644)
	lock := map[string]lockEntry{
		"tracked":    {Source: "someone/skills", SourceType: "github", SkillFolderHash: "cd509ae729c86487d352e17a26651217a4c25711"},
		"claude-off": {Source: "someone/skills", SourceType: "github", Ref: "v1.3.1", SkillFolderHash: "8295b8e10d4cdb6cce772a56dda7b7c37075074d"},
	}
	got, err := scanSkills(home, lock)
	if err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(home, ".agents", "skills")
	want := []Package{
		{Source: "skills", Name: "agent-only", Version: "-", Path: filepath.Join(home, ".claude/skills/agent-only"), Agents: []string{"claude-code", "cursor"},
			Note: "only in claude-code, cursor, not managed by the skills CLI"},
		{Source: "skills", Name: "claude-off", Version: "8295b8e", Pinned: true, Origin: "someone/skills", Path: filepath.Join(shared, "claude-off"),
			Agents: []string{"cursor", "opencode", "pi"}, Note: "pinned to v1.3.1", Repo: "someone/skills"},
		{Source: "skills", Name: "claw-only", Version: "-", Path: filepath.Join(home, ".clawdbot/skills/claw-only"), Agents: []string{"openclaw"},
			Note: "only in openclaw, not managed by the skills CLI"},
		{Source: "skills", Name: "cursor-only", Version: "-", Path: filepath.Join(home, ".cursor/skills/cursor-only"), Agents: []string{"cursor"},
			Note: "only in cursor, not managed by the skills CLI"},
		{Source: "skills", Name: "tracked", Version: "cd509ae", Origin: "someone/skills", Path: filepath.Join(shared, "tracked"), Agents: []string{"claude-code", "cursor", "opencode", "pi"}, Repo: "someone/skills"},
		{Source: "skills", Name: "untracked", Version: "-", Path: filepath.Join(shared, "untracked"), Agents: []string{"claude-code", "cursor", "opencode", "pi"},
			Note: "no lock entry, the skills CLI can't update it"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

// A skill that sits only in the folder of a harness nobody installed is
// loaded by nothing, so kho doesn't list it as a package.
func TestScanSkillsSkipsStubAgentFolders(t *testing.T) {
	clearAgentEnv(t)
	home := t.TempDir()
	build(t, home, ".agents/skills/shared/SKILL.md", ".vibe/skills/vibe-only/SKILL.md")
	got, err := scanSkills(home, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []Package{{Source: "skills", Name: "shared", Version: "-", Path: filepath.Join(home, ".agents", "skills", "shared"),
		Note: "no lock entry, the skills CLI can't update it"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestParseVersions(t *testing.T) {
	day := func(d int) time.Time { return time.Date(2026, 10, d, 0, 0, 0, 0, time.UTC) }
	pypi := func(in string) ([]Release, string, error) {
		var r pypiProject
		err := json.Unmarshal([]byte(in), &r)
		rels, repo := r.releases("bramble")
		return rels, repo, err
	}
	tests := []struct {
		id       string
		parse    func(string) ([]Release, string, error)
		in       string
		want     []Release
		wantRepo string
	}{
		{
			id:    "npm versions newest first with repo from url",
			parse: func(in string) ([]Release, string, error) { return parseNpmView("diffkit", []byte(in)) },
			in: `{"time":{"created":"2026-10-01T00:00:00Z","modified":"2026-10-09T00:00:00Z","0.23.0":"2026-10-02T00:00:00Z","0.24.1":"2026-10-08T00:00:00Z"},
				"repository":{"type":"git","url":"git+https://github.com/example/diffkit.git"}}`,
			want: []Release{
				{Version: "0.24.1", Date: day(8), URL: "https://www.npmjs.com/package/diffkit/v/0.24.1"},
				{Version: "0.23.0", Date: day(2), URL: "https://www.npmjs.com/package/diffkit/v/0.23.0"},
			},
			wantRepo: "example/diffkit",
		},
		{
			id:       "npm repository shorthand",
			parse:    func(in string) ([]Release, string, error) { return parseNpmView("x", []byte(in)) },
			in:       `{"time":{},"repository":"github:owner/name"}`,
			wantRepo: "owner/name",
		},
		{
			id:    "npm 12 wraps the view document in one array element",
			parse: func(in string) ([]Release, string, error) { return parseNpmView("diffkit", []byte(in)) },
			in: `[{"time":{"created":"2026-10-01T00:00:00Z","modified":"2026-10-09T00:00:00Z","0.23.0":"2026-10-02T00:00:00Z","0.24.1":"2026-10-08T00:00:00Z"},
				"repository":{"type":"git","url":"git+https://github.com/example/diffkit.git"}}]`,
			want: []Release{
				{Version: "0.24.1", Date: day(8), URL: "https://www.npmjs.com/package/diffkit/v/0.24.1"},
				{Version: "0.23.0", Date: day(2), URL: "https://www.npmjs.com/package/diffkit/v/0.23.0"},
			},
			wantRepo: "example/diffkit",
		},
		{
			id:    "npm 12 empty array holds no document",
			parse: func(in string) ([]Release, string, error) { return parseNpmView("x", []byte(in)) },
			in:    `[]`,
		},
		{
			id:    "packagist versions carry a field left out from the version before, newest first",
			parse: func(in string) ([]Release, string, error) { return parsePackagist("acme/ledger", []byte(in)) },
			in: `{"minified":"composer/2.0","packages":{"acme/ledger":[
				{"name":"acme/ledger","description":"Keep accounts","homepage":"https://ledger.example","version":"v2.5.0","version_normalized":"2.5.0.0",
					"source":{"url":"https://github.com/example/ledger.git","type":"git","reference":"c71ecc5"},"time":"2026-10-09T00:00:00+00:00",
					"extra":{"branch-alias":{"dev-main":"2.5.x-dev"}},"require":{"php":">=8.1"}},
				{"version":"v2.4.0","version_normalized":"2.4.0.0","source":{"url":"https://github.com/example/ledger.git","type":"git","reference":"2ae3732"},
					"time":"2026-10-03T00:00:00+00:00","extra":"__unset"},
				{"version":"v2.4.0-RC1","version_normalized":"2.4.0.0-RC1"},
				{"version":"v1.0.0","version_normalized":"1.0.0.0","time":"__unset","source":"__unset"}]}}`,
			want: []Release{
				{Version: "v2.5.0", Date: day(9), URL: "https://packagist.org/packages/acme/ledger#v2.5.0"},
				{Version: "v2.4.0", Date: day(3), URL: "https://packagist.org/packages/acme/ledger#v2.4.0"},
				{Version: "v2.4.0-RC1", Date: day(3), URL: "https://packagist.org/packages/acme/ledger#v2.4.0-RC1"},
				{Version: "v1.0.0", URL: "https://packagist.org/packages/acme/ledger#v1.0.0"},
			},
			wantRepo: "example/ledger",
		},
		{
			id:       "packagist without the package asked for",
			parse:    func(in string) ([]Release, string, error) { return parsePackagist("acme/ledger", []byte(in)) },
			in:       `{"minified":"composer/2.0","packages":{}}`,
			wantRepo: "",
		},
		{
			id:    "pypi skips yanked and empty releases",
			parse: pypi,
			in: `{"info":{"project_urls":{"Changelog":"https://github.com/example/bramble/blob/main/CHANGES.md","Documentation":"https://bramble.example/"}},
				"releases":{"26.10.1":[{"upload_time_iso_8601":"2026-10-10T00:00:00Z"}],"26.10.0":[{"upload_time_iso_8601":"2026-10-04T00:00:00Z","yanked":true}],"26.9.9":[]}}`,
			want:     []Release{{Version: "26.10.1", Date: day(10), URL: "https://pypi.org/project/bramble/26.10.1/"}},
			wantRepo: "example/bramble",
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			got, repo, err := tt.parse(tt.in)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) || repo != tt.wantRepo {
				t.Errorf("got %+v %q\nwant %+v %q", got, repo, tt.want, tt.wantRepo)
			}
		})
	}
}

func TestTagVersion(t *testing.T) {
	for tag, want := range map[string]string{"v2.103.3": "2.103.3", "26.10.1": "26.10.1", "@example/cli@2026.9.1": "2026.9.1", "tidyup/v0.24.0": "0.24.0"} {
		if got := TagVersion(tag); got != want {
			t.Errorf("TagVersion(%q) = %q, want %q", tag, got, want)
		}
	}
}

func TestParsePipList(t *testing.T) {
	got, err := parsePipList("bramble", []byte(`[{"name":"bramble","version":"22.12.0"},{"name":"click","version":"8.5.0"},{"name":"pip","version":"26.2.1"}]`))
	if err != nil {
		t.Fatal(err)
	}
	if want := []Dep{{Name: "click", Version: "8.5.0"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestReadSkill(t *testing.T) {
	dir := t.TempDir()
	const text = "---\nname: pathmaker\ndescription: \"Plan big work\"\nmetadata:\n  nested: x\n---\n\n# Pathmaker\nBody text.\n"
	os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(text), 0o644)
	os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Readme"), 0o644)
	os.Mkdir(filepath.Join(dir, "scripts"), 0o755)
	got, err := ReadSkill(Package{Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	want := SkillDoc{
		Meta:   [][2]string{{"name", "pathmaker"}, {"description", "Plan big work"}, {"metadata", ""}},
		Body:   "# Pathmaker\nBody text.\n",
		Readme: "# Readme",
		Text:   text,
		Files:  []string{"README.md", "SKILL.md", "scripts/"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestQueries(t *testing.T) {
	tidyup := Package{Source: "go", Name: "tidyup", Version: "v0.23.0", Origin: "example.com/tidyup",
		Deps: []Dep{{Name: "golang.org/x/net", Version: "v0.20.0"}, {Name: "example.com/local", Version: "(devel)"}}}
	if q, ok := Query(tidyup); !ok || q != (vuln.Query{Ecosystem: "Go", Name: "example.com/tidyup", Version: "v0.23.0"}) {
		t.Errorf("Query = %+v %v", q, ok)
	}
	if got := DepQueries(tidyup); !reflect.DeepEqual(got, []vuln.Query{{Ecosystem: "Go", Name: "golang.org/x/net", Version: "v0.20.0"}}) {
		t.Errorf("DepQueries = %+v", got)
	}
	if _, ok := Query(Package{Source: "brew", Name: "anvil", Version: "0.2.89"}); ok {
		t.Error("brew has no OSV ecosystem")
	}
	if _, ok := Query(Package{Source: "go", Name: "localtool", Version: "(devel)"}); ok {
		t.Error("a local build has no published version to check")
	}
}

func TestQuery(t *testing.T) {
	tests := []struct {
		id   string
		pkg  Package
		want vuln.Query
		ok   bool
	}{
		{"a Python name is asked about in its standard form", Package{Source: "pipx", Name: "Ink_Pot.Tools", Version: "3.1.0"}, vuln.Query{Ecosystem: "PyPI", Name: "ink-pot-tools", Version: "3.1.0"}, true},
		{"a poetry project package is PyPI too", Package{Source: "poetry", Name: "inkpot", Version: "3.1.0"}, vuln.Query{Ecosystem: "PyPI", Name: "inkpot", Version: "3.1.0"}, true},
		{"so is a pinned requirements.txt line", Package{Source: "pip", Name: "InkPot", Version: "3.1.0"}, vuln.Query{Ecosystem: "PyPI", Name: "inkpot", Version: "3.1.0"}, true},
		{"composer asks Packagist", Package{Source: "composer", Name: "acme/ledger", Version: "2.4.0"}, vuln.Query{Ecosystem: "Packagist", Name: "acme/ledger", Version: "2.4.0"}, true},
		{"cargo asks crates.io", Package{Source: "cargo", Name: "tinyhash", Version: "1.0.5"}, vuln.Query{Ecosystem: "crates.io", Name: "tinyhash", Version: "1.0.5"}, true},
		{"a crate built from a folder may only share a name with crates.io", Package{Source: "cargo", Name: "localtool", Version: "0.1.0", Origin: "/home/dev/localtool"}, vuln.Query{}, false},
		{"a pnpm alias is not the package of that name", Package{Source: "pnpm", Name: "trim-old", Version: "1.0.9", Origin: "npm:left-trim@1.0.9"}, vuln.Query{}, false},
		{"a yarn global asks npm", Package{Source: "yarn", Name: "left-trim", Version: "1.2.3", Origin: "npmjs.com"}, vuln.Query{Ecosystem: "npm", Name: "left-trim", Version: "1.2.3"}, true},
		{"a gem asks RubyGems, even one that comes with Ruby", Package{Source: "gem", Name: "inkpot", Version: "3.1.0", Origin: "Ruby"}, vuln.Query{Ecosystem: "RubyGems", Name: "inkpot", Version: "3.1.0"}, true},
		{"a go package is known by its module", Package{Source: "go", Name: "tidyup", Origin: "example.com/tidyup", Version: "v0.23.0"}, vuln.Query{Ecosystem: "Go", Name: "example.com/tidyup", Version: "v0.23.0"}, true},
		{"a Composer branch is not a release to ask about", Package{Source: "composer", Name: "acme/ledger", Version: "dev-main"}, vuln.Query{}, false},
		{"nor is a branch alias", Package{Source: "composer", Name: "acme/ledger", Version: "2.x-dev"}, vuln.Query{}, false},
		{"mise has no OSV ecosystem", Package{Source: "mise", Name: "node", Version: "24.3.0"}, vuln.Query{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			if got, ok := Query(tt.pkg); got != tt.want || ok != tt.ok {
				t.Errorf("got %+v %v, want %+v %v", got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestDepQuery(t *testing.T) {
	tests := []struct {
		id     string
		source string
		dep    Dep
		want   vuln.Query
		ok     bool
	}{
		{"a pipx dependency is never asked about", "pipx", Dep{Name: "inkpot", Version: "3.1.0"}, vuln.Query{}, false},
		{"nor a uv one", "uv", Dep{Name: "inkpot", Version: "3.1.0"}, vuln.Query{}, false},
		{"a module built from a local checkout has no version to ask about", "go", Dep{Name: "example.com/local", Version: "(devel)"}, vuln.Query{}, false},
		{"nor one with no version", "go", Dep{Name: "example.com/local"}, vuln.Query{}, false},
		{"brew has no OSV ecosystem", "brew", Dep{Name: "openssl@4", Version: "4.1.0"}, vuln.Query{}, false},
		{"a go module", "go", Dep{Name: "example.org/net", Version: "v0.50.0"}, vuln.Query{Ecosystem: "Go", Name: "example.org/net", Version: "v0.50.0"}, true},
		{"an npm dependency", "npm", Dep{Name: "left-trim", Version: "1.0.2"}, vuln.Query{Ecosystem: "npm", Name: "left-trim", Version: "1.0.2"}, true},
		{"a bun one", "bun", Dep{Name: "left-trim", Version: "1.0.2"}, vuln.Query{Ecosystem: "npm", Name: "left-trim", Version: "1.0.2"}, true},
		{"a gem dependency is a package of its own too", "gem", Dep{Name: "tinyhash", Version: "0.4.1"}, vuln.Query{}, false},
		{"a composer dependency is a package of its own, asked about directly", "composer", Dep{Name: "acme/strings", Version: "1.2.0"}, vuln.Query{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			if got, ok := DepQuery(Package{Source: tt.source, Name: "tool", Version: "1.0.0"}, tt.dep); got != tt.want || ok != tt.ok {
				t.Errorf("got %+v %v, want %+v %v", got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestEscapeModule(t *testing.T) {
	if got := escapeModule("github.com/BurntSushi/toml"); got != "github.com/!burnt!sushi/toml" {
		t.Errorf("got %s", got)
	}
}

func TestInstallCmd(t *testing.T) {
	tests := []struct {
		id      string
		pkg     Package
		version string
		want    string
		err     string
	}{
		{"a project package is never changed", Package{Source: "npm", Name: "left-trim", Lockfile: "web/package-lock.json"}, "1.0.3", "", "left-trim comes from web/package-lock.json, and kho doesn't change project lockfiles"},
		{"npm installs any version", Package{Source: "npm", Name: "diffkit"}, "0.23.0", "npm install -g diffkit@0.23.0", ""},
		{"bun adds the version globally", Package{Source: "bun", Name: "diffkit"}, "0.23.0", "bun add -g diffkit@0.23.0", ""},
		{"pnpm too", Package{Source: "pnpm", Name: "diffkit"}, "0.23.0", "pnpm add -g diffkit@0.23.0", ""},
		{"yarn too", Package{Source: "yarn", Name: "diffkit"}, "0.23.0", "yarn global add diffkit@0.23.0", ""},
		{"cargo installs any version", Package{Source: "cargo", Name: "tidyup", Version: "0.2.0", Origin: "crates.io"}, "0.1.0", "cargo install tidyup@0.1.0", ""},
		{"a crate from git is not replaced by the registry's", Package{Source: "cargo", Name: "tidyup", Origin: "https://git.example.com/tidyup#0123abcd"}, "0.2.0", "", "tidyup was installed from https://git.example.com/tidyup#0123abcd, not a registry, so kho can't choose a version of it"},
		{"gem installs a newer version", Package{Source: "gem", Name: "inkpot", Version: "3.1.0"}, "3.10.0", "gem install inkpot -v 3.10.0", ""},
		{"an older gem would change nothing", Package{Source: "gem", Name: "inkpot", Version: "3.10.0"}, "3.9.0", "", "gem would keep inkpot 3.10.0 beside the older one, and Ruby loads the newest"},
		{"pipx forces the version", Package{Source: "pipx", Name: "bramble"}, "24.3.0", "pipx install --force bramble==24.3.0", ""},
		{"uv forces the version", Package{Source: "uv", Name: "ruff"}, "0.15.2", "uv tool install --force ruff==0.15.2", ""},
		{"go installs the main package", Package{Source: "go", Name: "tidyup", Entry: "example.com/tidyup"}, "v0.24.0", "go install example.com/tidyup@v0.24.0", ""},
		{"composer requires the version globally", Package{Source: "composer", Name: "acme/ledger"}, "2.5.0", "composer global require acme/ledger:2.5.0", ""},
		{"mise installs a tool version", Package{Source: "mise", Name: "node"}, "24.3.0", "mise install node@24.3.0", ""},
		{"brew upgrades to the newest", Package{Source: "brew", Name: "anvil", Latest: "0.2.94"}, "0.2.94", "brew upgrade anvil", ""},
		{"casks too", Package{Source: "cask", Name: "notchy", Latest: "2.3.0"}, "2.3.0", "brew upgrade --cask notchy", ""},
		{"brew has no older versions", Package{Source: "brew", Name: "anvil", Latest: "0.2.94"}, "0.2.89", "", "Homebrew can only install the newest version, 0.2.94"},
		{"a pinned package stays", Package{Source: "brew", Name: "gust", Pinned: true}, "1.27.3", "", "gust is pinned, so kho leaves it where it is"},
		{"skills update to the newest commit", Package{Source: "skills", Name: "pathmaker", Latest: "25da74e"}, "25da74e", "npx -y skills update -g pathmaker", ""},
		{"skills have no older installs", Package{Source: "skills", Name: "pathmaker", Latest: "25da74e"}, "32b0ce9", "", "the skills CLI installs only the newest commit of a skill"},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			cmd, err := InstallCmd(tt.pkg, tt.version)
			got, gotErr := "", ""
			if cmd != nil {
				got = strings.Join(cmd.Args, " ")
			}
			if err != nil {
				gotErr = err.Error()
			}
			if got != tt.want || gotErr != tt.err {
				t.Errorf("got %q %q, want %q %q", got, gotErr, tt.want, tt.err)
			}
		})
	}
}

// build makes each entry under home: "a/b/" a folder, "a -> b" a symlink,
// anything else an empty file.
func build(t *testing.T, home string, entries ...string) {
	t.Helper()
	for _, e := range entries {
		from, to, link := strings.Cut(e, " -> ")
		p := filepath.Join(home, from)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		switch {
		case link:
			err = os.Symlink(to, p)
		case strings.HasSuffix(from, "/"):
			err = os.MkdirAll(p, 0o755)
		default:
			err = os.WriteFile(p, nil, 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

func tree(home string) []string {
	var out []string
	filepath.WalkDir(home, func(p string, d fs.DirEntry, _ error) error {
		rel, _ := filepath.Rel(home, p)
		switch {
		case rel == ".":
		case d.Type()&fs.ModeSymlink != 0:
			to, _ := os.Readlink(p)
			out = append(out, rel+" -> "+to)
		case d.IsDir():
			out = append(out, rel+"/")
		default:
			out = append(out, rel)
		}
		return nil
	})
	return out
}

func TestSkillLinks(t *testing.T) {
	// The agents are installed when their folder holds something the agent
	// wrote, not only the folder `skills add` linked into.
	agents := []string{".claude/settings.json", ".codex/config.toml", ".pi/agent/settings.json", ".config/goose/config.yml", ".config/opencode/opencode.json", ".cursor/notes.txt"}
	tests := []struct {
		id    string
		env   map[string]string
		files []string
		skill string
		want  map[string]string
	}{
		{
			id:    "a skill only in ~/.claude/skills is seen by claude-code alone",
			files: []string{".claude/skills/notes/SKILL.md"},
			skill: ".claude/skills/notes",
			want: map[string]string{"claude-code": "copy, sees", "codex": "no folder", "cursor": "missing, can link", "goose": "missing, can link",
				"opencode": "missing, can link", "pi": "no folder"},
		},
		{
			id:    "a skill in ~/.agents/skills is seen by every agent that reads it, and can be linked for the rest",
			files: []string{".agents/skills/workflow/SKILL.md", ".claude/skills/workflow -> ../../.agents/skills/workflow", ".cursor/skills/workflow/SKILL.md"},
			skill: ".agents/skills/workflow",
			want: map[string]string{"claude-code": "link to .agents/skills/workflow, sees", "codex": "no folder, sees", "cursor": "copy, sees",
				"goose": "missing, can link", "opencode": "missing, sees", "pi": "no folder, sees"},
		},
		{
			id: "a broken link or a folder with no SKILL.md in an agent's folder doesn't count as seeing the skill",
			files: []string{".agents/skills/workflow/SKILL.md", ".config/goose/skills/workflow -> ../../../nowhere", ".claude/skills/workflow/",
				".cursor/skills/workflow -> ../../nowhere"},
			skill: ".agents/skills/workflow",
			want: map[string]string{"claude-code": "copy", "codex": "no folder, sees", "cursor": "link, sees", "goose": "link",
				"opencode": "missing, sees", "pi": "no folder, sees"},
		},
		{
			id:    "nor does a folder with no SKILL.md in ~/.agents/skills",
			files: []string{".claude/skills/notes/SKILL.md", ".agents/skills/notes/"},
			skill: ".claude/skills/notes",
			want: map[string]string{"claude-code": "copy, sees", "codex": "no folder", "cursor": "missing, can link", "goose": "missing, can link",
				"opencode": "missing, can link", "pi": "no folder"},
		},
		{
			id:    "an agent whose folder is a link to ~/.agents/skills has no folder of its own, so no link to toggle",
			files: []string{".agents/skills/bar -> ../../dev/bar", "dev/bar/SKILL.md", ".claude/skills -> ../.agents/skills"},
			skill: ".agents/skills/bar",
			want: map[string]string{"claude-code": "no folder, sees", "codex": "no folder, sees", "cursor": "missing, sees",
				"goose": "missing, can link", "opencode": "missing, sees", "pi": "no folder, sees"},
		},
		{
			id:    "an agent whose folder an env setting moves to ~/.agents/skills reads the shared skills",
			env:   map[string]string{"CLAUDE_CONFIG_DIR": "{home}/.agents"},
			files: []string{".agents/settings.json", ".agents/skills/workflow/SKILL.md"},
			skill: ".agents/skills/workflow",
			want: map[string]string{"claude-code": "no folder, sees", "codex": "no folder, sees", "cursor": "missing, sees",
				"goose": "missing, can link", "opencode": "missing, sees", "pi": "no folder, sees"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			clearAgentEnv(t)
			home := t.TempDir()
			for k, v := range tt.env {
				t.Setenv(k, strings.ReplaceAll(v, "{home}", home))
			}
			build(t, home, slices.Concat(agents, tt.files)...)
			p := Package{Name: filepath.Base(tt.skill), Path: filepath.Join(home, tt.skill)}
			real, _ := filepath.EvalSymlinks(home)
			got := map[string]string{}
			var seen []string
			for _, l := range skillLinks(home, p, false) {
				// Agents found through a system path like /Applications vary by machine.
				if !strings.HasPrefix(l.Path, home) {
					continue
				}
				s := string(l.Kind)
				if l.Target != "" {
					to, _ := filepath.Rel(real, l.Target)
					s += " to " + to
				}
				if l.Sees() {
					s += ", sees"
					seen = append(seen, l.Agent)
				}
				if l.CanLink() {
					s += ", can link"
				}
				got[l.Agent] = s
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %v\nwant %v", got, tt.want)
			}

			pkgs, _ := scanSkills(home, nil)
			i := slices.IndexFunc(pkgs, func(q Package) bool { return q.Path == p.Path })
			if i < 0 {
				t.Fatalf("scanSkills did not list %s", p.Path)
			}
			scanned := slices.DeleteFunc(pkgs[i].Agents, func(a string) bool { _, ok := got[a]; return !ok })
			slices.Sort(seen)
			slices.Sort(scanned)
			if !slices.Equal(seen, scanned) {
				t.Errorf("seen by %v, but scanSkills says %v", seen, scanned)
			}
		})
	}
}

func TestSkillLinksOrder(t *testing.T) {
	clearAgentEnv(t)
	home := t.TempDir()
	build(t, home,
		".agents/skills/workflow/SKILL.md",
		".claude/settings.json",
		".claude/skills/workflow -> ../../.agents/skills/workflow",
		".codex/config.toml",
		".config/opencode/opencode.json",
		".config/goose/config.yml",
	)
	// claude-code holds the skill in its own folder, codex and opencode read
	// it through ~/.agents/skills, goose sees it nowhere, and cursor isn't
	// installed at all.
	ours := []string{"claude-code", "codex", "opencode", "goose", "cursor"}
	tests := []struct {
		id   string
		all  bool
		want []string
	}{
		{"the installed agents come first, the one holding the skill itself on top", false,
			[]string{"claude-code", "codex", "opencode", "goose"}},
		{"and every agent follows those, the ones nobody installed last", true,
			[]string{"claude-code", "codex", "opencode", "goose", "cursor"}},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			var got []string
			for _, l := range skillLinks(home, Package{Name: "workflow"}, tt.all) {
				if slices.Contains(ours, l.Agent) {
					got = append(got, l.Agent)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestScanSkillsOrdersAgentsOwnFirst(t *testing.T) {
	clearAgentEnv(t)
	home := t.TempDir()
	build(t, home,
		".agents/skills/workflow/SKILL.md",
		".claude/settings.json",
		".claude/skills/workflow -> ../../.agents/skills/workflow",
		".config/amp/",
		".config/opencode/opencode.json",
	)
	pkgs, err := scanSkills(home, nil)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(pkgs, func(p Package) bool { return p.Name == "workflow" })
	if i < 0 {
		t.Fatal("workflow is not listed")
	}
	// amp reads ~/.agents/skills and its page comes before claude-code's, but
	// claude-code holds the skill itself, so it comes first.
	want := []string{"claude-code", "amp", "opencode"}
	if got := pkgs[i].Agents; !slices.Equal(got, want) {
		t.Errorf("agents %q, want %q", got, want)
	}
}

func TestSkillLinksAll(t *testing.T) {
	// Agents found through a system path like /Applications vary by machine,
	// so both sides leave them out.
	machine := func(name string) bool {
		i := slices.IndexFunc(skillAgents, func(a skillAgent) bool { return a.Name == name })
		return slices.ContainsFunc(skillAgents[i].Detect, func(p string) bool { return strings.HasPrefix(p, "/") })
	}
	var installed, rest []string
	for _, a := range skillAgents {
		if machine(a.Name) {
			continue
		}
		if a.Name == "goose" {
			installed = append(installed, a.Display+", installed")
			continue
		}
		rest = append(rest, a.Display)
	}
	tests := []struct {
		id   string
		all  bool
		want []string
	}{
		{"by default only the installed agents come back", false, installed},
		{"with all set, every agent the skills CLI supports does, the installed ones first", true, append(installed, rest...)},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			clearAgentEnv(t)
			home := t.TempDir()
			build(t, home, ".agents/skills/workflow/SKILL.md", ".config/goose/")
			var got []string
			for _, l := range skillLinks(home, Package{Name: "workflow"}, tt.all) {
				switch {
				case machine(l.Agent):
				case l.Installed:
					got = append(got, l.Display+", installed")
				default:
					got = append(got, l.Display)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestLinkSkill(t *testing.T) {
	skill := []string{".agents/skills/workflow/SKILL.md", ".config/goose/", ".config/opencode/", ".codex/", ".cursor/skills/workflow/SKILL.md"}
	tests := []struct {
		id, agent string
		skill     string
		files     []string
		added     []string
		err       string
	}{
		{id: "an agent that sees the skill through ~/.agents/skills gets no link of its own", agent: "opencode", files: skill,
			err: "opencode already sees workflow through ~/.agents/skills"},
		{id: "nor does an agent with no folder of its own", agent: "codex", files: skill, err: "codex has no skills folder of its own"},
		{id: "a copied folder stays", agent: "cursor", files: skill, err: "cursor already has ~/.cursor/skills/workflow"},
		{id: "an agent with a folder of its own gets a short relative link, though home is under a symlink", agent: "goose", files: skill,
			added: []string{".config/goose/skills/", ".config/goose/skills/workflow -> ../../../.agents/skills/workflow"}},
		{id: "the link goes through the skill's entry in ~/.agents/skills, not to where that leads", agent: "goose",
			files: []string{".agents/skills/workflow -> ../../dev/workflow", "dev/workflow/SKILL.md", ".config/goose/"},
			added: []string{".config/goose/skills/", ".config/goose/skills/workflow -> ../../../.agents/skills/workflow"}},
		{id: "the link goes through ~/.agents/skills even when that folder is itself a link, as the CLI's do", agent: "goose",
			files: []string{".agents/skills -> ../dotfiles/agents/skills", "dotfiles/agents/skills/workflow/SKILL.md", ".config/goose/"},
			added: []string{".config/goose/skills/", ".config/goose/skills/workflow -> ../../../.agents/skills/workflow"}},
		{id: "a skill only in another agent's folder is linked at its real folder, not through that agent's link", agent: "goose",
			skill: ".claude/skills/mine", files: []string{"dev/mine/SKILL.md", ".claude/skills/mine -> ../../dev/mine", ".config/goose/"},
			added: []string{".config/goose/skills/", ".config/goose/skills/mine -> ../../../dev/mine"}},
		{id: "and one whose files are in that folder is linked there", agent: "goose",
			skill: ".claude/skills/mine", files: []string{".claude/skills/mine/SKILL.md", ".config/goose/"},
			added: []string{".config/goose/skills/", ".config/goose/skills/mine -> ../../../.claude/skills/mine"}},
		{id: "a link from a folder under a symlink still reaches the skill", agent: "goose",
			files: []string{".agents/skills/workflow/SKILL.md", "dotfiles/config/goose/", ".config -> dotfiles/config"},
			added: []string{"dotfiles/config/goose/skills/", "dotfiles/config/goose/skills/workflow -> ../../../../.agents/skills/workflow"}},
		{id: "OpenClaw links into ~/.clawdbot, the folder it has", agent: "openclaw", files: []string{".agents/skills/workflow/SKILL.md", ".clawdbot/"},
			added: []string{".clawdbot/skills/", ".clawdbot/skills/workflow -> ../../.agents/skills/workflow"}},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			clearAgentEnv(t)
			// Home sits under a symlink, as macOS temp folders do under /var.
			real, home := t.TempDir(), filepath.Join(t.TempDir(), "home")
			if err := os.Symlink(real, home); err != nil {
				t.Fatal(err)
			}
			build(t, home, tt.files...)
			before := tree(real)
			skill := cmp.Or(tt.skill, ".agents/skills/workflow")
			p := Package{Name: filepath.Base(skill), Path: filepath.Join(home, skill)}
			links := skillLinks(home, p, true)
			i := slices.IndexFunc(links, func(l SkillLink) bool { return l.Agent == tt.agent })
			gotErr := ""
			if err := linkSkill(home, links[i], p); err != nil {
				gotErr = strings.ReplaceAll(err.Error(), home, "~")
			}
			added := slices.DeleteFunc(tree(real), func(e string) bool { return slices.Contains(before, e) })
			if !slices.Equal(added, tt.added) || gotErr != tt.err {
				t.Errorf("added %q %q\nwant  %q %q", added, gotErr, tt.added, tt.err)
			}
		})
	}
}

func TestUnlinkSkill(t *testing.T) {
	// .claude/settings.json and .cursor/notes.txt are what each agent wrote in
	// its folder, so kho reads both as installed.
	base := []string{".agents/skills/workflow/SKILL.md", ".claude/settings.json",
		".claude/skills/workflow -> ../../.agents/skills/workflow", ".cursor/skills/workflow/SKILL.md", ".cursor/notes.txt"}
	tests := []struct {
		id, agent string
		files     []string
		since     []string
		removed   []string
		err       string
	}{
		{id: "the shared entry survives an agent whose folder is a link to ~/.agents/skills", agent: "claude-code",
			files: []string{".agents/skills/workflow -> ../../dev/workflow", "dev/workflow/SKILL.md", ".claude/settings.json",
				".claude/skills -> ../.agents/skills"},
			err: "claude-code has no skills folder of its own, so kho won't remove ~/.agents/skills/workflow"},
		{id: "a link is removed", agent: "claude-code", removed: []string{".claude/skills/workflow -> ../../.agents/skills/workflow"}},
		{id: "a link replaced by an empty folder since kho read it stays", agent: "claude-code", since: []string{".claude/skills/workflow/"},
			err: "~/.claude/skills/workflow is not a symlink, so kho won't remove it"},
		{id: "and so does one replaced by a file", agent: "claude-code", since: []string{".claude/skills/workflow"},
			err: "~/.claude/skills/workflow is not a symlink, so kho won't remove it"},
		{id: "a copied folder is never removed", agent: "cursor", err: "~/.cursor/skills/workflow is not a symlink, so kho won't remove it"},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			clearAgentEnv(t)
			home, _ := filepath.EvalSymlinks(t.TempDir())
			files := tt.files
			if files == nil {
				files = base
			}
			build(t, home, files...)
			p := Package{Name: "workflow", Path: filepath.Join(home, ".agents/skills/workflow")}
			links := skillLinks(home, p, false)
			for _, e := range tt.since {
				os.Remove(filepath.Join(home, e))
				build(t, home, e)
			}
			before := tree(home)
			i := slices.IndexFunc(links, func(l SkillLink) bool { return l.Agent == tt.agent })
			gotErr := ""
			if err := UnlinkSkill(links[i]); err != nil {
				gotErr = strings.ReplaceAll(err.Error(), home, "~")
			}
			after := tree(home)
			removed := slices.DeleteFunc(before, func(e string) bool { return slices.Contains(after, e) })
			if !slices.Equal(removed, tt.removed) || gotErr != tt.err {
				t.Errorf("removed %q %q\nwant    %q %q", removed, gotErr, tt.removed, tt.err)
			}
		})
	}
}

func TestRunIsRecorded(t *testing.T) {
	var got []string
	Record = func(command []string, _ time.Duration, err error) { got = append(got, strings.Join(command, " ")) }
	defer func() { Record = func([]string, time.Duration, error) {} }()
	run(context.Background(), "echo", "hi")
	if !reflect.DeepEqual(got, []string{"echo hi"}) {
		t.Errorf("recorded %q", got)
	}
}

// A Go tool that outgrows v1 moves to its own /vN module path, which the module
// an installed binary reports never lists, so the higher major has to be looked
// for by name.
func TestMajorModuleFindsAHigherMajor(t *testing.T) {
	tests := []struct {
		id      string
		origin  string
		version string
		serves  []string
		want    string
	}{
		{"a v2 line is found for a v1 module", "example.com/tool", "v2.15.0", []string{"example.com/tool/v2"}, "example.com/tool/v2"},
		{"a v3 line is found when v2 lacks the version", "example.com/tool", "v3.1.0", []string{"example.com/tool/v3"}, "example.com/tool/v3"},
		{"nothing above the installed major means no path", "example.com/tool", "v9.9.9", nil, ""},
		{"an origin already on v2 looks at v3 beside it", "example.com/tool/v2", "v3.0.0", []string{"example.com/tool/v3"}, "example.com/tool/v3"},
		{"an empty origin is not probed", "", "v2.0.0", []string{"example.com/tool/v2"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			serves := map[string]bool{}
			for _, s := range tt.serves {
				serves[s] = true
			}
			original := majorProbe
			majorProbe = func(_ context.Context, path, version string) bool { return serves[path] }
			defer func() { majorProbe = original }()
			if got := MajorModule(context.Background(), tt.origin, tt.version); got != tt.want {
				t.Errorf("MajorModule(%q, %q) = %q, want %q", tt.origin, tt.version, got, tt.want)
			}
		})
	}
}

// A provider this machine lacks must be skipped with a reason, never dropped:
// a silent skip reads as "nothing installed" and hides whatever it would hold.
// Each row builds its own PATH and home, so the developer's machine does not
// decide the result.
func TestDetect(t *testing.T) {
	everything := []string{"brew", "npm", "bun", "pnpm", "yarn", "composer", "pipx", "uv", "python3", "cargo", "gem", "mise"}
	tests := []struct {
		id      string
		bins    []string
		dirs    []string
		ready   []string
		skipped map[string]string
	}{
		{"a machine with nothing set up names every provider and why", nil, nil, nil, map[string]string{
			"brew": "brew not on PATH", "npm": "npm not on PATH", "bun": "bun not on PATH", "pnpm": "pnpm not on PATH", "yarn": "yarn not on PATH", "cargo": "cargo not on PATH", "gem": "gem not on PATH", "composer": "composer not on PATH", "pipx": "pipx not on PATH", "pip": "python3 not on PATH",
			"uv": "uv not on PATH", "go": "no Go binary directory", "mise": "mise not on PATH", "skills": "no ~/.agents/skills directory",
		}},
		{"a machine with some set up skips the rest", []string{"uv"}, []string{"gobin"}, []string{"uv", "go"}, map[string]string{
			"brew": "brew not on PATH", "npm": "npm not on PATH", "bun": "bun not on PATH", "pnpm": "pnpm not on PATH", "yarn": "yarn not on PATH", "cargo": "cargo not on PATH", "gem": "gem not on PATH", "composer": "composer not on PATH", "pipx": "pipx not on PATH", "pip": "python3 not on PATH",
			"mise": "mise not on PATH", "skills": "no ~/.agents/skills directory",
		}},
		{"a machine with everything set up skips nothing", everything, []string{"gobin", ".agents/skills"},
			[]string{"brew", "npm", "bun", "pnpm", "yarn", "composer", "pipx", "uv", "pip", "go", "cargo", "gem", "mise", "skills"}, map[string]string{}},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			original := hostOS
			hostOS = func() osRelease { return osRelease{} }
			t.Cleanup(func() { hostOS = original })
			bin, home := t.TempDir(), t.TempDir()
			t.Setenv("PATH", bin)
			t.Setenv("HOME", home)
			t.Setenv("GOBIN", filepath.Join(home, "gobin"))
			for _, b := range tt.bins {
				if err := os.WriteFile(filepath.Join(bin, b), nil, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for _, d := range tt.dirs {
				if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			ps, skipped := Detect()
			var ready []string
			for _, p := range ps {
				ready = append(ready, p.Name())
			}
			if !reflect.DeepEqual(ready, tt.ready) || !reflect.DeepEqual(skipped, tt.skipped) {
				t.Errorf("ready %v, skipped %v\nwant  %v, %v", ready, skipped, tt.ready, tt.skipped)
			}
		})
	}
}

func TestDetectOnlyOffersTheHostsPackageManager(t *testing.T) {
	original := hostOS
	t.Cleanup(func() { hostOS = original })
	hostOS = func() osRelease { return osRelease{ID: "fedora", VersionID: "45"} }
	bin, home := t.TempDir(), t.TempDir()
	t.Setenv("PATH", bin)
	t.Setenv("HOME", home)
	t.Setenv("GOBIN", filepath.Join(home, "gobin"))
	if err := os.WriteFile(filepath.Join(bin, "dnf"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	ready, skipped := Detect()
	var readyNames []string
	for _, p := range ready {
		readyNames = append(readyNames, p.Name())
	}
	if !slices.Contains(readyNames, "dnf") {
		t.Errorf("dnf is not ready on Fedora: %v", readyNames)
	}
	if _, ok := skipped["dnf"]; ok {
		t.Errorf("an installed dnf was skipped: %v", skipped)
	}
	if slices.Contains(readyNames, "dpkg") {
		t.Errorf("dpkg is ready on Fedora: %v", readyNames)
	}
	if _, ok := skipped["dpkg"]; ok {
		t.Errorf("dpkg is a gap on Fedora: %v", skipped)
	}
}

func TestDetectOffersDpkgOnDebian(t *testing.T) {
	original := hostOS
	t.Cleanup(func() { hostOS = original })
	hostOS = func() osRelease { return osRelease{ID: "debian", VersionID: "12"} }
	bin, home := t.TempDir(), t.TempDir()
	t.Setenv("PATH", bin)
	t.Setenv("HOME", home)
	t.Setenv("GOBIN", filepath.Join(home, "gobin"))
	if err := os.WriteFile(filepath.Join(bin, "dpkg-query"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	ready, skipped := Detect()
	var readyNames []string
	for _, p := range ready {
		readyNames = append(readyNames, p.Name())
	}
	if !slices.Contains(readyNames, "dpkg") {
		t.Errorf("dpkg is not ready on Debian: %v", readyNames)
	}
	if _, ok := skipped["dpkg"]; ok {
		t.Errorf("an installed dpkg was skipped: %v", skipped)
	}
	if slices.Contains(readyNames, "dnf") {
		t.Errorf("dnf is ready on Debian: %v", readyNames)
	}
	if _, ok := skipped["dnf"]; ok {
		t.Errorf("dnf is a gap on Debian: %v", skipped)
	}
}

func TestDetectNamesAnUnsupportedDnfAsSkipped(t *testing.T) {
	original := hostOS
	t.Cleanup(func() { hostOS = original })
	hostOS = func() osRelease { return osRelease{ID: "fedora", VersionID: "40"} }
	bin, home := t.TempDir(), t.TempDir()
	t.Setenv("PATH", bin)
	t.Setenv("HOME", home)
	t.Setenv("GOBIN", filepath.Join(home, "gobin"))
	if err := os.WriteFile(filepath.Join(bin, "dnf"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	ready, skipped := Detect()
	for _, p := range ready {
		if p.Name() == "dnf" {
			t.Errorf("dnf 4 was offered as ready: %v", ready)
		}
	}
	if skipped["dnf"] != "dnf5 is needed for dnf packages" {
		t.Errorf("skipped dnf = %q", skipped["dnf"])
	}
}
