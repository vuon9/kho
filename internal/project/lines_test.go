package project

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every package read from the fixtures must be found again on a line that shows its version.
func TestLinesFindsEveryPackage(t *testing.T) {
	tests := []struct{ path, manager string }{
		{"npm/package-lock.json", "npm"},
		{"npm-v1/package-lock.json", "npm"},
		{"npm-workspace/package-lock.json", "npm"},
		{"pnpm-lock/pnpm-lock.yaml", "npm"},
		{"pnpm-v6/pnpm-lock.yaml", "npm"},
		{"pnpm-workspace/pnpm-lock.yaml", "npm"},
		{"yarn-v1/yarn.lock", "npm"},
		{"yarn-berry/yarn.lock", "npm"},
		{"yarn-workspace/yarn.lock", "npm"},
		{"bun-lock/bun.lock", "npm"},
		{"bun-lock-v1/bun.lock", "npm"},
		{"composer/composer.lock", "composer"},
		{"go/go.mod", "go"},
		{"uv/uv.lock", "uv"},
		{"poetry/poetry.lock", "poetry"},
		{"cargo/Cargo.lock", "cargo"},
		{"gem/Gemfile.lock", "gem"},
		{"pip/requirements.txt", "pip"},
		{"pip-folder/requirements/base.txt", "pip"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", tt.path))
			if err != nil {
				t.Fatal(err)
			}
			text := strings.Split(string(data), "\n")
			lines := Lines("testdata", tt.path)
			lf := readLockfile("testdata", tt.path, tt.manager)
			if len(lf.Packages) == 0 {
				t.Fatalf("no packages: %s", lf.Err)
			}
			for _, p := range lf.Packages {
				n := lines[p.Name+"@"+p.Version]
				if n == 0 || !strings.Contains(text[n-1], p.Version) {
					t.Errorf("%s@%s is on line %d", p.Name, p.Version, n)
				}
			}
		})
	}
}

func TestLines(t *testing.T) {
	tests := []struct {
		id, path, pkg string
		want          int
	}{
		{"npm points at the version, the line an upgrade changes", "npm/package-lock.json", "@acme/strutil@0.9.0", 23},
		{"a replaced module is on its replace line", "go/go.mod", "example.com/patched@v1.0.2", 19},
		{"a file that is not there has no lines", "npm/missing.json", "@acme/strutil@0.9.0", 0},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			if got := Lines("testdata", tt.path)[tt.pkg]; got != tt.want {
				t.Errorf("line %d, want %d", got, tt.want)
			}
		})
	}
}

func TestRepoDir(t *testing.T) {
	top := t.TempDir()
	t.Setenv("HOME", filepath.Dir(top))
	if err := os.MkdirAll(filepath.Join(top, "apps", "web"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := RepoDir(filepath.Join(top, "apps", "web")); got != "" {
		t.Errorf("outside a repository: %q", got)
	}
	if err := os.Mkdir(filepath.Join(top, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := RepoDir(filepath.Join(top, "apps", "web")); got != "apps/web" {
		t.Errorf("in a subfolder: %q", got)
	}
	if got := RepoDir(top); got != "" {
		t.Errorf("at the top: %q", got)
	}
}
