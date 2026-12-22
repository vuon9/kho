package provider

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"os"
	"os/exec"
	"sort"
	"time"
)

type Package struct {
	Source     string   `json:"source"`
	Name       string   `json:"name"`
	Version    string   `json:"version"`
	Latest     string   `json:"latest,omitempty"`
	Outdated   bool     `json:"outdated,omitempty"`
	Pinned     bool     `json:"pinned,omitempty"`
	Dependency bool     `json:"dependency,omitempty"`
	Versions   []string `json:"versions,omitempty"`
	Origin     string   `json:"origin,omitempty"`
	Desc       string   `json:"desc,omitempty"`
	Homepage   string   `json:"homepage,omitempty"`
	Path       string   `json:"path,omitempty"`
	Agents     []string `json:"agents,omitempty"`
	Note       string   `json:"note,omitempty"`
	Repo       string   `json:"repo,omitempty"`
	Entry      string   `json:"entry,omitempty"`
	// Requested is the version a mise config file asks for, such as "22".
	Requested string `json:"requested,omitempty"`
	Deps      []Dep  `json:"deps,omitempty"`
	// Set only for project packages, which kho never changes.
	Lockfile string `json:"lockfile,omitempty"`
	Dev      bool   `json:"dev,omitempty"`
	// Group is the dependency group PDM needs named to change a package in it.
	Group string `json:"group,omitempty"`
	// Via starts with the direct package.
	Via []string `json:"via,omitempty"`
	// Binaries are the installed binary packages that come from this source
	// package. Only system providers group packages this way.
	Binaries []string `json:"binaries,omitempty"`
	// OSVEcosystem is the release-scoped OSV ecosystem for a system package,
	// as in Debian:12. Other sources use Ecosystem's switch.
	OSVEcosystem string `json:"-"`
	// Lifecycle is the release line endoflife.date gave for this package.
	// A nil value means no line was found, never that the line is supported.
	Lifecycle *Lifecycle `json:"lifecycle,omitempty"`
}

type Lifecycle struct {
	EOL       time.Time `json:"eol,omitzero"`
	Ended     bool      `json:"ended,omitempty"`
	Supported string    `json:"supported,omitempty"`
}

type Dep struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Direct  bool   `json:"direct,omitempty"`
}

type Release struct {
	Version string    `json:"version"`
	Date    time.Time `json:"date,omitzero"`
	Notes   string    `json:"notes,omitempty"`
	URL     string    `json:"url,omitempty"`
}

// List must be fast and local; Latest may hit the network and returns the
// packages with Latest and Outdated set. Deps and Versions load one package's
// details on demand, newest version first.
type Provider interface {
	Name() string
	// Missing is what this machine lacks for the provider, such as "uv not on
	// PATH", or "" when it is set up.
	Missing() string
	List(ctx context.Context) ([]Package, error)
	Latest(ctx context.Context, pkgs []Package) ([]Package, error)
	Deps(ctx context.Context, p Package) ([]Dep, error)
	Versions(ctx context.Context, p Package) ([]Release, error)
}

func ProviderOf(p Package) string {
	if p.Source == "cask" {
		return "brew"
	}
	return p.Source
}

func All() []Provider {
	return []Provider{Brew{}, Npm{}, Bun{}, Pnpm{}, Yarn{}, Composer{}, Pipx{}, Uv{}, Pip{}, GoBin{}, Cargo{}, Gem{}, Mise{}, Skills{}, Dpkg{}, Dnf{}}
}

// A provider that is left out of a scan reads as "nothing installed", which hides the packages it would have
// found, so callers report skipped instead of dropping it.
func Detect() (ready []Provider, skipped map[string]string) {
	skipped = map[string]string{}
	for _, p := range All() {
		if a, ok := p.(interface{ Applies() bool }); ok && !a.Applies() {
			continue
		}
		if why := p.Missing(); why != "" {
			skipped[p.Name()] = why
		} else {
			ready = append(ready, p)
		}
	}
	return ready, skipped
}

func onPath(bin string) bool {
	_, err := exec.LookPath(bin)
	return err == nil
}

func notOnPath(bin string) string {
	if onPath(bin) {
		return ""
	}
	return bin + " not on PATH"
}

var Record = func(command []string, took time.Duration, err error) {}

// run returns stdout even when the command exits non-zero, because
// `npm outdated` exits 1 whenever it finds something.
func run(ctx context.Context, name string, args ...string) (out []byte, err error) {
	return runEnv(ctx, nil, name, args...)
}

// runEnv is run with extra environment variables, such as a C locale so a
// tool's machine-readable output does not depend on the user's language.
func runEnv(ctx context.Context, env []string, name string, args ...string) (out []byte, err error) {
	return runIn(ctx, "", env, name, args...)
}

// Some tools run code the current folder names: rustup a toolchain from
// rust-toolchain.toml, Yarn a script from .yarnrc, pnpm a .pnpmfile.cjs. kho
// may be opened on a folder nobody has vetted, so those tools start at home.
func startDir() string {
	return cmp.Or(homeDir(), "/")
}

func runHome(ctx context.Context, name string, args ...string) ([]byte, error) {
	home := startDir()
	return runIn(ctx, home, []string{"PWD=" + home}, name, args...)
}

func homeCommand(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.Dir = startDir()
	return cmd
}

func runIn(ctx context.Context, dir string, env []string, name string, args ...string) (out []byte, err error) {
	start := time.Now()
	defer func() { Record(append([]string{name}, args...), time.Since(start), err) }()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), env...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && stdout.Len() > 0 {
		return stdout.Bytes(), nil
	}
	if err != nil && stderr.Len() > 0 {
		return nil, errors.New(string(bytes.TrimSpace(stderr.Bytes())))
	}
	return stdout.Bytes(), err
}

func markOutdated(p *Package) {
	p.Outdated = p.Latest != "" && p.Latest != p.Version
}

func sortByName(pkgs []Package) {
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].Name < pkgs[j].Name })
}
