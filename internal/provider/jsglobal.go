package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type (
	Bun  struct{ npmRegistryTool }
	Pnpm struct{ npmRegistryTool }
	Yarn struct{ npmRegistryTool }
)

func (Bun) Name() string     { return "bun" }
func (Pnpm) Name() string    { return "pnpm" }
func (Yarn) Name() string    { return "yarn" }
func (Bun) Missing() string  { return notOnPath("bun") }
func (Pnpm) Missing() string { return notOnPath("pnpm") }
func (Yarn) Missing() string { return notOnPath("yarn") }

// npmRegistryTool is what bun, pnpm and yarn share: they all install from npm's registry.
type npmRegistryTool struct{}

func (npmRegistryTool) Latest(ctx context.Context, pkgs []Package) ([]Package, error) {
	return fillLatest(ctx, pkgs, RegistryLatest), nil
}

func (npmRegistryTool) Deps(_ context.Context, p Package) ([]Dep, error) { return p.Deps, nil }

func (npmRegistryTool) Versions(ctx context.Context, p Package) ([]Release, error) {
	return RegistryVersions(ctx, p)
}

func (Bun) Find(ctx context.Context, source, name string) (Package, error) {
	return npmFindFor(ctx, "bun", source, name)
}

func (Pnpm) Find(ctx context.Context, source, name string) (Package, error) {
	return npmFindFor(ctx, "pnpm", source, name)
}

func (Yarn) Find(ctx context.Context, source, name string) (Package, error) {
	return npmFindFor(ctx, "yarn", source, name)
}

func npmFindFor(ctx context.Context, tool, source, name string) (Package, error) {
	if source != "" && source != tool {
		return Package{}, fmt.Errorf("%s doesn't serve the %s source", tool, source)
	}
	p, err := Npm{}.Find(ctx, "npm", name)
	p.Source = tool
	return p, err
}

// bun prints its list as a tree under "<folder> node_modules (3 installed)".
func (Bun) List(ctx context.Context) ([]Package, error) {
	out, err := runHome(ctx, "bun", "pm", "ls", "-g")
	if err != nil {
		return nil, err
	}
	dir, ok := bunGlobalDir(string(out))
	if !ok {
		return nil, errors.New("bun pm ls -g named no global folder")
	}
	return globalFolder("bun", dir)
}

func bunGlobalDir(out string) (string, bool) {
	for line := range strings.Lines(out) {
		if dir, _, ok := strings.Cut(line, " node_modules"); ok && filepath.IsAbs(dir) {
			return dir, true
		}
	}
	return "", false
}

// Not `yarn global list`, which leaves out packages that have no executable.
func (Yarn) List(ctx context.Context) ([]Package, error) {
	out, err := runHome(ctx, "yarn", "global", "dir")
	if err != nil {
		return nil, err
	}
	// Yarn 2 and later have no global packages, and print a usage error here.
	dir := strings.TrimSpace(string(out))
	if !filepath.IsAbs(dir) {
		return nil, nil
	}
	return globalFolder("yarn", dir)
}

// No --depth: pnpm 11 refuses it together with -g.
func (Pnpm) List(ctx context.Context) ([]Package, error) {
	out, err := runHome(ctx, "pnpm", "ls", "-g", "--json")
	if err != nil {
		return nil, err
	}
	return parsePnpmGlobals(out)
}

// pnpm 11 gives each global package a folder of its own, whose package.json
// says where it came from. Before that, one folder holds them all.
func parsePnpmGlobals(data []byte) ([]Package, error) {
	var ls []struct {
		Path         string `json:"path"`
		Dependencies map[string]struct {
			Path string `json:"path"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &ls); err != nil {
		return nil, fmt.Errorf("pnpm ls: %w", err)
	}
	var pkgs []Package
	for _, l := range ls {
		if len(l.Dependencies) == 0 {
			continue
		}
		shared, err := readNodeManifest(l.Path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		for name, d := range l.Dependencies {
			spec, ok := shared.Dependencies[name]
			if !ok {
				own, err := readNodeManifest(strings.TrimSuffix(d.Path, filepath.Join("/node_modules", name)))
				if err != nil {
					return nil, err
				}
				spec = own.Dependencies[name]
			}
			p, err := globalPackage("pnpm", name, spec, d.Path)
			if err != nil {
				return nil, err
			}
			pkgs = append(pkgs, p)
		}
	}
	sortByName(pkgs)
	return pkgs, nil
}

type nodeManifest struct {
	Version      string            `json:"version"`
	Dependencies map[string]string `json:"dependencies"`
}

func readNodeManifest(dir string) (nodeManifest, error) {
	var m nodeManifest
	file := filepath.Join(dir, "package.json")
	data, err := os.ReadFile(file)
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return m, fmt.Errorf("%s: %w", file, err)
	}
	return m, nil
}

func globalFolder(source, dir string) ([]Package, error) {
	m, err := readNodeManifest(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var pkgs []Package
	for name, spec := range m.Dependencies {
		p, err := globalPackage(source, name, spec, filepath.Join(dir, "node_modules", name))
		if err != nil {
			return nil, err
		}
		pkgs = append(pkgs, p)
	}
	sortByName(pkgs)
	return pkgs, nil
}

func globalPackage(source, name, spec, dir string) (Package, error) {
	m, err := readNodeManifest(dir)
	if err != nil {
		return Package{}, err
	}
	p := Package{Source: source, Name: name, Version: m.Version, Origin: npmOrigin}
	// Only a git, folder, URL or alias spec has one of these; a version, a
	// range and a tag never do.
	if strings.ContainsAny(spec, ":/") {
		p.Origin = spec
	}
	for _, dep := range slices.Sorted(maps.Keys(m.Dependencies)) {
		if d, ok := resolveNode(dir, dep); ok {
			p.Deps = append(p.Deps, Dep{Name: dep, Version: d.Version, Direct: true})
		}
	}
	return p, nil
}

// resolveNode looks where Node would: node_modules in the package's real
// folder, then in each folder above it.
func resolveNode(from, name string) (nodeManifest, bool) {
	dir, err := filepath.EvalSymlinks(from)
	if err != nil {
		return nodeManifest{}, false
	}
	for {
		if m, err := readNodeManifest(filepath.Join(dir, "node_modules", name)); err == nil {
			return m, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nodeManifest{}, false
		}
		dir = parent
	}
}
