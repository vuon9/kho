package project

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/vuon9/kho/internal/provider"
)

type pipfilePkg struct {
	Version  string
	Git      string
	Path     string
	File     string
	Editable bool
}

// Pipfile.lock doesn't say what pulls a package in, so one the Pipfile doesn't
// name is a dependency with no chain.
func readPipfileLock(dir, name string) ([]provider.Package, error) {
	var lock struct{ Default, Develop map[string]pipfilePkg }
	if err := readJSON(filepath.Join(dir, name), &lock); err != nil {
		return nil, err
	}
	var pipfile struct {
		Packages    map[string]any
		DevPackages map[string]any `toml:"dev-packages"`
	}
	_, err := decodeTOML(filepath.Join(dir, "Pipfile"), &pipfile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("Pipfile: %w", err)
	}
	noManifest := err != nil
	var pkgs []provider.Package
	read := func(locked map[string]pipfilePkg, asked map[string]any, dev bool) {
		direct := map[string]bool{}
		for n := range asked {
			direct[provider.NormalizePyPI(n)] = true
		}
		for n, p := range locked {
			version, pinned := strings.CutPrefix(p.Version, "==")
			if !pinned || p.Git != "" || p.Path != "" || p.File != "" || p.Editable {
				continue
			}
			pkgs = append(pkgs, provider.Package{Name: n, Version: strings.TrimPrefix(version, "="), Dev: dev,
				Dependency: !noManifest && !direct[provider.NormalizePyPI(n)]})
		}
	}
	read(lock.Default, pipfile.Packages, false)
	read(lock.Develop, pipfile.DevPackages, true)
	return pkgs, nil
}

type pdmPkg struct {
	Name         string
	Version      string
	Groups       []string
	Extras       []string
	Dependencies []string
	Git          string
	Path         string
	URL          string
}

// A package asked for with extras is locked a second time under the same name,
// with the extras' dependencies.
func readPdm(dir, name string) ([]provider.Package, error) {
	var lock struct{ Package []pdmPkg }
	if _, err := decodeTOML(filepath.Join(dir, name), &lock); err != nil {
		return nil, err
	}
	manifest, err := readPyproject(dir)
	if err != nil {
		return nil, err
	}
	var prodNames, devNames, devGroups map[string]bool
	if manifest != nil {
		prodNames, devNames = manifest.names()
		devGroups = manifest.devGroups()
	}
	pkgs := lock.Package
	byName := map[string][]int{}
	for i, p := range pkgs {
		n := provider.NormalizePyPI(p.Name)
		byName[n] = append(byName[n], i)
	}
	// Without a pyproject, only the default group is known to ship.
	isDev := func(p pdmPkg) bool {
		return !slices.ContainsFunc(p.Groups, func(g string) bool {
			return g == "default" || manifest != nil && !devGroups[g]
		})
	}
	direct := map[int]bool{}
	var prod, dev []int
	for i, p := range pkgs {
		n := provider.NormalizePyPI(p.Name)
		if manifest != nil && !prodNames[n] && !devNames[n] {
			continue
		}
		direct[i] = true
		if len(p.Groups) > 0 && isDev(p) || len(p.Groups) == 0 && devNames[n] && !prodNames[n] {
			dev = append(dev, i)
		} else {
			prod = append(prod, i)
		}
	}
	children := func(i int) []int {
		var out []int
		for _, d := range pkgs[i].Dependencies {
			if n := provider.NormalizePyPI(requirementName(d)); n != provider.NormalizePyPI(pkgs[i].Name) {
				out = append(out, byName[n]...)
			}
		}
		return out
	}
	via, devOnly := trace(prod, dev, children, func(i int) string { return pkgs[i].Name })
	var out []provider.Package
	for i, p := range pkgs {
		if p.Git != "" || p.Path != "" || p.URL != "" {
			continue
		}
		pkg := provider.Package{Name: p.Name, Version: p.Version, Dependency: !direct[i], Dev: devOnly(i)}
		if len(p.Groups) > 0 {
			pkg.Dev = isDev(p)
		}
		if pkg.Dependency {
			pkg.Via = via[i]
		} else if manifest != nil {
			pkg.Group = manifest.groupOf(p.Name)
		}
		out = append(out, pkg)
	}
	return out, nil
}

// The default group has no name to give.
func (p *pyproject) groupOf(name string) string {
	name = provider.NormalizePyPI(name)
	names := func(deps []string) bool {
		return slices.ContainsFunc(deps, func(s string) bool { return provider.NormalizePyPI(requirementName(s)) == name })
	}
	if names(p.Project.Dependencies) {
		return ""
	}
	groups := maps.Clone(p.Project.OptionalDependencies)
	if groups == nil {
		groups = map[string][]string{}
	}
	for g, deps := range p.DependencyGroups {
		for _, d := range deps {
			if s, ok := d.(string); ok {
				groups[g] = append(groups[g], s)
			}
		}
	}
	if p.Tool.PDM != nil {
		for g, deps := range p.Tool.PDM.DevDependencies {
			groups[g] = append(groups[g], deps...)
		}
	}
	for _, g := range slices.Sorted(maps.Keys(groups)) {
		if names(groups[g]) {
			return clean(g)
		}
	}
	return ""
}
