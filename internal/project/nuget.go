package project

import (
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/vuon9/kho/internal/provider"
)

type nugetPkg struct {
	Type         string
	Resolved     string
	Dependencies map[string]string
}

// Each target framework has its own graph and can resolve a package to its own
// version. packages.lock.json doesn't mark development packages.
func readNuget(dir, name string) ([]provider.Package, error) {
	var lock struct {
		Dependencies map[string]map[string]nugetPkg
	}
	if err := readJSON(filepath.Join(dir, name), &lock); err != nil {
		return nil, err
	}
	var out []provider.Package
	for _, framework := range slices.Sorted(maps.Keys(lock.Dependencies)) {
		pkgs := lock.Dependencies[framework]
		// NuGet ids ignore case, and a dependency can be spelled its own way.
		byID := map[string]string{}
		for n := range pkgs {
			byID[strings.ToLower(n)] = n
		}
		var roots []string
		for _, n := range slices.Sorted(maps.Keys(pkgs)) {
			if t := pkgs[n].Type; t == "Direct" || t == "Project" {
				roots = append(roots, n)
			}
		}
		children := func(n string) []string {
			var deps []string
			for _, d := range slices.Sorted(maps.Keys(pkgs[n].Dependencies)) {
				if id, ok := byID[strings.ToLower(d)]; ok {
					deps = append(deps, id)
				}
			}
			return deps
		}
		via, _ := trace(roots, nil, children, func(n string) string { return n })
		for n, p := range pkgs {
			if p.Type == "Project" || p.Resolved == "" {
				continue
			}
			pkg := provider.Package{Name: n, Version: p.Resolved, Dependency: p.Type != "Direct"}
			if pkg.Dependency {
				pkg.Via = via[n]
			}
			out = append(out, pkg)
		}
	}
	return out, nil
}

var packageReference = regexp.MustCompile(`<PackageReference\s`)

// NuGet writes packages.lock.json only when a project asks for it.
func nugetProject(dir string, files map[string]bool) string {
	for _, f := range slices.Sorted(maps.Keys(files)) {
		switch filepath.Ext(f) {
		case ".csproj", ".fsproj", ".vbproj":
			if data, err := readFile(filepath.Join(dir, f)); clean(f) == f && err == nil && packageReference.Match(data) {
				return f
			}
		}
	}
	return ""
}
