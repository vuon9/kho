package project

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/vuon9/kho/internal/provider"
	"go.yaml.in/yaml/v3"
)

type pnpmDep struct {
	Specifier string `yaml:"specifier"`
	Version   string `yaml:"version"`
}

func (d *pnpmDep) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		if node.Tag != "!!null" {
			d.Version = node.Value
		}
		return nil
	}
	type plain pnpmDep
	var p plain
	if err := node.Decode(&p); err != nil {
		return err
	}
	*d = pnpmDep(p)
	return nil
}

type pnpmImporter struct {
	Dependencies         map[string]pnpmDep `yaml:"dependencies"`
	DevDependencies      map[string]pnpmDep `yaml:"devDependencies"`
	OptionalDependencies map[string]pnpmDep `yaml:"optionalDependencies"`
}

type pnpmPackage struct {
	Dev                  *bool             `yaml:"dev"`
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
}

type pnpmLock struct {
	LockfileVersion      string                  `yaml:"lockfileVersion"`
	Importers            map[string]pnpmImporter `yaml:"importers"`
	Dependencies         map[string]pnpmDep      `yaml:"dependencies"`
	DevDependencies      map[string]pnpmDep      `yaml:"devDependencies"`
	OptionalDependencies map[string]pnpmDep      `yaml:"optionalDependencies"`
	Packages             map[string]pnpmPackage  `yaml:"packages"`
	Snapshots            map[string]pnpmPackage  `yaml:"snapshots"`
}

type pnpmNode struct {
	name        string
	version     string
	rawDeps     map[string]string
	children    []string
	explicitDev *bool
}

type pnpmDirect struct {
	path  string
	alias string
}

func readPnpm(dir, name string) ([]provider.Package, error) {
	data, err := readFile(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	var lock pnpmLock
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return nil, err
	}
	version := strings.TrimSpace(lock.LockfileVersion)
	if version == "" {
		return nil, fmt.Errorf("pnpm lockfile has no lockfileVersion")
	}
	switch version {
	case "9", "9.0", "6", "6.0", "6.1", "5.4":
	default:
		return nil, fmt.Errorf("pnpm lockfileVersion %s is not read", pnpmVersionLabel(version))
	}

	nodes := map[string]*pnpmNode{}
	addNode := func(raw string, p pnpmPackage) {
		pkgName, pkgVersion, ok := pnpmPackageKey(raw)
		if !ok {
			return
		}
		key := pkgName + "@" + pkgVersion
		n := nodes[key]
		if n == nil {
			n = &pnpmNode{name: pkgName, version: pkgVersion, rawDeps: map[string]string{}}
			nodes[key] = n
		}
		if p.Dev != nil {
			n.explicitDev = p.Dev
		}
		for depName, depVersion := range p.Dependencies {
			n.rawDeps[depName] = depVersion
		}
		for depName, depVersion := range p.OptionalDependencies {
			n.rawDeps[depName] = depVersion
		}
	}
	for raw, p := range lock.Packages {
		addNode(raw, p)
	}
	for raw, p := range lock.Snapshots {
		addNode(raw, p)
	}
	for _, n := range nodes {
		seen := map[string]bool{}
		var children []string
		for _, depName := range slices.Sorted(maps.Keys(n.rawDeps)) {
			_, _, key, ok := pnpmRef(depName, "", n.rawDeps[depName])
			if !ok || nodes[key] == nil || seen[key] {
				continue
			}
			seen[key] = true
			children = append(children, key)
		}
		n.children = children
	}

	importers := map[string]pnpmImporter{}
	maps.Copy(importers, lock.Importers)
	if len(lock.Dependencies)+len(lock.DevDependencies)+len(lock.OptionalDependencies) > 0 {
		root := importers["."]
		root.Dependencies = mergePnpmDeps(root.Dependencies, lock.Dependencies)
		root.DevDependencies = mergePnpmDeps(root.DevDependencies, lock.DevDependencies)
		root.OptionalDependencies = mergePnpmDeps(root.OptionalDependencies, lock.OptionalDependencies)
		importers["."] = root
	}

	direct := map[string]pnpmDirect{}
	var prod, dev []string
	for _, importerKey := range slices.Sorted(maps.Keys(importers)) {
		imp := importers[importerKey]
		memberPath := normalizeMemberPath(importerKey)
		add := func(depName string, dep pnpmDep, devRoot bool) {
			targetName, _, key, ok := pnpmRef(depName, dep.Specifier, dep.Version)
			if !ok || nodes[key] == nil {
				return
			}
			if _, seen := direct[key]; !seen {
				alias := ""
				if depName != targetName && depName != nodes[key].name {
					alias = depName
				}
				direct[key] = pnpmDirect{path: memberPath, alias: alias}
			}
			if devRoot {
				dev = append(dev, key)
			} else {
				prod = append(prod, key)
			}
		}
		for _, depName := range slices.Sorted(maps.Keys(imp.Dependencies)) {
			add(depName, imp.Dependencies[depName], false)
		}
		for _, depName := range slices.Sorted(maps.Keys(imp.OptionalDependencies)) {
			add(depName, imp.OptionalDependencies[depName], false)
		}
		for _, depName := range slices.Sorted(maps.Keys(imp.DevDependencies)) {
			add(depName, imp.DevDependencies[depName], true)
		}
	}
	childrenOf := func(key string) []string {
		if n := nodes[key]; n != nil {
			return n.children
		}
		return nil
	}
	nameOf := func(key string) string {
		if n := nodes[key]; n != nil {
			return n.name
		}
		return key
	}
	via, devOnly := trace(prod, dev, childrenOf, nameOf)

	var pkgs []provider.Package
	for key, n := range nodes {
		decl, isDirect := direct[key]
		isDev := devOnly(key)
		if n.explicitDev != nil {
			isDev = *n.explicitDev
		}
		p := provider.Package{Name: n.name, Version: n.version, Dependency: !isDirect, Dev: isDev}
		if isDirect {
			p.Path = decl.path
			p.Entry = decl.alias
		} else {
			p.Via = via[key]
		}
		pkgs = append(pkgs, p)
	}
	return pkgs, nil
}

func mergePnpmDeps(a, b map[string]pnpmDep) map[string]pnpmDep {
	out := maps.Clone(a)
	if out == nil {
		out = map[string]pnpmDep{}
	}
	maps.Copy(out, b)
	return out
}

func pnpmVersionLabel(v string) string {
	if base, ok := strings.CutSuffix(v, ".0"); ok {
		if _, err := strconv.Atoi(base); err == nil {
			return base
		}
	}
	return v
}

func pnpmPackageKey(raw string) (string, string, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "/")
	if i := strings.IndexByte(s, '('); i >= 0 {
		s = s[:i]
	}
	if s == "" || isLocalRef(s) {
		return "", "", false
	}
	at := strings.LastIndexByte(s, '@')
	slash := strings.LastIndexByte(s, '/')
	sep := at
	if slash > sep {
		sep = slash
	}
	if sep <= 0 || sep == len(s)-1 {
		return "", "", false
	}
	name, version := s[:sep], s[sep+1:]
	if name == "" || version == "" || strings.Contains(version, "/") || isLocalRef(name) || isLocalRef(version) {
		return "", "", false
	}
	return name, version, true
}

func pnpmAliasTarget(specifier string) string {
	rest, ok := strings.CutPrefix(strings.TrimSpace(specifier), "npm:")
	if !ok {
		return ""
	}
	if n, _, ok := pnpmPackageKey(rest); ok {
		return n
	}
	if rest != "" && !strings.ContainsAny(rest, "@ /") {
		return rest
	}
	return ""
}

func pnpmRef(depName, specifier, raw string) (string, string, string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || isLocalRef(s) {
		return "", "", "", false
	}
	if rest, ok := strings.CutPrefix(s, "npm:"); ok {
		s = rest
		if s == "" || isLocalRef(s) {
			return "", "", "", false
		}
	}
	if i := strings.IndexByte(s, '('); i >= 0 {
		s = s[:i]
	}
	if s == "" || isLocalRef(s) {
		return "", "", "", false
	}
	if strings.HasPrefix(s, "/") || strings.Contains(s, "@") {
		if n, v, ok := pnpmPackageKey(s); ok {
			return n, v, n + "@" + v, true
		}
	}
	if strings.Contains(s, "/") || isLocalRef(s) {
		return "", "", "", false
	}
	n := depName
	if target := pnpmAliasTarget(specifier); target != "" {
		n = target
	}
	if n == "" || s == "" {
		return "", "", "", false
	}
	return n, s, n + "@" + s, true
}
