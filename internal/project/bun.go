package project

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/vuon9/kho/internal/provider"
)

type bunWorkspace struct {
	Name                 string            `json:"name"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
}

type bunPackageInfo struct {
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
}

type bunLockfile struct {
	LockfileVersion int                          `json:"lockfileVersion"`
	Workspaces      map[string]bunWorkspace      `json:"workspaces"`
	Packages        map[string][]json.RawMessage `json:"packages"`
}

type bunRow struct {
	key     string
	name    string
	version string
	deps    map[string]string
}

type bunDirect struct {
	path  string
	alias string
}

func readBun(dir, name string) ([]provider.Package, error) {
	data, err := readFile(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	var lock bunLockfile
	if err := json.Unmarshal(cleanJSONC(data), &lock); err != nil {
		return nil, err
	}
	if lock.LockfileVersion != 1 && lock.LockfileVersion != 2 {
		return nil, fmt.Errorf("bun lockfileVersion %d is not read", lock.LockfileVersion)
	}

	pkgs := map[string]*bunRow{}
	byName := map[string][]string{}
	for _, key := range slices.Sorted(maps.Keys(lock.Packages)) {
		arr := lock.Packages[key]
		if len(arr) == 0 {
			continue
		}
		var resolution string
		if json.Unmarshal(arr[0], &resolution) != nil {
			continue
		}
		if len(arr) > 1 {
			var kind string
			if json.Unmarshal(arr[1], &kind) == nil && (kind == "workspace" || kind == "link" || kind == "symlink") {
				continue
			}
		}
		if strings.Contains(resolution, "@workspace:") {
			continue
		}
		pkgName, pkgVersion, ok := splitNameVersion(resolution)
		if !ok || isLocalRef(resolution) || isLocalRef(pkgVersion) || strings.Contains(pkgVersion, ":") {
			continue
		}
		row := &bunRow{key: key, name: pkgName, version: pkgVersion, deps: map[string]string{}}
		if len(arr) > 2 {
			var info bunPackageInfo
			if json.Unmarshal(arr[2], &info) == nil {
				for n, spec := range info.Dependencies {
					row.deps[n] = spec
				}
				for n, spec := range info.OptionalDependencies {
					row.deps[n] = spec
				}
				for n, spec := range info.DevDependencies {
					row.deps[n] = spec
				}
			}
		}
		pkgs[key] = row
		byName[pkgName] = append(byName[pkgName], key)
	}

	children := map[string][]string{}
	for key, row := range pkgs {
		seen := map[string]bool{}
		var out []string
		for _, depName := range slices.Sorted(maps.Keys(row.deps)) {
			child := resolveBunPackage(pkgs, byName, key, depName, row.deps[depName])
			if child == "" || seen[child] {
				continue
			}
			seen[child] = true
			out = append(out, child)
		}
		children[key] = out
	}

	direct := map[string]bunDirect{}
	var prod, dev []string
	for _, wsKey := range slices.Sorted(maps.Keys(lock.Workspaces)) {
		ws := lock.Workspaces[wsKey]
		memberPath := normalizeMemberPath(wsKey)
		add := func(depName, spec string, isDev bool) {
			key := resolveBunPackage(pkgs, byName, memberPath, depName, spec)
			if key == "" {
				return
			}
			if _, seen := direct[key]; !seen {
				alias := ""
				if depName != pkgs[key].name {
					alias = depName
				}
				direct[key] = bunDirect{path: memberPath, alias: alias}
			}
			if isDev {
				dev = append(dev, key)
			} else {
				prod = append(prod, key)
			}
		}
		for _, depName := range slices.Sorted(maps.Keys(ws.Dependencies)) {
			add(depName, ws.Dependencies[depName], false)
		}
		for _, depName := range slices.Sorted(maps.Keys(ws.OptionalDependencies)) {
			add(depName, ws.OptionalDependencies[depName], false)
		}
		for _, depName := range slices.Sorted(maps.Keys(ws.DevDependencies)) {
			add(depName, ws.DevDependencies[depName], true)
		}
	}
	if len(lock.Workspaces) == 0 {
		for _, key := range slices.Sorted(maps.Keys(pkgs)) {
			direct[key] = bunDirect{}
			prod = append(prod, key)
		}
	}

	childrenOf := func(key string) []string { return children[key] }
	nameOf := func(key string) string {
		if row := pkgs[key]; row != nil {
			return row.name
		}
		return key
	}
	via, devOnly := trace(prod, dev, childrenOf, nameOf)

	var out []provider.Package
	for key, row := range pkgs {
		decl, isDirect := direct[key]
		p := provider.Package{Name: row.name, Version: row.version, Dependency: !isDirect, Dev: devOnly(key)}
		if isDirect {
			p.Path = decl.path
			p.Entry = decl.alias
		} else {
			p.Via = via[key]
		}
		out = append(out, p)
	}
	return out, nil
}

func resolveBunPackage(pkgs map[string]*bunRow, byName map[string][]string, current, depName, spec string) string {
	if current != "" {
		if row := pkgs[current+"/"+depName]; row != nil {
			return row.key
		}
	}
	if row := pkgs[depName]; row != nil {
		return row.key
	}
	candidates := byName[depName]
	if len(candidates) == 0 {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(spec), "npm:"); ok {
			target := rest
			if n, _, ok := splitNameVersion(rest); ok {
				target = n
			} else if at := strings.LastIndexByte(rest, '@'); at > 0 {
				target = rest[:at]
			}
			if row := pkgs[target]; row != nil {
				return row.key
			}
			candidates = byName[target]
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	if len(candidates) == 1 {
		return candidates[0]
	}
	exact := strings.TrimSpace(spec)
	for _, key := range candidates {
		if pkgs[key].version == exact {
			return key
		}
	}
	slices.SortFunc(candidates, func(a, b string) int {
		if c := cmp.Compare(len(a), len(b)); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	return candidates[0]
}

func cleanJSONC(data []byte) []byte {
	out := make([]byte, 0, len(data))
	inString := false
	escaped := false
	for i := 0; i < len(data); {
		c := data[i]
		if inString {
			out = append(out, c)
			i++
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			escaped = false
			out = append(out, c)
			i++
			continue
		}
		if c == '/' && i+1 < len(data) && data[i+1] == '/' {
			i += 2
			for i < len(data) && data[i] != '\n' {
				i++
			}
			if i < len(data) {
				out = append(out, '\n')
				i++
			}
			continue
		}
		if c == '/' && i+1 < len(data) && data[i+1] == '*' {
			i += 2
			for i+1 < len(data) && !(data[i] == '*' && data[i+1] == '/') {
				i++
			}
			if i+1 < len(data) {
				i += 2
			} else {
				i = len(data)
			}
			out = append(out, ' ')
			continue
		}
		out = append(out, c)
		i++
	}

	cleaned := make([]byte, 0, len(out))
	inString = false
	escaped = false
	for i := 0; i < len(out); i++ {
		c := out[i]
		if inString {
			cleaned = append(cleaned, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			escaped = false
			cleaned = append(cleaned, c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(out) && (out[j] == ' ' || out[j] == '\t' || out[j] == '\r' || out[j] == '\n') {
				j++
			}
			if j < len(out) && (out[j] == '}' || out[j] == ']') {
				continue
			}
		}
		cleaned = append(cleaned, c)
	}
	return cleaned
}
