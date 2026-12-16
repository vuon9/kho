package project

import (
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/vuon9/kho/internal/provider"
	"go.yaml.in/yaml/v3"
)

type yarnClassicSelector struct {
	key        string
	name       string
	constraint string
}

type yarnClassicEntry struct {
	selectors []yarnClassicSelector
	version   string
	local     bool
	deps      map[string]string
}

type yarnClassicRow struct {
	name    string
	version string
	deps    map[string]string
}

type yarnDirect struct {
	path  string
	alias string
}

type berryEntry struct {
	Version              string            `yaml:"version"`
	Resolution           string            `yaml:"resolution"`
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
	LinkType             string            `yaml:"linkType"`
}

type berryRow struct {
	name    string
	version string
	deps    map[string]string
}

func readYarn(dir, name string) ([]provider.Package, error) {
	data, err := readFile(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	if strings.Contains(string(data), "__metadata:") {
		return readYarnBerry(dir, data)
	}
	return readYarnClassic(dir, data)
}

func readYarnClassic(dir string, data []byte) ([]provider.Package, error) {
	rows := map[string]*yarnClassicRow{}
	selectors := map[string]string{}
	var cur *yarnClassicEntry
	inDeps := false
	finish := func() {
		if cur == nil {
			return
		}
		entry := cur
		cur = nil
		inDeps = false
		if entry.version == "" || entry.local || isLocalRef(entry.version) {
			return
		}
		name := ""
		for _, sel := range entry.selectors {
			if name == "" {
				name = sel.name
			}
		}
		if name == "" {
			return
		}
		key := name + "@" + entry.version
		row := rows[key]
		if row == nil {
			row = &yarnClassicRow{name: name, version: entry.version, deps: map[string]string{}}
			rows[key] = row
		}
		for n, spec := range entry.deps {
			row.deps[n] = spec
		}
		for _, sel := range entry.selectors {
			if sel.key != "" {
				selectors[sel.key] = key
			}
		}
	}

	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent == 0 {
			finish()
			if !strings.HasSuffix(trimmed, ":") {
				continue
			}
			key := strings.TrimSuffix(trimmed, ":")
			cur = &yarnClassicEntry{deps: map[string]string{}}
			for _, rawSel := range splitYarnSelectors(key) {
				sel := parseYarnSelector(rawSel)
				if sel.name == "" {
					continue
				}
				if isLocalRef(sel.constraint) {
					cur.local = true
				}
				cur.selectors = append(cur.selectors, sel)
			}
			continue
		}
		if cur == nil {
			continue
		}
		if indent == 2 {
			inDeps = false
			switch {
			case strings.HasPrefix(trimmed, "version "):
				cur.version = trimQuotes(strings.TrimSpace(strings.TrimPrefix(trimmed, "version ")))
			case trimmed == "dependencies:" || trimmed == "optionalDependencies:":
				inDeps = true
			}
			continue
		}
		if indent >= 4 && inDeps {
			depName, constraint := parseYarnDepLine(trimmed)
			if depName == "" {
				continue
			}
			cur.deps[depName] = constraint
		}
	}
	finish()

	children := map[string][]string{}
	childKeys := func(rowKey string, deps map[string]string) []string {
		row := rows[rowKey]
		if row == nil {
			return nil
		}
		seen := map[string]bool{}
		var out []string
		for _, depName := range slices.Sorted(maps.Keys(deps)) {
			spec := deps[depName]
			key := selectors[depName+"@"+spec]
			if key == "" {
				key = resolveYarnClassicName(rows, depName, spec)
			}
			if key == "" || seen[key] || rows[key] == nil {
				continue
			}
			seen[key] = true
			out = append(out, key)
		}
		return out
	}
	for key, row := range rows {
		children[key] = childKeys(key, row.deps)
	}

	manifests, err := readJsManifests(dir)
	if err != nil {
		return nil, err
	}
	direct := map[string]yarnDirect{}
	var prod, dev []string
	addManifest := func(m jsManifest, depName, spec string, isDev bool) {
		key := selectors[depName+"@"+spec]
		if key == "" {
			key = resolveYarnClassicName(rows, depName, spec)
		}
		if key == "" || rows[key] == nil {
			return
		}
		if _, seen := direct[key]; !seen {
			alias := ""
			if depName != rows[key].name {
				alias = depName
			}
			direct[key] = yarnDirect{path: m.Path, alias: alias}
		}
		if isDev {
			dev = append(dev, key)
		} else {
			prod = append(prod, key)
		}
	}
	if len(manifests) == 0 {
		for _, key := range slices.Sorted(maps.Keys(rows)) {
			direct[key] = yarnDirect{}
			prod = append(prod, key)
		}
	} else {
		for _, m := range manifests {
			for _, depName := range slices.Sorted(maps.Keys(m.Dependencies)) {
				addManifest(m, depName, m.Dependencies[depName], false)
			}
			for _, depName := range slices.Sorted(maps.Keys(m.OptionalDependencies)) {
				addManifest(m, depName, m.OptionalDependencies[depName], false)
			}
			for _, depName := range slices.Sorted(maps.Keys(m.DevDependencies)) {
				addManifest(m, depName, m.DevDependencies[depName], true)
			}
		}
	}

	childrenOf := func(key string) []string { return children[key] }
	nameOf := func(key string) string {
		if r := rows[key]; r != nil {
			return r.name
		}
		return key
	}
	via, devOnly := trace(prod, dev, childrenOf, nameOf)

	var pkgs []provider.Package
	for key, row := range rows {
		decl, isDirect := direct[key]
		p := provider.Package{Name: row.name, Version: row.version, Dependency: !isDirect, Dev: devOnly(key)}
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

func readYarnBerry(dir string, data []byte) ([]provider.Package, error) {
	var doc struct {
		Metadata map[string]any        `yaml:"__metadata"`
		Entries  map[string]berryEntry `yaml:",inline"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}

	rows := map[string]*berryRow{}
	selectors := map[string]string{}
	var workspacePaths []string
	workspaceSeen := map[string]bool{}
	rowKey := func(entry berryEntry) (string, string, string, string) {
		name, protocol, ref, ok := parseBerryResolution(entry.Resolution)
		if !ok {
			return "", "", "", ""
		}
		version := entry.Version
		if version == "" && protocol == "npm" {
			version = ref
		}
		return name, protocol, ref, version
	}
	for _, descKey := range slices.Sorted(maps.Keys(doc.Entries)) {
		entry := doc.Entries[descKey]
		name, protocol, ref, version := rowKey(entry)
		if name == "" {
			continue
		}
		if protocol == "workspace" {
			p := normalizeMemberPath(ref)
			if !workspaceSeen[p] {
				workspaceSeen[p] = true
				workspacePaths = append(workspacePaths, p)
			}
			continue
		}
		if entry.LinkType == "soft" || protocol != "npm" || version == "" || isLocalRef(version) {
			continue
		}
		key := name + "@" + version
		row := rows[key]
		if row == nil {
			row = &berryRow{name: name, version: version, deps: map[string]string{}}
			rows[key] = row
		}
		for n, spec := range entry.Dependencies {
			row.deps[n] = spec
		}
		for n, spec := range entry.OptionalDependencies {
			row.deps[n] = spec
		}
		for _, descriptor := range splitBerryDescriptors(descKey) {
			selectors[descriptor] = key
			if i := strings.Index(descriptor, "@virtual:"); i >= 0 {
				if hash := strings.IndexByte(descriptor[i:], '#'); hash >= 0 {
					plain := descriptor[:i] + "@" + descriptor[i+hash+1:]
					selectors[plain] = key
				}
			}
		}
	}

	children := map[string][]string{}
	for key, row := range rows {
		seen := map[string]bool{}
		var out []string
		for _, depName := range slices.Sorted(maps.Keys(row.deps)) {
			spec := row.deps[depName]
			child := resolveBerrySelector(selectors, rows, depName, spec)
			if child == "" || seen[child] || rows[child] == nil {
				continue
			}
			seen[child] = true
			out = append(out, child)
		}
		children[key] = out
	}

	manifests, err := readJsManifests(dir)
	if err != nil {
		return nil, err
	}
	seenManifests := map[string]bool{}
	for _, m := range manifests {
		seenManifests[m.Path] = true
	}
	for _, p := range slices.Sorted(slices.Values(workspacePaths)) {
		if seenManifests[p] {
			continue
		}
		m, ok, err := readManifestAt(dir, p)
		if err != nil {
			return nil, err
		}
		if ok {
			seenManifests[p] = true
			manifests = append(manifests, m)
		}
	}

	direct := map[string]yarnDirect{}
	var prod, dev []string
	addManifest := func(m jsManifest, depName, spec string, isDev bool) {
		if strings.HasPrefix(spec, "workspace:") || isLocalRef(spec) {
			return
		}
		key := resolveBerrySelector(selectors, rows, depName, spec)
		if key == "" || rows[key] == nil {
			return
		}
		if _, seen := direct[key]; !seen {
			alias := ""
			if depName != rows[key].name {
				alias = depName
			}
			direct[key] = yarnDirect{path: m.Path, alias: alias}
		}
		if isDev {
			dev = append(dev, key)
		} else {
			prod = append(prod, key)
		}
	}
	if len(manifests) == 0 {
		for _, key := range slices.Sorted(maps.Keys(rows)) {
			direct[key] = yarnDirect{}
			prod = append(prod, key)
		}
	} else {
		for _, m := range manifests {
			for _, depName := range slices.Sorted(maps.Keys(m.Dependencies)) {
				addManifest(m, depName, m.Dependencies[depName], false)
			}
			for _, depName := range slices.Sorted(maps.Keys(m.OptionalDependencies)) {
				addManifest(m, depName, m.OptionalDependencies[depName], false)
			}
			for _, depName := range slices.Sorted(maps.Keys(m.DevDependencies)) {
				addManifest(m, depName, m.DevDependencies[depName], true)
			}
		}
	}

	childrenOf := func(key string) []string { return children[key] }
	nameOf := func(key string) string {
		if r := rows[key]; r != nil {
			return r.name
		}
		return key
	}
	via, devOnly := trace(prod, dev, childrenOf, nameOf)

	var pkgs []provider.Package
	for key, row := range rows {
		decl, isDirect := direct[key]
		p := provider.Package{Name: row.name, Version: row.version, Dependency: !isDirect, Dev: devOnly(key)}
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

func splitTopLevelCommas(s string) []string {
	var parts []string
	start := 0
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			inQuote = !inQuote
		case ',':
			if !inQuote {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func splitYarnSelectors(key string) []string {
	key = strings.TrimSpace(key)
	parts := splitTopLevelCommas(key)
	var out []string
	for _, p := range parts {
		p = trimQuotes(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if strings.Contains(p, ",") {
			for _, inner := range splitTopLevelCommas(p) {
				if v := trimQuotes(strings.TrimSpace(inner)); v != "" {
					out = append(out, v)
				}
			}
			continue
		}
		out = append(out, p)
	}
	return out
}

func parseYarnSelector(sel string) yarnClassicSelector {
	sep := -1
	if strings.HasPrefix(sel, "@") {
		if slash := strings.IndexByte(sel, '/'); slash >= 0 {
			if at := strings.IndexByte(sel[slash:], '@'); at >= 0 {
				sep = slash + at
			}
		}
	} else {
		sep = strings.IndexByte(sel, '@')
	}
	rawName, constraint := sel, ""
	if sep > 0 {
		rawName, constraint = sel[:sep], sel[sep+1:]
	}
	name := rawName
	if rest, ok := strings.CutPrefix(constraint, "npm:"); ok {
		if target, _, ok := splitNameVersion(rest); ok {
			name = target
		} else if at := strings.LastIndexByte(rest, '@'); at > 0 {
			name = rest[:at]
		} else if rest != "" && !strings.ContainsAny(rest, "/@ ") {
			name = rest
		}
	}
	return yarnClassicSelector{key: rawName + "@" + constraint, name: name, constraint: constraint}
}

func parseYarnDepLine(line string) (string, string) {
	line = strings.TrimSpace(line)
	var name, rest string
	if strings.HasPrefix(line, `"`) {
		if end := strings.IndexByte(line[1:], '"'); end >= 0 {
			name = line[1 : 1+end]
			rest = strings.TrimSpace(line[2+end:])
		}
	} else {
		if i := strings.IndexAny(line, " \t"); i >= 0 {
			name = line[:i]
			rest = strings.TrimSpace(line[i:])
		} else {
			name = line
		}
	}
	return name, trimQuotes(rest)
}

func resolveYarnClassicName(rows map[string]*yarnClassicRow, depName, spec string) string {
	target := depName
	if rest, ok := strings.CutPrefix(spec, "npm:"); ok {
		if n, _, ok := splitNameVersion(rest); ok {
			target = n
		} else if at := strings.LastIndexByte(rest, '@'); at > 0 {
			target = rest[:at]
		}
	}
	var matches []string
	for key, row := range rows {
		if row.name == target {
			matches = append(matches, key)
		}
	}
	slices.Sort(matches)
	exact := spec
	if rest, ok := strings.CutPrefix(spec, "npm:"); ok {
		if _, v, ok := splitNameVersion(rest); ok {
			exact = v
		} else if at := strings.LastIndexByte(rest, '@'); at >= 0 {
			exact = rest[at+1:]
		}
	}
	exact = strings.TrimLeft(exact, "^~=")
	var wanted []string
	for _, key := range matches {
		if rows[key].version == exact {
			wanted = append(wanted, key)
		}
	}
	if len(wanted) == 1 {
		return wanted[0]
	}
	if len(matches) == 1 {
		return matches[0]
	}
	return ""
}

func parseBerryResolution(resolution string) (string, string, string, bool) {
	resolution = strings.TrimSpace(resolution)
	if resolution == "" {
		return "", "", "", false
	}
	sep := -1
	if strings.HasPrefix(resolution, "@") {
		if slash := strings.IndexByte(resolution, '/'); slash >= 0 {
			if at := strings.IndexByte(resolution[slash:], '@'); at >= 0 {
				sep = slash + at
			}
		}
	} else {
		sep = strings.IndexByte(resolution, '@')
	}
	if sep <= 0 || sep == len(resolution)-1 {
		return "", "", "", false
	}
	name := resolution[:sep]
	rest := resolution[sep+1:]
	protocol, ref, ok := strings.Cut(rest, ":")
	if !ok {
		return name, "", rest, true
	}
	return name, protocol, ref, true
}

func splitBerryDescriptors(key string) []string {
	var out []string
	for _, p := range splitTopLevelCommas(key) {
		if v := trimQuotes(strings.TrimSpace(p)); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func berrySelectorSpec(spec string) []string {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil
	}
	if strings.Contains(spec, ":") {
		return []string{spec}
	}
	return []string{"npm:" + spec, spec}
}

func resolveBerrySelector(selectors map[string]string, rows map[string]*berryRow, depName, spec string) string {
	for _, s := range berrySelectorSpec(spec) {
		if key := selectors[depName+"@"+s]; key != "" {
			return key
		}
	}
	target := depName
	if rest, ok := strings.CutPrefix(spec, "npm:"); ok {
		if n, _, ok := splitNameVersion(rest); ok {
			target = n
		} else if at := strings.LastIndexByte(rest, '@'); at > 0 {
			target = rest[:at]
		}
	}
	var matches []string
	for key, row := range rows {
		if row.name == target {
			matches = append(matches, key)
		}
	}
	slices.Sort(matches)
	if len(matches) == 1 {
		return matches[0]
	}
	return ""
}
