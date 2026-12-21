package project

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/vuon9/kho/internal/provider"
)

var gemEntry = regexp.MustCompile(`^( *)([^\s(!]+)(?: \(([^)]*)\))?(!)?$`)

type lockedGem struct {
	version  string
	registry bool
	needs    []string
}

// Gemfile.lock lists each gem at four spaces, what it needs at six, and the
// Gemfile's own gems under DEPENDENCIES. Gems from git or a folder are not
// reported, only followed. Which gems are for development is written in the
// Gemfile, which is Ruby code, so every gem counts as prod.
func readGemfileLock(dir, name string) ([]provider.Package, error) {
	data, err := readFile(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	gems := map[string]*lockedGem{}
	var roots []string
	var section string
	var last *lockedGem
	for line := range strings.Lines(string(data)) {
		line = strings.TrimRight(line, "\r\n")
		if line != "" && line[0] != ' ' {
			section, last = line, nil
			continue
		}
		m := gemEntry.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		indent, gem, version := len(m[1]), m[2], m[3]
		switch {
		case section == "DEPENDENCIES" && indent == 2:
			roots = append(roots, gem)
		case section != "GEM" && section != "GIT" && section != "PATH" && section != "PLUGIN SOURCE":
		case indent == 4 && version != "":
			// "1.16.0-arm64-darwin" is 1.16.0 built for one platform.
			version, _, _ = strings.Cut(version, "-")
			last = gems[gem]
			if last == nil {
				last = &lockedGem{version: version, registry: section == "GEM"}
				gems[gem] = last
			}
		case indent == 6 && last != nil:
			last.needs = append(last.needs, gem)
		}
	}
	locked := func(names []string) []string {
		return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return gems[n] == nil })
	}
	roots = locked(roots)
	via, _ := trace(roots, nil, func(n string) []string { return locked(gems[n].needs) }, func(n string) string { return n })
	var pkgs []provider.Package
	for n, g := range gems {
		if !g.registry {
			continue
		}
		p := provider.Package{Name: n, Version: g.version, Dependency: !slices.Contains(roots, n)}
		if p.Dependency {
			p.Via = via[n]
		}
		pkgs = append(pkgs, p)
	}
	return pkgs, nil
}
