package project

import (
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/mod/modfile"
)

var (
	jsonName    = regexp.MustCompile(`^\s*(?:"name": "([^"]+)"|"(?:[^"]*node_modules/)?([^"]+)": \{)`)
	jsonVersion = regexp.MustCompile(`^\s*"version": "([^"]+)"`)
	tomlName    = regexp.MustCompile(`^name = "([^"]+)"`)
	tomlVersion = regexp.MustCompile(`^version = "([^"]+)"`)
	yarnVersion = regexp.MustCompile(`^  version:? "?([^"\s]+)"?`)
	berryName   = regexp.MustCompile(`^  resolution: "(@?[^@"]+)@`)
	pnpmKey     = regexp.MustCompile(`^  '?([^' ]+?)'?:(?: \{\})?$`)
	bunKey      = regexp.MustCompile(`^\s*"[^"]+": \["([^"]+)"`)
)

// Lines finds where a lockfile pins each package, keyed by name@version. It is the
// version's line when name and version sit apart, because an upgrade changes only that
// one and GitHub shows a finding in a pull request only on a line the pull request changed.
func Lines(root, rel string) map[string]int {
	file := filepath.Join(root, filepath.FromSlash(rel))
	data, err := readFile(file)
	if err != nil {
		return nil
	}
	found := map[string]int{}
	add := func(name, version string, line int) {
		if _, seen := found[name+"@"+version]; !seen {
			found[name+"@"+version] = line
		}
	}
	base := path.Base(rel)
	if base == "go.mod" {
		f, err := modfile.Parse(base, data, nil)
		if err != nil {
			return nil
		}
		for _, r := range f.Require {
			add(r.Mod.Path, r.Mod.Version, r.Syntax.Start.Line)
		}
		for _, r := range f.Replace {
			add(r.New.Path, r.New.Version, r.Syntax.Start.Line)
		}
		return found
	}
	name, pinned, pinnedAt := "", "", 0
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		n := i + 1
		switch base {
		case "package-lock.json", "npm-shrinkwrap.json", "composer.lock":
			if m := jsonName.FindStringSubmatch(line); m != nil {
				name = m[1] + m[2]
			} else if m := jsonVersion.FindStringSubmatch(line); m != nil {
				if alias, ok := strings.CutPrefix(m[1], "npm:"); ok {
					if real, version, ok := splitNameVersion(alias); ok {
						add(real, version, n)
					}
				} else {
					add(name, m[1], n)
				}
			}
		case "uv.lock", "poetry.lock", "Cargo.lock":
			if m := tomlName.FindStringSubmatch(line); m != nil {
				name = m[1]
			} else if m := tomlVersion.FindStringSubmatch(line); m != nil {
				add(name, m[1], n)
			}
		case "yarn.lock":
			if m := yarnVersion.FindStringSubmatch(line); m != nil {
				pinned, pinnedAt = m[1], n
				add(name, pinned, n)
			} else if m := berryName.FindStringSubmatch(line); m != nil {
				add(m[1], pinned, pinnedAt)
			} else if key, ok := strings.CutSuffix(line, ":"); ok && !strings.HasPrefix(line, " ") {
				if sels := splitYarnSelectors(key); len(sels) > 0 {
					name = parseYarnSelector(sels[0]).name
				}
			}
		case "pnpm-lock.yaml":
			if m := pnpmKey.FindStringSubmatch(line); m != nil {
				if pkg, version, ok := pnpmPackageKey(m[1]); ok {
					add(pkg, version, n)
				}
			}
		case "bun.lock":
			if m := bunKey.FindStringSubmatch(line); m != nil {
				if pkg, version, ok := splitNameVersion(m[1]); ok {
					add(pkg, version, n)
				}
			}
		case "Gemfile.lock", "gems.locked":
			if m := gemEntry.FindStringSubmatch(line); m != nil && len(m[1]) == 4 && m[3] != "" {
				version, _, _ := strings.Cut(m[3], "-")
				add(m[2], version, n)
			}
		default:
			if pkg, version, ok := requirement(line); ok {
				add(pkg, version, n)
			}
		}
	}
	return found
}

// RepoDir is dir as its git repository spells it, "" at the top or outside of one.
func RepoDir(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	top := gitRoot(abs)
	if top == "" || top == abs {
		return ""
	}
	rel, err := filepath.Rel(top, abs)
	if err != nil {
		return ""
	}
	return filepath.ToSlash(rel)
}
