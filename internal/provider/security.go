package provider

import (
	"regexp"
	"strings"

	"github.com/vuon9/kho/internal/vuln"
)

// OSV has no database for Homebrew formulae, mise tools or skills.
func Ecosystem(p Package) string {
	if p.OSVEcosystem != "" {
		return p.OSVEcosystem
	}
	switch p.Source {
	case "npm", "bun", "pnpm", "yarn":
		return vuln.NPM
	case "pipx", "uv", "poetry", "pip", "pipenv", "pdm":
		return vuln.PyPI
	case "go":
		return vuln.Go
	case "composer":
		return vuln.Packagist
	case "cargo":
		return vuln.CratesIO
	case "gem":
		return vuln.RubyGems
	case "nuget":
		return vuln.NuGet
	case "maven", "gradle":
		return vuln.Maven
	}
	return ""
}

// OSV knows Go binaries by their module path.
func OSVName(p Package) string {
	switch Ecosystem(p) {
	case vuln.Go:
		return p.Origin
	case vuln.PyPI:
		return NormalizePyPI(p.Name)
	}
	return p.Name
}

var brewRevision = regexp.MustCompile(`_\d+$`)

// BrewVersion is an installed formula version without the revision brew
// appends, as in 4.0.0_1. Homebrew's scan reports the upstream form.
func BrewVersion(v string) string {
	return brewRevision.ReplaceAllString(v, "")
}

// OSV has no ecosystem for brew, so this query stays away from vuln.Scan.
func BrewQuery(p Package) (vuln.Query, bool) {
	if p.Source != "brew" || p.Version == "" {
		return vuln.Query{}, false
	}
	return vuln.Query{Ecosystem: vuln.Homebrew, Name: p.Name, Version: BrewVersion(p.Version)}, true
}

func BrewQueries(pkgs []Package) []vuln.Query {
	var qs []vuln.Query
	for _, p := range pkgs {
		if q, ok := BrewQuery(p); ok {
			qs = append(qs, q)
		}
	}
	return qs
}

// OSV has no Fedora ecosystem, so this query stays away from vuln.Scan.
func DnfQueries(pkgs []Package) []vuln.Query {
	var qs []vuln.Query
	for _, p := range pkgs {
		if q, ok := DnfQuery(p); ok {
			qs = append(qs, q)
		}
	}
	return qs
}

func DnfQuery(p Package) (vuln.Query, bool) {
	return vuln.Query{Ecosystem: vuln.Fedora, Name: p.Name, Version: p.Version}, p.Source == "dnf"
}

func Coverage(p Package) string {
	if p.Source == "brew" && p.Version == "" {
		return notInstalledHere
	}
	if p.Source == "cask" {
		return "Homebrew scans formulae, not casks"
	}
	if p.Source == "dpkg" && p.OSVEcosystem == "" {
		return "OSV has no ecosystem for this distribution release"
	}
	if OffRegistry(p) {
		return "installed from git, a folder, a URL or an alias, not the registry"
	}
	if p.Source == "dnf" {
		return "dnf has no security advisories here, and OSV has no Fedora ecosystem"
	}
	return ""
}

func NormalizePyPI(name string) string {
	return vuln.NormalizePyPI(name)
}

// A Go module built from a local checkout has "(devel)" or no version at all.
func Released(v string) bool {
	return v != "" && v != "(devel)"
}

func Query(p Package) (vuln.Query, bool) {
	eco := Ecosystem(p)
	if eco == "" || !Released(p.Version) || OffRegistry(p) || eco == vuln.Packagist && composerBranch(p.Version) {
		return vuln.Query{}, false
	}
	return vuln.Query{Ecosystem: eco, Name: OSVName(p), Version: p.Version}, true
}

// kho asks about the dependencies known without extra work: the direct
// dependencies of npm, bun, pnpm and yarn globals and every module built into
// a Go binary. Composer and gem list their dependencies as packages of their
// own, which are asked about directly.
func DepQuery(p Package, d Dep) (vuln.Query, bool) {
	switch p.Source {
	case "npm", "bun", "pnpm", "yarn", "go":
	default:
		return vuln.Query{}, false
	}
	if !Released(d.Version) {
		return vuln.Query{}, false
	}
	return vuln.Query{Ecosystem: Ecosystem(p), Name: d.Name, Version: d.Version}, true
}

func DepQueries(p Package) []vuln.Query {
	var qs []vuln.Query
	for _, d := range p.Deps {
		if q, ok := DepQuery(p, d); ok {
			qs = append(qs, q)
		}
	}
	return qs
}

// composerBranch is a Composer version that names a branch, like dev-main
// or 2.x-dev, rather than a release OSV could know about.
func composerBranch(v string) bool {
	return strings.HasPrefix(v, "dev-") || strings.HasSuffix(v, "-dev")
}
