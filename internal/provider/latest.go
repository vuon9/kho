package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/vuon9/kho/internal/vuln"
)

const (
	npmRegistry = "https://registry.npmjs.org"
	pypiSite    = "https://pypi.org"
	goProxy     = "https://proxy.golang.org"
	cratesAPI   = "https://crates.io/api/v1/crates"
	gemsSite    = "https://rubygems.org"
	nugetFlat   = "https://api.nuget.org/v3-flatcontainer"
	mavenRepo   = "https://repo1.maven.org/maven2"
	googleRepo  = "https://dl.google.com/dl/android/maven2"
)

// Where a package came from when its manager's own registry served it.
const (
	npmOrigin    = "npmjs.com"
	pypiOrigin   = "pypi.org"
	cratesOrigin = "crates.io"
	gemsOrigin   = "rubygems.org"
)

// OffRegistry is true for a package installed from git, a folder, a URL or
// under an alias. The registry's package of that name can be a different one.
func OffRegistry(p Package) bool {
	switch p.Source {
	case "cargo":
		return p.Origin != "" && p.Origin != cratesOrigin
	case "bun", "pnpm", "yarn":
		return p.Origin != "" && p.Origin != npmOrigin
	case "pip":
		return p.Origin != "" && p.Origin != pypiOrigin
	}
	return false
}

func latestURL(p Package) string {
	if OffRegistry(p) {
		return ""
	}
	switch Ecosystem(p) {
	case vuln.NPM:
		return npmRegistry + "/-/package/" + segments(p.Name) + "/dist-tags"
	case vuln.PyPI:
		return pypiSite + "/pypi/" + url.PathEscape(NormalizePyPI(p.Name)) + "/json"
	case vuln.Go:
		// Module paths have a fixed alphabet, and the proxy needs its "!".
		if m := escapeModule(p.Origin); goModule.MatchString(m) && !strings.Contains("/"+m+"/", "/../") {
			return goProxy + "/" + m + "/@latest"
		}
	case vuln.CratesIO:
		return crateURL(p.Name)
	case vuln.RubyGems:
		return gemsSite + "/api/v1/versions/" + url.PathEscape(p.Name) + "/latest.json"
	case vuln.Packagist:
		return packagistURL(p.Name)
	case vuln.NuGet:
		return nugetFlat + "/" + url.PathEscape(strings.ToLower(p.Name)) + "/index.json"
	case vuln.Maven:
		return mavenMetadataURL(p.Name)
	}
	return ""
}

var goModule = regexp.MustCompile(`^[a-z0-9._~!/-]+$`)

// A name read from a project's lockfile, such as "../x?y", must stay one name
// in a registry URL.
func segments(name string) string {
	parts := strings.Split(name, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
		if p == "." || p == ".." {
			parts[i] = strings.Repeat("%2E", len(p))
		}
	}
	return strings.Join(parts, "/")
}

func packagistURL(name string) string {
	return "https://repo.packagist.org/p2/" + segments(name) + ".json"
}

// Project packages use it, since kho never runs a project's own tools.
func RegistryLatest(ctx context.Context, p Package) (string, error) {
	u := latestURL(p)
	if OffRegistry(p) {
		return "", fmt.Errorf("installed from %s", p.Origin)
	}
	if u == "" {
		return "", fmt.Errorf("no registry for %s", p.Source)
	}
	switch Ecosystem(p) {
	case vuln.NPM:
		var tags struct{ Latest string }
		err := getJSON(ctx, u, nil, &tags)
		return tags.Latest, err
	case vuln.PyPI:
		return pypiLatest(ctx, NormalizePyPI(p.Name))
	case vuln.Go:
		return goProxyLatest(ctx, p.Origin)
	case vuln.CratesIO:
		// crates.io refuses requests that don't say who is asking.
		var c crateDoc
		err := getJSON(ctx, u, khoHeader, &c)
		return c.Crate.MaxStableVersion, err
	case vuln.RubyGems:
		var g struct{ Version string }
		err := getJSON(ctx, u, nil, &g)
		return g.Version, err
	case vuln.Packagist:
		var raw json.RawMessage
		if err := getJSON(ctx, u, nil, &raw); err != nil {
			return "", err
		}
		rels, _, err := parsePackagist(p.Name, raw)
		return newestStable(rels), err
	case vuln.NuGet, vuln.Maven:
		versions, err := listedVersions(ctx, p)
		return newestLike(versions, p.Version), err
	}
	return "", nil
}

// By version, not date, since a backport to an older line is often published
// after the newest release.
func newestStable(rels []Release) string {
	best := ""
	for _, r := range rels {
		if strings.ContainsAny(r.Version, "-@") || strings.Contains(strings.ToLower(r.Version), "dev") {
			continue
		}
		if best == "" || vuln.Compare(TagVersion(r.Version), TagVersion(best)) > 0 {
			best = r.Version
		}
	}
	return best
}

var MaxLatest = 200

// Transitive packages are left alone: a project can have a thousand, and the
// direct ones are what a person upgrades.
func FillLatest(ctx context.Context, pkgs []Package) []Package {
	var direct, brew []Package
	var at, brewAt []int
	for i, p := range pkgs {
		if ProviderOf(p) == "brew" {
			brew, brewAt = append(brew, p), append(brewAt, i)
			continue
		}
		if p.Dependency {
			continue
		}
		if len(direct) == MaxLatest {
			pkgs[i].Note = fmt.Sprintf("%s: kho asks about %d direct packages at most", noteLatestUnknown, MaxLatest)
			continue
		}
		direct, at = append(direct, p), append(at, i)
	}
	direct = fillLatest(ctx, direct, RegistryLatest)
	for j, i := range at {
		pkgs[i] = direct[j]
	}
	if len(brew) > 0 {
		fillBrewfile(ctx, brew)
	}
	for j, i := range brewAt {
		pkgs[i] = brew[j]
	}
	return pkgs
}

// npm's are read from the registry's own document rather than `npm view`,
// which would load the project's .npmrc.
func RegistryVersions(ctx context.Context, p Package) ([]Release, error) {
	if latestURL(p) == "" {
		return nil, fmt.Errorf("kho has no version list for %s packages yet", p.Source)
	}
	switch Ecosystem(p) {
	case vuln.NPM:
		var raw json.RawMessage
		if err := getJSON(ctx, npmRegistry+"/"+segments(p.Name), nil, &raw); err != nil {
			return nil, err
		}
		rels, repo, err := parseNpmView(p.Name, raw)
		if err != nil {
			return nil, err
		}
		return withNotes(ctx, repo, rels), nil
	case vuln.PyPI:
		return pypiVersions(ctx, NormalizePyPI(p.Name))
	case vuln.Go:
		return GoBin{}.Versions(ctx, p)
	case vuln.Packagist:
		return Composer{}.Versions(ctx, p)
	case vuln.CratesIO:
		return crateVersions(ctx, p.Name)
	case vuln.RubyGems:
		return gemVersions(ctx, p.Name)
	case vuln.NuGet, vuln.Maven:
		versions, err := listedVersions(ctx, p)
		slices.SortStableFunc(versions, func(a, b string) int { return vuln.Compare(b, a) })
		var rels []Release
		for _, v := range versions {
			rels = append(rels, Release{Version: v})
		}
		return rels, err
	}
	return nil, fmt.Errorf("kho has no version list for %s packages yet", p.Source)
}
