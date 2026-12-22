package provider

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Cargo struct{}

func (Cargo) Name() string    { return "cargo" }
func (Cargo) Missing() string { return notOnPath("cargo") }

func (Cargo) List(ctx context.Context) ([]Package, error) {
	out, err := runHome(ctx, "cargo", "install", "--list")
	if err != nil {
		return nil, err
	}
	return parseCargoList(string(out)), nil
}

// A crate that isn't from crates.io names its folder, git URL or registry in
// parentheses.
var cargoLine = regexp.MustCompile(`^(\S+) v(\S+?)(?: \((.+)\))?:$`)

func parseCargoList(out string) []Package {
	var pkgs []Package
	for line := range strings.Lines(out) {
		line = strings.TrimRight(line, "\r\n")
		if m := cargoLine.FindStringSubmatch(line); m != nil {
			p := Package{Source: "cargo", Name: m[1], Version: m[2], Origin: cratesOrigin}
			if m[3] != "" {
				p.Origin, p.Repo = m[3], githubRepo(m[3])
			}
			pkgs = append(pkgs, p)
			continue
		}
		if bin := strings.TrimSpace(line); bin != "" && len(pkgs) > 0 {
			p := &pkgs[len(pkgs)-1]
			if p.Desc == "" {
				p.Desc = "apps: " + bin
			} else {
				p.Desc += ", " + bin
			}
		}
	}
	sortByName(pkgs)
	return pkgs
}

func (Cargo) Latest(ctx context.Context, pkgs []Package) ([]Package, error) {
	return fillLatest(ctx, pkgs, RegistryLatest), nil
}

func (Cargo) Deps(context.Context, Package) ([]Dep, error) { return nil, nil }

func (Cargo) Versions(ctx context.Context, p Package) ([]Release, error) {
	return RegistryVersions(ctx, p)
}

type crate struct {
	Name             string `json:"name"`
	Description      string `json:"description"`
	Homepage         string `json:"homepage"`
	Repository       string `json:"repository"`
	MaxStableVersion string `json:"max_stable_version"`
	MaxVersion       string `json:"max_version"`
}

type crateDoc struct {
	Crate    crate `json:"crate"`
	Versions []struct {
		Num       string    `json:"num"`
		CreatedAt time.Time `json:"created_at"`
		Yanked    bool      `json:"yanked"`
	} `json:"versions"`
}

func (d crateDoc) releases() []Release {
	var rels []Release
	for _, v := range d.Versions {
		if !v.Yanked {
			rels = append(rels, Release{Version: v.Num, Date: v.CreatedAt, URL: "https://crates.io/crates/" + d.Crate.Name + "/" + v.Num})
		}
	}
	newestFirst(rels)
	return rels
}

func (c crate) candidate() Package {
	latest := c.MaxStableVersion
	if latest == "" {
		latest = c.MaxVersion
	}
	return Package{Source: "cargo", Name: c.Name, Latest: latest, Desc: strings.TrimSpace(c.Description),
		Homepage: c.Homepage, Repo: githubRepo(c.Repository, c.Homepage), Origin: cratesOrigin}
}

func crateURL(name string) string {
	return cratesAPI + "/" + url.PathEscape(name)
}

func crateVersions(ctx context.Context, name string) ([]Release, error) {
	var doc crateDoc
	if err := getJSON(ctx, crateURL(name), khoHeader, &doc); err != nil {
		return nil, err
	}
	return withNotes(ctx, githubRepo(doc.Crate.Repository), doc.releases()), nil
}

func (Cargo) Search(ctx context.Context, query string, limit int) ([]Package, error) {
	var out struct {
		Crates []crate `json:"crates"`
	}
	u := cratesAPI + "?q=" + url.QueryEscape(query) + "&per_page=" + strconv.Itoa(searchLimit(limit))
	if err := getJSON(ctx, u, khoHeader, &out); err != nil {
		return nil, err
	}
	var pkgs []Package
	for _, c := range out.Crates {
		pkgs = append(pkgs, c.candidate())
	}
	return pkgs, nil
}

func (Cargo) Find(ctx context.Context, source, name string) (Package, error) {
	if source != "" && source != "cargo" {
		return Package{}, fmt.Errorf("cargo doesn't serve the %s source", source)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return Package{}, fmt.Errorf("no crate name given")
	}
	var doc crateDoc
	if err := getJSON(ctx, crateURL(name), khoHeader, &doc); err != nil {
		return Package{}, fmt.Errorf("no crate named %s", name)
	}
	return doc.Crate.candidate(), nil
}
