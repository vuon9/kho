package provider

import (
	"context"
	"fmt"
	"net/url"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

type Gem struct{}

func (Gem) Name() string { return "gem" }

// macOS ships an old Ruby whose gems only a system update can change, so
// reading them would report risks nobody can fix.
func (Gem) Missing() string {
	path, err := exec.LookPath("gem")
	if err != nil {
		return notOnPath("gem")
	}
	if runtime.GOOS == "darwin" && path == "/usr/bin/gem" {
		return "only the Ruby that comes with macOS"
	}
	return ""
}

func (Gem) List(ctx context.Context) ([]Package, error) {
	list, err := runHome(ctx, "gem", "list", "--local")
	if err != nil {
		return nil, err
	}
	deps, err := runHome(ctx, "gem", "dependency", ".", "--local")
	if err != nil {
		return nil, err
	}
	return parseGems(string(list), string(deps)), nil
}

// rubyOrigin marks a gem that is installed only as part of Ruby itself.
// gem won't uninstall one, yet exits 0 when asked to.
const rubyOrigin = "Ruby"

var (
	gemLine = regexp.MustCompile(`^(\S+) \((.+)\)$`)
	gemNeed = regexp.MustCompile(`^  (\S+) \((.+)\)$`)
)

// parseGems reads `gem list`, which gives every version of a gem on one line,
// newest first, as in "bundler (4.0.18, default: 2.5.22)". A platform can
// follow the version. `gem dependency` gives the graph.
func parseGems(list, deps string) []Package {
	var pkgs []Package
	at := map[string]int{}
	for line := range strings.Lines(list) {
		m := gemLine.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		p := Package{Source: "gem", Name: m[1], Origin: rubyOrigin, Dependency: true}
		for _, v := range strings.Split(m[2], ", ") {
			v, isDefault := strings.CutPrefix(v, "default: ")
			if !isDefault {
				p.Origin, p.Dependency = gemsOrigin, false
			}
			v, _, _ = strings.Cut(v, " ")
			if !slices.Contains(p.Versions, v) {
				p.Versions = append(p.Versions, v)
			}
		}
		p.Version = p.Versions[0]
		if len(p.Versions) == 1 {
			p.Versions = nil
		}
		at[p.Name] = len(pkgs)
		pkgs = append(pkgs, p)
	}
	for block := range strings.SplitSeq(deps, "Gem ") {
		head, body, _ := strings.Cut(block, "\n")
		i := slices.IndexFunc(pkgs, func(p Package) bool {
			full := p.Name + "-" + p.Version
			return head == full || strings.HasPrefix(head, full+"-")
		})
		if i < 0 {
			continue
		}
		for line := range strings.Lines(body) {
			m := gemNeed.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
			if m == nil || strings.HasSuffix(m[2], ", development") {
				continue
			}
			if j, ok := at[m[1]]; ok && j != i {
				pkgs[j].Dependency = true
				pkgs[i].Deps = append(pkgs[i].Deps, Dep{Name: m[1], Version: pkgs[j].Version, Direct: true})
			}
		}
	}
	sortByName(pkgs)
	return pkgs
}

// A gem that comes with Ruby moves when Ruby does, so it is not offered as
// outdated.
func (Gem) Latest(ctx context.Context, pkgs []Package) ([]Package, error) {
	var own []Package
	var at []int
	for i, p := range pkgs {
		if p.Origin != rubyOrigin {
			own, at = append(own, p), append(at, i)
		}
	}
	for j, p := range fillLatest(ctx, own, RegistryLatest) {
		pkgs[at[j]] = p
	}
	return pkgs, nil
}

func (Gem) Deps(_ context.Context, p Package) ([]Dep, error) { return p.Deps, nil }

func (Gem) Versions(ctx context.Context, p Package) ([]Release, error) {
	return RegistryVersions(ctx, p)
}

type gemVersion struct {
	Number    string            `json:"number"`
	CreatedAt time.Time         `json:"created_at"`
	Metadata  map[string]string `json:"metadata"`
}

// RubyGems lists a version once for each platform it was built for.
func gemReleases(name string, versions []gemVersion) ([]Release, string) {
	var rels []Release
	seen := map[string]bool{}
	repo := ""
	for _, v := range versions {
		if repo == "" {
			repo = githubRepo(v.Metadata["source_code_uri"], v.Metadata["homepage_uri"])
		}
		if !seen[v.Number] {
			seen[v.Number] = true
			rels = append(rels, Release{Version: v.Number, Date: v.CreatedAt, URL: gemsSite + "/gems/" + name + "/versions/" + v.Number})
		}
	}
	newestFirst(rels)
	return rels, repo
}

func gemVersions(ctx context.Context, name string) ([]Release, error) {
	var versions []gemVersion
	if err := getJSON(ctx, gemsSite+"/api/v1/versions/"+url.PathEscape(name)+".json", nil, &versions); err != nil {
		return nil, err
	}
	rels, repo := gemReleases(name, versions)
	return withNotes(ctx, repo, rels), nil
}

type gemInfo struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Info        string `json:"info"`
	HomepageURI string `json:"homepage_uri"`
	SourceURI   string `json:"source_code_uri"`
}

func (g gemInfo) candidate() Package {
	return Package{Source: "gem", Name: g.Name, Latest: g.Version, Desc: strings.Join(strings.Fields(g.Info), " "),
		Homepage: g.HomepageURI, Repo: githubRepo(g.SourceURI, g.HomepageURI), Origin: gemsOrigin}
}

// The search API has no page size, so the limit is applied here.
func (Gem) Search(ctx context.Context, query string, limit int) ([]Package, error) {
	var found []gemInfo
	if err := getJSON(ctx, gemsSite+"/api/v1/search.json?query="+url.QueryEscape(query), nil, &found); err != nil {
		return nil, err
	}
	var pkgs []Package
	for _, g := range found[:min(len(found), searchLimit(limit))] {
		pkgs = append(pkgs, g.candidate())
	}
	return pkgs, nil
}

func (Gem) Find(ctx context.Context, source, name string) (Package, error) {
	if source != "" && source != "gem" {
		return Package{}, fmt.Errorf("gem doesn't serve the %s source", source)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return Package{}, fmt.Errorf("no gem name given")
	}
	var g gemInfo
	if err := getJSON(ctx, gemsSite+"/api/v1/gems/"+url.PathEscape(name)+".json", nil, &g); err != nil {
		return Package{}, fmt.Errorf("no gem named %s", name)
	}
	return g.candidate(), nil
}
