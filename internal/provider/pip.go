package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

type Pip struct{}

func (Pip) Name() string { return "pip" }

// macOS answers /usr/bin/python3 with an offer to install its developer tools
// when they are missing, so kho never starts it.
func (Pip) Missing() string {
	path, err := exec.LookPath("python3")
	if err != nil {
		return notOnPath("python3")
	}
	if runtime.GOOS == "darwin" && path == "/usr/bin/python3" {
		return "only the Python that comes with macOS"
	}
	return ""
}

func (Pip) List(ctx context.Context) ([]Package, error) {
	out, err := runHome(ctx, "python3", "-m", "pip", "inspect")
	if err != nil {
		if strings.Contains(err.Error(), "No module named pip") {
			return nil, nil
		}
		return nil, err
	}
	return parsePipInspect(out)
}

var requirement = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*`)

// Only what pip installed counts. Homebrew, dpkg and dnf put their own Python
// packages in the same folders, and kho reads those from the manager that owns
// them.
func parsePipInspect(data []byte) ([]Package, error) {
	var out struct {
		Installed []struct {
			Metadata struct {
				Name     string   `json:"name"`
				Version  string   `json:"version"`
				Summary  string   `json:"summary"`
				Requires []string `json:"requires_dist"`
			} `json:"metadata"`
			Installer string `json:"installer"`
			Requested bool   `json:"requested"`
			DirectURL *struct {
				URL string `json:"url"`
			} `json:"direct_url"`
		} `json:"installed"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("pip inspect: %w", err)
	}
	version := map[string]string{}
	for _, i := range out.Installed {
		version[NormalizePyPI(i.Metadata.Name)] = i.Metadata.Version
	}
	var pkgs []Package
	for _, i := range out.Installed {
		if i.Installer != "pip" {
			continue
		}
		p := Package{Source: "pip", Name: i.Metadata.Name, Version: i.Metadata.Version, Desc: i.Metadata.Summary,
			Origin: pypiOrigin, Dependency: !i.Requested}
		if i.DirectURL != nil {
			p.Origin = i.DirectURL.URL
		}
		for _, r := range i.Metadata.Requires {
			name := requirement.FindString(r)
			v, ok := version[NormalizePyPI(name)]
			if ok && !strings.Contains(r, "extra ==") && !slices.ContainsFunc(p.Deps, func(d Dep) bool { return d.Name == name }) {
				p.Deps = append(p.Deps, Dep{Name: name, Version: v, Direct: true})
			}
		}
		pkgs = append(pkgs, p)
	}
	sortByName(pkgs)
	return pkgs, nil
}

func (Pip) Latest(ctx context.Context, pkgs []Package) ([]Package, error) {
	return fillLatest(ctx, pkgs, RegistryLatest), nil
}

func (Pip) Deps(_ context.Context, p Package) ([]Dep, error) { return p.Deps, nil }

func (Pip) Versions(ctx context.Context, p Package) ([]Release, error) {
	return RegistryVersions(ctx, p)
}

func (Pip) Find(ctx context.Context, source, name string) (Package, error) {
	if source != "" && source != "pip" {
		return Package{}, fmt.Errorf("pip doesn't serve the %s source", source)
	}
	return pypiFind(ctx, "pip", name)
}
