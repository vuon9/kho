package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/vuon9/kho/internal/vuln"
)

type Mise struct{}

func (Mise) Name() string    { return "mise" }
func (Mise) Missing() string { return notOnPath("mise") }

func (Mise) List(ctx context.Context) ([]Package, error) {
	out, err := run(ctx, "mise", "ls", "--json")
	if err != nil {
		return nil, err
	}
	return parseMiseList(out)
}

// `mise outdated` stays inside the version a config file asks for and leaves
// out tools no config names, so `mise latest` answers for every tool.
func (Mise) Latest(ctx context.Context, pkgs []Package) ([]Package, error) {
	pkgs = fillLatest(ctx, pkgs, func(ctx context.Context, p Package) (string, error) {
		if !strings.ContainsAny(p.Version, "0123456789") {
			return "", fmt.Errorf("%s is not a version number", p.Version)
		}
		out, err := run(ctx, "mise", "latest", miseLine(p))
		if err != nil {
			return "", miseError(err)
		}
		if v := strings.TrimSpace(string(out)); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("mise has no latest version for %s", p.Name)
	})
	out, err := run(ctx, "mise", "outdated", "--json")
	if err != nil {
		return pkgs, err
	}
	inConfig, err := parseMiseOutdated(out)
	if err != nil {
		return pkgs, err
	}
	for i := range pkgs {
		setMiseLatest(&pkgs[i], inConfig[pkgs[i].Name])
	}
	return pkgs, nil
}

// mise prints retries, then the error, then its version and a hint, one line
// each. A note has room for the error only.
func miseError(err error) error {
	for line := range strings.Lines(err.Error()) {
		if _, why, ok := strings.Cut(line, "mise ERROR "); ok {
			return errors.New(strings.TrimSpace(why))
		}
	}
	return err
}

var miseVariant = regexp.MustCompile(`^([A-Za-z][\w-]*?)-\d`)

// A build other than the tool's default, such as temurin-21.0.4 of java, is
// compared with its own line.
func miseLine(p Package) string {
	if m := miseVariant.FindStringSubmatch(p.Version); m != nil {
		return p.Name + "@" + m[1]
	}
	return p.Name
}

// Installing a version the config doesn't allow leaves the old one active, so
// a tool its config holds back counts as pinned.
func setMiseLatest(p *Package, inConfig string) {
	if inConfig != "" {
		p.Latest, p.Note = inConfig, ""
		markOutdated(p)
		return
	}
	p.Outdated = p.Latest != "" && vuln.Compare(p.Latest, p.Version) > 0
	if p.Outdated && p.Requested != "" {
		p.Pinned = true
	}
}

func parseMiseList(data []byte) ([]Package, error) {
	var ls map[string][]struct {
		Version     string `json:"version"`
		Requested   string `json:"requested_version"`
		InstallPath string `json:"install_path"`
		Installed   bool   `json:"installed"`
		Active      bool   `json:"active"`
	}
	if err := json.Unmarshal(data, &ls); err != nil {
		return nil, fmt.Errorf("mise ls: %w", err)
	}
	var pkgs []Package
	for tool, versions := range ls {
		p := Package{Source: "mise", Name: tool}
		for _, v := range versions {
			if !v.Installed {
				continue
			}
			p.Versions = append(p.Versions, v.Version)
			if v.Active || p.Version == "" {
				p.Version, p.Path, p.Requested = v.Version, v.InstallPath, v.Requested
				p.Pinned = v.Requested == v.Version
			}
		}
		if p.Version == "" {
			continue
		}
		if len(p.Versions) == 1 {
			p.Versions = nil
		}
		pkgs = append(pkgs, p)
	}
	sortByName(pkgs)
	return pkgs, nil
}

func parseMiseOutdated(data []byte) (map[string]string, error) {
	var out map[string]struct {
		Latest string `json:"latest"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("mise outdated: %w", err)
	}
	latest := make(map[string]string, len(out))
	for tool, o := range out {
		latest[tool] = o.Latest
	}
	return latest, nil
}

func (Mise) Deps(context.Context, Package) ([]Dep, error) { return nil, nil }

func (Mise) Versions(ctx context.Context, p Package) ([]Release, error) {
	out, err := run(ctx, "mise", "ls-remote", p.Name)
	if err != nil {
		return nil, err
	}
	var rels []Release
	for _, v := range slices.Backward(strings.Fields(string(out))) {
		rels = append(rels, Release{Version: v})
	}
	return rels, nil
}
