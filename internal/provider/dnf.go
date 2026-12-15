package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
)

type Dnf struct{}

func (Dnf) Name() string  { return "dnf" }
func (Dnf) Applies() bool { return hostOS().family() == "dnf" }

func (Dnf) Missing() string {
	if why := notOnPath("dnf"); why != "" {
		return why
	}
	if !dnf5(hostOS()) {
		return "dnf5 is needed for dnf packages"
	}
	return ""
}

// Fedora 41 is the first release where dnf is dnf5. Older dnf has no --json
// on list, and neither do the other rpm distributions that still ship dnf 4.
func dnf5(o osRelease) bool {
	if o.ID != "fedora" {
		return false
	}
	n, err := strconv.Atoi(o.VersionID)
	return err == nil && n >= 41
}

func (Dnf) List(ctx context.Context) ([]Package, error) {
	out, err := runEnv(ctx, []string{"LC_ALL=C"}, "dnf", "list", "--installed", "--json")
	if err != nil {
		return nil, err
	}
	return parseDnfList(out)
}

// dnf5 has --json on list, not on repoquery.
func parseDnfList(data []byte) ([]Package, error) {
	var out struct {
		Installed []struct {
			Name string `json:"name"`
			Arch string `json:"arch"`
			EVR  string `json:"evr"`
		} `json:"installed_packages"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("dnf list: %w", err)
	}
	if out.Installed == nil {
		return nil, fmt.Errorf("dnf list: no installed_packages section")
	}
	var pkgs []Package
	for _, p := range out.Installed {
		if p.Name == "" || p.EVR == "" {
			continue
		}
		pkgs = append(pkgs, Package{Source: "dnf", Name: p.Name, Version: p.EVR})
	}
	sortByName(pkgs)
	return pkgs, nil
}

func (Dnf) Latest(_ context.Context, pkgs []Package) ([]Package, error) { return pkgs, nil }

func (Dnf) Deps(context.Context, Package) ([]Dep, error) { return nil, nil }

func (Dnf) Versions(context.Context, Package) ([]Release, error) { return nil, nil }
