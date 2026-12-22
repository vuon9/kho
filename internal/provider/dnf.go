package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vuon9/kho/internal/vuln"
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

// ScanDnf reads Fedora's own advisories, which name the packages and versions
// that carry a security fix. No answer at all, a nil map, means dnf has no
// advisory data, as on a machine with no updates repository.
func ScanDnf(ctx context.Context, queries []vuln.Query) (map[string][]string, map[string]vuln.Advisory, error) {
	list := func(which string) ([]dnfAdvisory, error) {
		out, err := runEnv(ctx, []string{"LC_ALL=C"}, "dnf", "advisory", "list", "--security", which, "--json")
		if err != nil {
			return nil, err
		}
		var found []dnfAdvisory
		if err := json.Unmarshal(out, &found); err != nil {
			return nil, fmt.Errorf("dnf advisory list: %w", err)
		}
		return found, nil
	}
	found, err := list("--available")
	if err != nil {
		return nil, nil, err
	}
	if len(found) == 0 {
		// An up to date machine still lists the advisories it has applied.
		if applied, err := list("--installed"); err != nil || len(applied) == 0 {
			return nil, nil, err
		}
	}
	hits, advisories := matchDnf(found, queries)
	return hits, advisories, nil
}

type dnfAdvisory struct {
	Name     string `json:"name"`
	Severity string `json:"severity"`
	NEVRA    string `json:"nevra"`
	Built    int64  `json:"buildtime"`
}

func matchDnf(found []dnfAdvisory, queries []vuln.Query) (map[string][]string, map[string]vuln.Advisory) {
	hits, advisories := map[string][]string{}, map[string]vuln.Advisory{}
	byName := map[string][]vuln.Query{}
	for _, q := range queries {
		hits[q.Key()] = nil
		byName[q.Name] = append(byName[q.Name], q)
	}
	for _, f := range found {
		name, evr, ok := splitNEVRA(f.NEVRA)
		if !ok {
			continue
		}
		for _, q := range byName[name] {
			// An advisory lists every package it updates, and each has its own
			// fixed version.
			key := "dnf/" + name + "@" + evr + "/" + f.Name
			if vuln.CompareFor(vuln.Fedora, evr, q.Version) <= 0 || slices.Contains(hits[q.Key()], key) {
				continue
			}
			hits[q.Key()] = append(hits[q.Key()], key)
			advisories[key] = vuln.Advisory{ID: f.Name, Severity: dnfSeverity(f.Severity), Summary: "Fedora security update",
				Published: time.Unix(f.Built, 0).UTC(), Package: name, Ranges: []vuln.Range{{Introduced: "0"}, {Fixed: evr}}}
		}
	}
	return hits, advisories
}

// Fedora's Important is what OSV calls HIGH.
func dnfSeverity(s string) string {
	switch s = strings.ToUpper(s); s {
	case "IMPORTANT":
		return "HIGH"
	case "CRITICAL", "MODERATE", "LOW":
		return s
	}
	return ""
}

// As in openssl-libs-1:4.0.3-1.fc45.x86_64. A name can hold dashes, a version
// and a release can't.
func splitNEVRA(s string) (name, evr string, ok bool) {
	arch := strings.LastIndexByte(s, '.')
	if arch < 0 {
		return "", "", false
	}
	s = s[:arch]
	release := strings.LastIndexByte(s, '-')
	if release < 0 {
		return "", "", false
	}
	version := strings.LastIndexByte(s[:release], '-')
	if version <= 0 {
		return "", "", false
	}
	return s[:version], s[version+1:], true
}
