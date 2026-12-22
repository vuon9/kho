package provider

import (
	"context"
	"slices"
	"strings"
)

const notInstalledHere = "not installed on this machine, so there is no version to check"

// A Brewfile names packages, not versions, so each one takes the version this
// machine has. brew is never asked about a name with a slash that is not
// installed: that would make it fetch a stranger's tap and run its code.
func fillBrewfile(ctx context.Context, pkgs []Package) {
	unknown := func(why string) {
		for i := range pkgs {
			pkgs[i].Note = noteLatestUnknown + ": " + why
		}
	}
	if why := (Brew{}).Missing(); why != "" {
		unknown(why)
		return
	}
	installed, err := Brew{}.List(ctx)
	if err != nil {
		unknown(err.Error())
		return
	}
	absent := map[string][]string{}
	for i := range pkgs {
		p := &pkgs[i]
		at := slices.IndexFunc(installed, func(q Package) bool {
			tap := strings.TrimSuffix(strings.TrimSuffix(p.Name, brewShortName(p.Name)), "/")
			return q.Source == p.Source && q.Name == brewShortName(p.Name) && (tap == "" || strings.EqualFold(q.Origin, tap))
		})
		if at < 0 {
			p.Note = noteNoLock + ": " + notInstalledHere
			if !strings.Contains(p.Name, "/") {
				absent[p.Source] = append(absent[p.Source], p.Name)
			}
			continue
		}
		q := installed[at]
		p.Version, p.Latest, p.Outdated, p.Pinned = q.Version, q.Latest, q.Outdated, q.Pinned
		p.Origin, p.Desc, p.Homepage, p.Repo, p.Note = q.Origin, q.Desc, q.Homepage, q.Repo, q.Note
	}
	for source, names := range absent {
		found, err := brewLookup(ctx, source, names)
		if err != nil {
			continue
		}
		for i := range pkgs {
			for _, q := range found {
				if pkgs[i].Version == "" && pkgs[i].Source == source && pkgs[i].Name == q.Name {
					pkgs[i].Latest, pkgs[i].Desc, pkgs[i].Homepage, pkgs[i].Repo = q.Latest, q.Desc, q.Homepage, q.Repo
				}
			}
		}
	}
}
