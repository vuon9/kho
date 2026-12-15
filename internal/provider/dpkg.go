package provider

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/vuon9/kho/internal/vuln"
)

type Dpkg struct{}

func (Dpkg) Name() string    { return "dpkg" }
func (Dpkg) Applies() bool   { return hostOS().family() == "dpkg" }
func (Dpkg) Missing() string { return notOnPath("dpkg-query") }

const dpkgFormat = "${db:Status-Status}\t${source:Package}\t${source:Version}\t${binary:Package}\t${Version}\n"

func (Dpkg) List(ctx context.Context) ([]Package, error) {
	out, err := run(ctx, "dpkg-query", "-W", "-f="+dpkgFormat)
	if err != nil {
		return nil, err
	}
	return parseDpkg(out, hostOS().osv())
}

// parseDpkg groups installed binaries by their source package and source
// version. OSV names the source package, which is not always the binary, and
// the source version is not always the binary's: a rebuild like 5.2.15-2+b13
// belongs to source version 5.2.15-2.
func parseDpkg(data []byte, ecosystem string) ([]Package, error) {
	type key struct{ name, version string }
	type source struct {
		binaries []string
	}
	groups := map[key]*source{}
	for i, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 5 {
			return nil, fmt.Errorf("dpkg-query line %d: want 5 fields, got %d", i+1, len(fields))
		}
		status, srcName, srcVersion, binName, binVersion := fields[0], fields[1], fields[2], fields[3], fields[4]
		if status != "installed" || binName == "" {
			continue
		}
		if srcName == "" {
			srcName = binName
		}
		if srcVersion == "" {
			srcVersion = binVersion
		}
		k := key{srcName, srcVersion}
		s, ok := groups[k]
		if !ok {
			s = &source{}
			groups[k] = s
		}
		if !slices.Contains(s.binaries, binName) {
			s.binaries = append(s.binaries, binName)
		}
	}
	keys := slices.SortedFunc(maps.Keys(groups), func(a, b key) int {
		return cmp.Or(strings.Compare(a.name, b.name), vuln.CompareDpkg(a.version, b.version))
	})
	var pkgs []Package
	for _, k := range keys {
		s := groups[k]
		if k.version == "" {
			continue
		}
		sort.Strings(s.binaries)
		p := Package{Source: "dpkg", Name: k.name, Version: k.version, Binaries: s.binaries, OSVEcosystem: ecosystem}
		pkgs = append(pkgs, p)
	}
	return pkgs, nil
}

func (Dpkg) Latest(_ context.Context, pkgs []Package) ([]Package, error) { return pkgs, nil }

func (Dpkg) Deps(context.Context, Package) ([]Dep, error) { return nil, nil }

func (Dpkg) Versions(context.Context, Package) ([]Release, error) { return nil, nil }
