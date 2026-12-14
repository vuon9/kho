package provider

import "strings"

// mise tools that endoflife.date also tracks. Parts is how many dot separated
// numbers make a cycle there: node and dotnet use one, python and go two.
// A tool missing here is reported as not covered rather than given another
// product's lifecycle.
var miseEOL = map[string]struct {
	product string
	parts   int
}{
	"bun":       {"bun", 1},
	"composer":  {"composer", 2},
	"deno":      {"deno", 2},
	"dotnet":    {"dotnet", 1},
	"elixir":    {"elixir", 2},
	"erlang":    {"erlang", 1},
	"go":        {"go", 2},
	"kubectl":   {"kubernetes", 2},
	"node":      {"nodejs", 1},
	"opentofu":  {"opentofu", 2},
	"php":       {"php", 2},
	"pnpm":      {"pnpm", 1},
	"python":    {"python", 2},
	"ruby":      {"ruby", 2},
	"rust":      {"rust", 2},
	"terraform": {"terraform", 2},
	"yarn":      {"yarn", 1},
}

// MiseLifeTarget returns the endoflife.date product and the installed
// version's cycle. No mapping, or a non-numeric prefix, means no claim.
func MiseLifeTarget(p Package) (product, cycle string, ok bool) {
	if p.Source != "mise" {
		return "", "", false
	}
	known, ok := miseEOL[p.Name]
	if !ok {
		return "", "", false
	}
	version := strings.TrimPrefix(strings.TrimSpace(p.Version), "v")
	fields := strings.Split(version, ".")
	if len(fields) < known.parts {
		return "", "", false
	}
	for _, part := range fields[:known.parts] {
		if !numeric(part) {
			return "", "", false
		}
	}
	return known.product, strings.Join(fields[:known.parts], "."), true
}
