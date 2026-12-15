package provider

import "strings"

// miseEOL maps mise tools to the product endoflife.date tracks. Cycle widths
// vary there, so the registry matches the installed version to the page's
// own cycle names. A tool missing here is reported as not covered rather than
// given another product's lifecycle.
var miseEOL = map[string]string{
	"bun":       "bun",
	"composer":  "composer",
	"deno":      "deno",
	"dotnet":    "dotnet",
	"elixir":    "elixir",
	"erlang":    "erlang",
	"go":        "go",
	"kubectl":   "kubernetes",
	"node":      "nodejs",
	"opentofu":  "opentofu",
	"php":       "php",
	"pnpm":      "pnpm",
	"python":    "python",
	"ruby":      "ruby",
	"rust":      "rust",
	"terraform": "terraform",
	"yarn":      "yarn",
}

// MiseLifeTarget returns the endoflife.date product for a mise tool and the
// installed version to match against its cycles. No mapping, or a version
// without a numeric prefix, means no claim.
func MiseLifeTarget(p Package) (product, version string, ok bool) {
	if p.Source != "mise" {
		return "", "", false
	}
	product, ok = miseEOL[p.Name]
	if !ok {
		return "", "", false
	}
	version = strings.TrimPrefix(strings.TrimSpace(p.Version), "v")
	if version == "" || version[0] < '0' || version[0] > '9' {
		return "", "", false
	}
	return product, version, true
}
