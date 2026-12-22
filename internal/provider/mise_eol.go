package provider

import "strings"

// miseEOL maps mise tools to the product endoflife.date tracks. Cycle widths
// vary there, so the registry matches the installed version to the page's
// own cycle names. A tool missing here is reported as not covered rather than
// given another product's lifecycle.
var miseEOL = map[string]string{
	"ansible-core": "ansible-core",
	"argocd":       "argo-cd",
	"bun":          "bun",
	"composer":     "composer",
	"consul":       "consul",
	"deno":         "deno",
	"dotnet":       "dotnet",
	"elixir":       "elixir",
	"erlang":       "erlang",
	"etcd":         "etcd",
	"flux2":        "flux",
	"go":           "go",
	"gradle":       "gradle",
	"groovy":       "apache-groovy",
	"istioctl":     "istio",
	"julia":        "julia",
	"kotlin":       "kotlin",
	"kubectl":      "kubernetes",
	"lua":          "lua",
	"maven":        "apache-maven",
	"node":         "nodejs",
	"nomad":        "nomad",
	"opentofu":     "opentofu",
	"packer":       "hashicorp-packer",
	"perl":         "perl",
	"php":          "php",
	"pnpm":         "pnpm",
	"postgres":     "postgresql",
	"python":       "python",
	"redis":        "redis",
	"ruby":         "ruby",
	"rust":         "rust",
	"scala":        "scala",
	"spark":        "apache-spark",
	"sqlite":       "sqlite",
	"terraform":    "terraform",
	"tomcat":       "tomcat",
	"traefik":      "traefik",
	"vault":        "hashicorp-vault",
	"yarn":         "yarn",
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
