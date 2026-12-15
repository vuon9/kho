package provider

import "testing"

func TestMiseLifeTarget(t *testing.T) {
	tests := []struct {
		id             string
		p              Package
		product, cycle string
		ok             bool
	}{
		{"node maps to nodejs and keeps its version", Package{Source: "mise", Name: "node", Version: "22.11.0"}, "nodejs", "22.11.0", true},
		{"python keeps the version for the registry to match", Package{Source: "mise", Name: "python", Version: "3.12.4"}, "python", "3.12.4", true},
		{"a leading v is not part of the version", Package{Source: "mise", Name: "go", Version: "v1.24.2"}, "go", "1.24.2", true},
		{"dotnet keeps the version for the registry to match", Package{Source: "mise", Name: "dotnet", Version: "8.0.10"}, "dotnet", "8.0.10", true},
		{"kubectl follows the kubernetes product", Package{Source: "mise", Name: "kubectl", Version: "v1.34.1"}, "kubernetes", "1.34.1", true},
		{"a tool endoflife.date does not track has no claim", Package{Source: "mise", Name: "helm", Version: "3.16.0"}, "", "", false},
		{"a non-numeric version has no claim", Package{Source: "mise", Name: "python", Version: "latest"}, "", "", false},
		{"an empty version has no claim", Package{Source: "mise", Name: "python", Version: ""}, "", "", false},
		{"another source never matches", Package{Source: "npm", Name: "node", Version: "22.11.0"}, "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			product, cycle, ok := MiseLifeTarget(tt.p)
			if product != tt.product || cycle != tt.cycle || ok != tt.ok {
				t.Errorf("MiseLifeTarget(%+v) = %q, %q, %v; want %q, %q, %v", tt.p, product, cycle, ok, tt.product, tt.cycle, tt.ok)
			}
		})
	}
}
