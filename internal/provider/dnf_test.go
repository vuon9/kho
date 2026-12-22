package provider

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/vuon9/kho/internal/vuln"
)

func TestParseDnfList(t *testing.T) {
	tests := []struct {
		id   string
		in   string
		want []Package
	}{
		{
			id: "packages come out sorted, with epoch, version and release kept",
			in: `{"installed_packages":[
				{"name":"libanvil","arch":"x86_64","evr":"2.4.1-3.fc45","repository":"abc"},
				{"name":"anvil","arch":"x86_64","evr":"1:0.9.2-1.fc45","repository":"abc"}]}`,
			want: []Package{
				{Source: "dnf", Name: "anvil", Version: "1:0.9.2-1.fc45"},
				{Source: "dnf", Name: "libanvil", Version: "2.4.1-3.fc45"},
			},
		},
		{
			id:   "a row without a name or version is not a package",
			in:   `{"installed_packages":[{"name":"anvil","arch":"noarch","evr":"1.0-1.fc45"},{"name":"","evr":"1.0"},{"name":"blank","evr":""}]}`,
			want: []Package{{Source: "dnf", Name: "anvil", Version: "1.0-1.fc45"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			got, err := parseDnfList([]byte(tt.in))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestParseDnfListRejectsGarbage(t *testing.T) {
	if _, err := parseDnfList([]byte("not json")); err == nil || !strings.Contains(err.Error(), "dnf list") {
		t.Errorf("err = %v, want a dnf list error", err)
	}
	if _, err := parseDnfList([]byte(`{"installierte_pakete":[]}`)); err == nil || !strings.Contains(err.Error(), "no installed_packages section") {
		t.Errorf("err = %v, want a missing section error", err)
	}
}

func TestScanDnf(t *testing.T) {
	const available = `[
		{"name":"FEDORA-2099-aa","type":"security","severity":"Important","nevra":"lib-anvil-1:4.0.4-1.fc45.x86_64","buildtime":1797724800},
		{"name":"FEDORA-2099-aa","type":"security","severity":"Important","nevra":"lib-anvil-1:4.0.4-1.fc45.i686","buildtime":1797724800},
		{"name":"FEDORA-2099-aa","type":"security","severity":"Important","nevra":"bramble-2.0-1.fc45.noarch","buildtime":1797724800},
		{"name":"FEDORA-2099-bb","type":"security","severity":"None","nevra":"widget-0.9-1.fc45.x86_64","buildtime":1797724800}]`
	installed := []vuln.Query{
		{Ecosystem: vuln.Fedora, Name: "lib-anvil", Version: "1:4.0.3-1.fc45"},
		{Ecosystem: vuln.Fedora, Name: "widget", Version: "1.0-1.fc45"},
	}
	tests := []struct {
		id, available, installed string
		fixed                    map[string]string
		noData                   bool
	}{
		{"a package older than the fixed build is a finding, once", available, "[]",
			map[string]string{installed[0].Key(): "1:4.0.4-1.fc45", installed[1].Key(): ""}, false},
		{"nothing available, with advisories already applied, is a clean answer", "[]", available,
			map[string]string{installed[0].Key(): "", installed[1].Key(): ""}, false},
		{"no advisory at all is no answer", "[]", "[]", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			bin := t.TempDir()
			t.Setenv("PATH", bin)
			script := "#!/bin/sh\ncase \"$4\" in\n--available) echo '" + tt.available + "' ;;\n--installed) echo '" + tt.installed + "' ;;\nesac\n"
			if err := os.WriteFile(filepath.Join(bin, "dnf"), []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			hits, advisories, err := ScanDnf(t.Context(), installed)
			if err != nil {
				t.Fatal(err)
			}
			if (hits == nil) != tt.noData {
				t.Fatalf("hits = %v, want no data %v", hits, tt.noData)
			}
			for key, want := range tt.fixed {
				got := ""
				if ids := hits[key]; len(ids) == 1 {
					a := advisories[ids[0]]
					got = a.FixedAfter(installed[0].Version)
					if a.ID != "FEDORA-2099-aa" || a.Severity != "HIGH" {
						t.Errorf("%s: advisory %+v", key, a)
					}
				} else if len(ids) > 1 {
					t.Errorf("%s: %d hits, want at most 1", key, len(ids))
				}
				if got != want {
					t.Errorf("%s: fixed in %q, want %q", key, got, want)
				}
			}
		})
	}
}

func TestSplitNEVRA(t *testing.T) {
	tests := []struct {
		in, name, evr string
		ok            bool
	}{
		{"openssl-libs-1:4.0.3-1.fc45.x86_64", "openssl-libs", "1:4.0.3-1.fc45", true},
		{"bash-5.3.15-2.fc45.noarch", "bash", "5.3.15-2.fc45", true},
		{"bash", "", "", false},
		{"bash-5.x86_64", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			name, evr, ok := splitNEVRA(tt.in)
			if name != tt.name || evr != tt.evr || ok != tt.ok {
				t.Errorf("got %q %q %v", name, evr, ok)
			}
		})
	}
}
