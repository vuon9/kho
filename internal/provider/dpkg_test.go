package provider

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseDpkg(t *testing.T) {
	tests := []struct {
		id   string
		in   string
		want []Package
	}{
		{
			id: "source packages group binaries and use the source version",
			in: "installed\tanvil\t1.2.3-1\tanvil\t1.2.3-1\n" +
				"installed\tlibanvil\t1.2.3-1\tlibanvil0\t1.2.3-1\n" +
				"installed\tlibanvil\t1.2.3-1\tlibanvil-dev\t1.2.3-1\n",
			want: []Package{
				{Source: "dpkg", Name: "anvil", Version: "1.2.3-1", Binaries: []string{"anvil"}, OSVEcosystem: "Debian:12"},
				{Source: "dpkg", Name: "libanvil", Version: "1.2.3-1", Binaries: []string{"libanvil-dev", "libanvil0"}, OSVEcosystem: "Debian:12"},
			},
		},
		{
			id:   "a binNMU binary keeps its source version",
			in:   "installed\tanvil\t5.2.15-2\tanvil\t5.2.15-2+b13\n",
			want: []Package{{Source: "dpkg", Name: "anvil", Version: "5.2.15-2", Binaries: []string{"anvil"}, OSVEcosystem: "Debian:12"}},
		},
		{
			id: "two source versions are kept, each with its own binaries",
			in: "installed\tlinux-signed-amd64\t6.1.106-3\tlinux-image-new\t6.1.106-3\n" +
				"installed\tlinux-signed-amd64\t6.1.90-1\tlinux-image-old\t6.1.90-1\n",
			want: []Package{
				{Source: "dpkg", Name: "linux-signed-amd64", Version: "6.1.90-1", Binaries: []string{"linux-image-old"}, OSVEcosystem: "Debian:12"},
				{Source: "dpkg", Name: "linux-signed-amd64", Version: "6.1.106-3", Binaries: []string{"linux-image-new"}, OSVEcosystem: "Debian:12"},
			},
		},
		{
			id: "only installed rows count",
			in: "installed\tanvil\t1.2.3-1\tanvil\t1.2.3-1\n" +
				"config-files\told\t0.9-1\told\t0.9-1\n" +
				"unpacked\tpending\t1.0-1\tpending\t1.0-1\n",
			want: []Package{{Source: "dpkg", Name: "anvil", Version: "1.2.3-1", Binaries: []string{"anvil"}, OSVEcosystem: "Debian:12"}},
		},
		{
			id:   "a missing source name or version falls back to the binary's",
			in:   "installed\t\t\tlibanvil-extra\t2.0-1\n",
			want: []Package{{Source: "dpkg", Name: "libanvil-extra", Version: "2.0-1", Binaries: []string{"libanvil-extra"}, OSVEcosystem: "Debian:12"}},
		},
		{
			id: "an empty list is not an error",
			in: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			got, err := parseDpkg([]byte(tt.in), "Debian:12")
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestParseDpkgRejectsAForeignFormat(t *testing.T) {
	_, err := parseDpkg([]byte("installed\tanvil\t1.0\n"), "Debian:12")
	if err == nil || !strings.Contains(err.Error(), "want 5 fields") {
		t.Errorf("err = %v, want a field count error", err)
	}
}

func TestDpkgQueryUsesItsSourcePackageAndEcosystem(t *testing.T) {
	p := Package{Source: "dpkg", Name: "anvil", Version: "1.2.3-1", OSVEcosystem: "Debian:12"}
	q, ok := Query(p)
	if !ok || q.Ecosystem != "Debian:12" || q.Name != "anvil" || q.Version != "1.2.3-1" {
		t.Errorf("query = %+v, %v", q, ok)
	}
	if no, ok := Query(Package{Source: "dpkg", Name: "anvil", Version: "1.2.3-1"}); ok {
		t.Errorf("a dpkg package with no ecosystem was queried: %+v", no)
	}
}
