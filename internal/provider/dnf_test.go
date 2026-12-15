package provider

import (
	"reflect"
	"strings"
	"testing"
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
