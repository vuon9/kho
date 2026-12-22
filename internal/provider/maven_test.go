package provider

import (
	"reflect"
	"strings"
	"testing"
)

func TestNewestLike(t *testing.T) {
	tests := []struct {
		id        string
		versions  []string
		installed string
		want      string
	}{
		{"pre-releases never win", []string{"1.0.0", "1.1.0", "2.0.0-rc1", "2.0-M3", "2.0.0-beta.2", "2.0.0.Alpha1", "2.0-SNAPSHOT"}, "1.0.0", "1.1.0"},
		{"a jre build is compared with jre builds", []string{"32.0.0-jre", "33.0.0-android", "33.0.0-jre", "34.0.0"}, "32.0.0-jre", "33.0.0-jre"},
		{"a plain build is not offered a flavor", []string{"32.0.0", "33.0.0-android"}, "32.0.0", "32.0.0"},
		{"dates are not versions", []string{"2.11.0", "2.18.0", "20030203.000550"}, "2.11.0", "2.18.0"},
		{"dates stay dates when that is what is installed", []string{"20231013", "20240303"}, "20231013", "20240303"},
		{"a .Final suffix is a release", []string{"4.1.100.Final", "4.1.118.Final"}, "4.1.100.Final", "4.1.118.Final"},
		{"a name is not a version", []string{"r09", "1.0"}, "1.0", "1.0"},
		{"nothing stable leaves it unknown", []string{"1.0-rc1"}, "1.0-rc1", ""},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			if got := newestLike(tt.versions, tt.installed); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestMavenMetadataURL(t *testing.T) {
	for name, want := range map[string]string{
		"com.acme:ledger":        "https://repo1.maven.org/maven2/com/acme/ledger/maven-metadata.xml",
		"androidx.core:core-ktx": "https://dl.google.com/dl/android/maven2/androidx/core/core-ktx/maven-metadata.xml",
		"com.acme:../x?y":        "https://repo1.maven.org/maven2/com/acme/%2E%2E/x%3Fy/maven-metadata.xml",
		"ledger":                 "",
	} {
		if got := mavenMetadataURL(name); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

func TestParseMavenMetadata(t *testing.T) {
	got, err := parseMavenMetadata(strings.NewReader(`<metadata><versioning><release>1.1</release><versions><version>1.0</version><version>1.1</version></versions></versioning></metadata>`))
	if err != nil || !reflect.DeepEqual(got, []string{"1.0", "1.1"}) {
		t.Errorf("got %q %v", got, err)
	}
	if _, err := parseMavenMetadata(strings.NewReader("<html>")); err == nil {
		t.Error("a page that is not metadata was read")
	}
}
