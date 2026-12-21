package provider

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestAgeNote(t *testing.T) {
	at := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	const tail = "; a bad release may not be reported yet"
	tests := []struct {
		id        string
		published time.Time
		want      string
	}{
		{"hours old", at.Add(-6 * time.Hour), "published 6 hours ago" + tail},
		{"just inside the limit", at.Add(-VeryNew + time.Second), "published 2 days ago" + tail},
		{"at the limit is quiet", at.Add(-VeryNew), ""},
		{"no date is said, not hidden", time.Time{}, "publish date unknown"},
		{"a date ahead of this clock is new", at.Add(time.Hour), "published less than an hour ago" + tail},
		{"minutes old", at.Add(-5 * time.Minute), "published less than an hour ago" + tail},
		{"one hour old", at.Add(-time.Hour), "published 1 hour ago" + tail},
		{"47 hours old", at.Add(-47 * time.Hour), "published 47 hours ago" + tail},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			if got := AgeNote(tt.published, at); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

type answers map[string]string

func (a answers) RoundTrip(r *http.Request) (*http.Response, error) {
	body, ok := a[r.URL.String()]
	code := http.StatusOK
	if !ok {
		code = http.StatusNotFound
	}
	return &http.Response{StatusCode: code, Status: http.StatusText(code), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func TestGoVersionsCarryDates(t *testing.T) {
	old := httpClient
	t.Cleanup(func() { httpClient = old })
	base := "https://proxy.golang.org/example.com/!tidy/@v/"
	httpClient = &http.Client{Transport: answers{
		base + "list":        "v1.0.0\nv1.1.0\n",
		base + "v1.1.0.info": `{"Version":"v1.1.0","Time":"2026-11-03T06:00:00Z"}`,
	}}
	got, err := GoBin{}.Versions(context.Background(), Package{Source: "go", Name: "tidy", Origin: "example.com/Tidy"})
	if err != nil {
		t.Fatal(err)
	}
	want := []Release{
		{Version: "v1.1.0", Date: time.Date(2026, 11, 3, 6, 0, 0, 0, time.UTC), URL: "https://pkg.go.dev/example.com/Tidy@v1.1.0"},
		{Version: "v1.0.0", URL: "https://pkg.go.dev/example.com/Tidy@v1.0.0"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestNpmVersionsWithoutARepository(t *testing.T) {
	dir := t.TempDir()
	script := `#!/bin/sh
case " $* " in
*" name "*) echo '{"name":"quill","time":{"1.0.0":"2026-11-03T06:00:00Z"}}' ;;
*) echo '{"1.0.0":"2026-11-03T06:00:00Z"}' ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "npm"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	got, err := Npm{}.Versions(context.Background(), Package{Source: "npm", Name: "quill"})
	if err != nil {
		t.Fatal(err)
	}
	want := []Release{{Version: "1.0.0", Date: time.Date(2026, 11, 3, 6, 0, 0, 0, time.UTC), URL: "https://www.npmjs.com/package/quill/v/1.0.0"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}
