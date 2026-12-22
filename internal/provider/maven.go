package provider

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/vuon9/kho/internal/vuln"
)

// Google publishes its Android libraries only in its own repository.
func mavenMetadataURL(name string) string {
	group, artifact, ok := strings.Cut(name, ":")
	if !ok || group == "" || artifact == "" {
		return ""
	}
	repo := mavenRepo
	for _, prefix := range []string{"androidx.", "com.android.", "com.google.android.", "com.google.firebase."} {
		if strings.HasPrefix(group+".", prefix) {
			repo = googleRepo
		}
	}
	return repo + "/" + segments(strings.ReplaceAll(group, ".", "/")) + "/" + segments(artifact) + "/maven-metadata.xml"
}

func listedVersions(ctx context.Context, p Package) ([]string, error) {
	u := latestURL(p)
	if Ecosystem(p) == vuln.NuGet {
		var index struct{ Versions []string }
		err := getJSON(ctx, u, nil, &index)
		return index.Versions, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", u, resp.Status)
	}
	return parseMavenMetadata(io.LimitReader(resp.Body, 16<<20))
}

func parseMavenMetadata(r io.Reader) ([]string, error) {
	var doc struct {
		Versions []string `xml:"versioning>versions>version"`
	}
	if err := xml.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("maven-metadata.xml: %w", err)
	}
	return doc.Versions, nil
}

var (
	preRelease = regexp.MustCompile(`(?i)(alpha|beta|snapshot|preview|incubating|nightly|dev|eap|[-.](rc|cr|m|ea|pre|b)[-.]?\d*($|[-.+]))`)
	flavor     = regexp.MustCompile(`^\d[\d.]*-([A-Za-z]\w*)$`)
)

func flavorOf(v string) string {
	if m := flavor.FindStringSubmatch(v); m != nil && !preRelease.MatchString(v) {
		return m[1]
	}
	return ""
}

// MavenBuild names the installed build of a version. An advisory can give a
// fix as 32.0.0-android to a project on 31.1-jre.
func MavenBuild(version, installed string) string {
	from, to := flavorOf(version), flavorOf(installed)
	if from == "" || to == "" {
		return version
	}
	return strings.TrimSuffix(version, from) + to
}

// newestLike is the newest stable version of the same build: Guava publishes
// each release as 33.0.0-jre and 33.0.0-android. Some old Maven artifacts are
// versioned by date, as in 20030203.000550, which would sort after 2.18.0.
func newestLike(versions []string, installed string) string {
	dated := func(v string) bool {
		first, _, _ := strings.Cut(v, ".")
		n, err := strconv.Atoi(first)
		return err == nil && n >= 19900101
	}
	best := ""
	for _, v := range versions {
		if v == "" || v[0] < '0' || v[0] > '9' || preRelease.MatchString(v) ||
			!strings.EqualFold(flavorOf(v), flavorOf(installed)) || dated(v) && !dated(installed) {
			continue
		}
		if best == "" || vuln.Compare(v, best) > 0 {
			best = v
		}
	}
	return best
}
