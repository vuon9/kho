package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/vuon9/kho/internal/image"
	"github.com/vuon9/kho/internal/project"
	"github.com/vuon9/kho/internal/provider"
	"github.com/vuon9/kho/internal/vuln"
)

func TestSarif(t *testing.T) {
	top := t.TempDir()
	t.Setenv("HOME", filepath.Dir(top))
	root := filepath.Join(top, "my app")
	for _, dir := range []string{filepath.Join(top, ".git"), root} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	lock := "{\n  \"packages\": {\n    \"node_modules/bramble\": {\n      \"version\": \"22.12.0\"\n    }\n  }\n}\n"
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(lock), 0o644); err != nil {
		t.Fatal(err)
	}
	report := func(findings []Finding, lockfiles []LockfileReport, images ...image.Ref) Report {
		return Report{Kho: "v9.9.9", Vulnerable: findings, Images: images, Project: &ProjectReport{Root: root, Lockfiles: lockfiles}}
	}
	bramble := Finding{Source: "npm", Name: "bramble", Version: "22.12.0", Lockfile: "package-lock.json", Via: []string{"thicket"},
		Fix: "npm update bramble", Advisories: []Advisory{{ID: "GHSA-test", Severity: "HIGH", Summary: "ReDoS", FixedIn: "24.3.0", URL: "https://example.com/GHSA-test"}}}
	unfixed := Finding{Source: "npm", Name: "inkwell", Version: "9.0.2", Lockfile: "package-lock.json", Advisories: []Advisory{{ID: "GHSA-none"}}}

	type row struct {
		Rule, Level, Message, File, Severity string
		Line                                 int
	}
	tests := []struct {
		id     string
		report Report
		want   []row
	}{
		{"a vulnerable package is on its version line, with its path from the repository", report([]Finding{bramble}, nil),
			[]row{{"GHSA-test", "error", "bramble 22.12.0 is vulnerable, fixed in 24.3.0. It comes in via thicket.\nFix: npm update bramble", "my%20app/package-lock.json", "8.0", 4}}},
		{"no severity, no fix and no known line still make a finding", report([]Finding{unfixed}, nil),
			[]row{{"GHSA-none", "error", "inkwell 9.0.2 is vulnerable, no fix yet.", "my%20app/package-lock.json", "", 1}}},
		{"an unread lockfile is named, so it doesn't look clean", report(nil, []LockfileReport{{Path: "yarn.lock", Error: "bad"}, {Path: "package-lock.json"}}),
			[]row{{ruleUnread, "warning", "kho could not read all of this lockfile, so packages in it were not checked: bad", "my%20app/yarn.lock", "", 1}}},
		{"images past their line, gone, or behind their digest", report(nil, nil,
			image.Ref{Image: "python:3.9", File: "Dockerfile", Line: 2, State: image.EOL, EOL: clock},
			image.Ref{Image: "node:0", File: "Dockerfile", Line: 3, State: image.Gone},
			image.Ref{Image: "redis:8@sha256:aa", Digest: "sha256:aa", File: "compose.yml", Line: 5, State: image.Stale, Note: "the tag now points at sha256:bb"}),
			[]row{
				{ruleImageEOL, "error", "python:3.9 stopped getting fixes on 2026-11-03. Move to a supported line.", "my%20app/Dockerfile", "", 2},
				{ruleImageGone, "error", "The registry no longer has node:0. Pick a tag that exists.", "my%20app/Dockerfile", "", 3},
				{ruleImageStale, "note", "redis:8@sha256:aa pins an older build: the tag now points at sha256:bb.", "my%20app/compose.yml", "", 5},
			}},
		{"a stale local copy, a fresh image and an unknown one are not findings", report(nil, nil,
			image.Ref{Image: "node:22", Tag: "22", State: image.Stale}, image.Ref{Image: "node:24", State: image.Fresh}, image.Ref{Image: "x", State: image.Unknown}), nil},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			run := sarif(tt.report, root).Runs[0]
			severity := map[string]string{}
			for _, r := range run.Tool.Driver.Rules {
				if r.ShortDescription.Text == "" {
					t.Errorf("rule %s has no title", r.ID)
				}
				severity[r.ID] = r.Properties.SecuritySeverity
			}
			var got []row
			for _, r := range run.Results {
				at := r.Locations[0].PhysicalLocation
				got = append(got, row{r.RuleID, r.Level, r.Message.Text, at.ArtifactLocation.URI, severity[r.RuleID], at.Region.StartLine})
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestCheckWritesSarif(t *testing.T) {
	scan := project.Scan{Root: "/work/app", Projects: []project.Project{{Lockfiles: []project.Lockfile{
		{Path: "uv.lock", Manager: "uv", Packages: []provider.Package{{Source: "uv", Name: "bramble", Version: "22.12.0", Lockfile: "uv.lock"}}},
	}}}}
	hits := map[string][]string{"bramble": {redos.ID}}

	t.Run("a clean project writes an empty list, so GitHub closes old alerts", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "kho.sarif")
		got, _ := projectKho(t, scan, nil, "check", "--project", "--sarif", file)
		data, err := os.ReadFile(file)
		if got.code != ExitOK || err != nil || !strings.Contains(string(data), `"results": []`) {
			t.Errorf("exit %d, %v, %s", got.code, err, data)
		}
	})
	t.Run("findings are written beside the report, and the exit code stays", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "kho.sarif")
		got, _ := projectKho(t, scan, hits, "check", "--project", "--json", "--sarif", file)
		var r Report
		if err := json.Unmarshal([]byte(got.out), &r); err != nil || got.code != ExitAtRisk {
			t.Errorf("exit %d, %v", got.code, err)
		}
		if data, _ := os.ReadFile(file); !strings.Contains(string(data), `"ruleId": "GHSA-test"`) {
			t.Errorf("wrote %s", data)
		}
	})
	t.Run("a failed OSV lookup writes nothing, since GitHub would close every alert", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "kho.sarif")
		r := Report{Errors: map[string]string{lookupOSV: "down"}, Project: &ProjectReport{}}
		err := writeSarif(file, r, ".")
		if _, statErr := os.Stat(file); err == nil || statErr == nil {
			t.Errorf("error %v, stat %v", err, statErr)
		}
	})
	t.Run("the machine has no files to point at", func(t *testing.T) {
		if got := kho(t, nil, nil, nil, "check", "--sarif", "kho.sarif"); got.code != ExitUsage {
			t.Errorf("exit %d", got.code)
		}
	})
}

func TestSeverityScoresFollowOSVWords(t *testing.T) {
	for word, want := range map[string]string{"CRITICAL": "9.5", "HIGH": "8.0", "MODERATE": "5.5", "MEDIUM": "5.5", "LOW": "2.0", "": ""} {
		if got := severityScore[vuln.Rank(word)]; got != want {
			t.Errorf("%q scores %q, want %q", word, got, want)
		}
	}
}
