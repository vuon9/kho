package cli

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path"
	"strings"

	"github.com/vuon9/kho/internal/image"
	"github.com/vuon9/kho/internal/project"
	"github.com/vuon9/kho/internal/vuln"
)

const (
	ruleImageEOL   = "kho/image-eol"
	ruleImageGone  = "kho/image-gone"
	ruleImageStale = "kho/image-stale"
	ruleUnread     = "kho/unread-lockfile"
)

const (
	levelError   = "error"
	levelWarning = "warning"
	levelNote    = "note"
)

// GitHub reads a finding's severity from a score, and OSV's word is all kho has.
// Each score sits inside the band GitHub gives that word.
var severityScore = map[int]string{
	vuln.Rank("CRITICAL"): "9.5",
	vuln.Rank("HIGH"):     "8.0",
	vuln.Rank("MODERATE"): "5.5",
	vuln.Rank("LOW"):      "2.0",
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool struct {
		Driver sarifDriver `json:"driver"`
	} `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string          `json:"id"`
	ShortDescription sarifText       `json:"shortDescription"`
	Help             sarifText       `json:"help"`
	HelpURI          string          `json:"helpUri,omitempty"`
	Properties       sarifProperties `json:"properties"`
}

type sarifProperties struct {
	Tags             []string `json:"tags"`
	SecuritySeverity string   `json:"security-severity,omitempty"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region struct {
			StartLine int `json:"startLine"`
		} `json:"region"`
	} `json:"physicalLocation"`
}

// GitHub reads paths from the top of the repository, while a report's paths start at
// the folder that was checked. dir is that folder: images are found from it, and
// lockfiles from the project's root, which can be above it.
func sarif(r Report, dir string) sarifLog {
	run := sarifRun{Results: []sarifResult{}}
	run.Tool.Driver = sarifDriver{Name: "kho", Version: r.Kho, InformationURI: "https://github.com/vuon9/kho", Rules: []sarifRule{}}
	ruled := map[string]bool{}
	add := func(rule sarifRule, level, message, file string, line int) {
		if !ruled[rule.ID] {
			ruled[rule.ID] = true
			rule.Properties.Tags = []string{"security"}
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, rule)
		}
		var at sarifLocation
		at.PhysicalLocation.ArtifactLocation.URI = (&url.URL{Path: file}).String()
		at.PhysicalLocation.Region.StartLine = max(line, 1)
		run.Results = append(run.Results, sarifResult{RuleID: rule.ID, Level: level, Message: sarifText{message}, Locations: []sarifLocation{at}})
	}

	lockfiles := project.RepoDir(r.Project.Root)
	lines := map[string]map[string]int{}
	for _, f := range r.Vulnerable {
		if lines[f.Lockfile] == nil {
			lines[f.Lockfile] = project.Lines(r.Project.Root, f.Lockfile)
		}
		for _, a := range f.Advisories {
			add(advisoryRule(a), levelError, vulnerableMessage(f, a), path.Join(lockfiles, f.Lockfile), lines[f.Lockfile][f.Name+"@"+f.Version])
		}
	}
	for _, lf := range r.Project.Lockfiles {
		if lf.Error != "" {
			add(plainRule(ruleUnread, "Lockfile kho could not read"), levelWarning,
				"kho could not read all of this lockfile, so packages in it were not checked: "+lf.Error, path.Join(lockfiles, lf.Path), 1)
		}
	}

	images := project.RepoDir(dir)
	for _, img := range r.Images {
		file := path.Join(images, img.File)
		switch {
		case img.State == image.EOL:
			message := img.Image + " is past its end of life"
			if !img.EOL.IsZero() {
				message = img.Image + " stopped getting fixes on " + img.EOL.Format("2006-01-02")
			}
			add(plainRule(ruleImageEOL, "Container image past its end of life"), levelError, message+". Move to a supported line.", file, img.Line)
		case img.State == image.Gone:
			add(plainRule(ruleImageGone, "Container image tag is gone"), levelError,
				"The registry no longer has "+img.Image+". Pick a tag that exists.", file, img.Line)
		// Without a digest in the file, stale is about the copy on the machine that ran
		// kho, and nothing in the repository can fix it.
		case img.State == image.Stale && img.Digest != "":
			add(plainRule(ruleImageStale, "Container image digest is behind its tag"), levelNote,
				img.Image+" pins an older build: "+img.Note+".", file, img.Line)
		}
	}
	return sarifLog{Schema: "https://json.schemastore.org/sarif-2.1.0.json", Version: "2.1.0", Runs: []sarifRun{run}}
}

func plainRule(id, title string) sarifRule {
	return sarifRule{ID: id, ShortDescription: sarifText{title}, Help: sarifText{title}}
}

func advisoryRule(a Advisory) sarifRule {
	help := a.ID
	if len(a.Aliases) > 0 {
		help += ", also known as " + strings.Join(a.Aliases, ", ")
	}
	return sarifRule{ID: a.ID, ShortDescription: sarifText{cmp.Or(a.Summary, a.ID)}, Help: sarifText{help + "\n" + a.URL}, HelpURI: a.URL,
		Properties: sarifProperties{SecuritySeverity: severityScore[vuln.Rank(a.Severity)]}}
}

func vulnerableMessage(f Finding, a Advisory) string {
	message := fmt.Sprintf("%s %s is vulnerable, ", f.Name, f.Version)
	if a.FixedIn == "" {
		message += "no fix yet."
	} else {
		message += "fixed in " + a.FixedIn + "."
	}
	if len(f.Via) > 0 {
		message += " It comes in via " + strings.Join(f.Via, " > ") + "."
	}
	if f.Fix != "" {
		message += "\nFix"
		if d := path.Dir(f.Lockfile); d != "." {
			message += ", in " + d
		}
		message += ": " + f.Fix
	}
	return message
}

// GitHub closes every alert a new upload leaves out, so a scan that could not ask OSV
// writes no file rather than one that looks clean.
func writeSarif(file string, r Report, dir string) error {
	if why := r.Errors[lookupOSV]; why != "" {
		return fmt.Errorf("wrote no SARIF, because advisories could not be read: %s", why)
	}
	data, err := json.MarshalIndent(sarif(r, dir), "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(file, append(data, '\n'), 0o644)
}
