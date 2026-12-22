package project

import (
	"encoding/xml"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/vuon9/kho/internal/provider"
)

// partial comes back with the packages a file does name, when it can't name
// everything the project uses.
type partial string

func (p partial) Error() string { return string(p) }

const (
	gradleLock    = "gradle.lockfile"
	gradleCatalog = "libs.versions.toml"
	mavenPom      = "pom.xml"
)

// Each line is group:artifact:version=configurations. The lockfile doesn't
// say what is direct, so every package counts as direct.
func readGradleLock(dir, name string) ([]provider.Package, error) {
	data, err := readFile(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	var pkgs []provider.Package
	for line := range strings.Lines(string(data)) {
		coords, configs, ok := strings.Cut(strings.TrimSpace(line), "=")
		parts := strings.Split(coords, ":")
		if !ok || strings.HasPrefix(coords, "#") || len(parts) != 3 {
			continue
		}
		dev := !slices.ContainsFunc(strings.Split(configs, ","), func(c string) bool {
			return !strings.Contains(strings.ToLower(c), "test")
		})
		pkgs = append(pkgs, provider.Package{Name: parts[0] + ":" + parts[1], Version: parts[2], Dev: dev})
	}
	return pkgs, nil
}

func readGradle(dir, name string) ([]provider.Package, error) {
	if name == gradleCatalog {
		return readGradleCatalog(dir, name)
	}
	return readGradleLock(dir, name)
}

func readGradleCatalog(dir, name string) ([]provider.Package, error) {
	var catalog struct {
		Versions  map[string]any
		Libraries map[string]any
	}
	if _, err := decodeTOML(filepath.Join(dir, name), &catalog); err != nil {
		return nil, err
	}
	var pkgs []provider.Package
	unknown := 0
	for _, lib := range catalog.Libraries {
		var coords, version string
		switch l := lib.(type) {
		case string:
			parts := strings.Split(l, ":")
			if len(parts) == 3 {
				coords, version = parts[0]+":"+parts[1], parts[2]
			}
		case map[string]any:
			coords, _ = l["module"].(string)
			if group, ok := l["group"].(string); ok {
				artifact, _ := l["name"].(string)
				coords = group + ":" + artifact
			}
			version = catalogVersion(l["version"], catalog.Versions)
		}
		if coords == "" || !exactVersion(version) {
			unknown++
			continue
		}
		pkgs = append(pkgs, provider.Package{Name: coords, Version: version})
	}
	return pkgs, directOnly("run gradle dependencies --write-locks with dependency locking on to list the rest", unknown)
}

// A version is a string, a reference to the versions table, or a rich version,
// where strictly wins over require and prefer.
func catalogVersion(v any, versions map[string]any) string {
	switch v := v.(type) {
	case string:
		return v
	case map[string]any:
		if ref, ok := v["ref"].(string); ok {
			return catalogVersion(versions[ref], nil)
		}
		for _, k := range []string{"strictly", "require", "prefer"} {
			if s, ok := v[k].(string); ok {
				return s
			}
		}
	}
	return ""
}

// A range, a wildcard and an unfilled ${property} name no single version.
func exactVersion(v string) bool {
	return v != "" && !strings.ContainsAny(v, "[](),+*$ ") && !strings.HasPrefix(strings.ToLower(v), "latest")
}

func directOnly(advice string, unknown int) error {
	why := "names direct dependencies only"
	if unknown > 0 {
		noun := "dependencies have"
		if unknown == 1 {
			noun = "dependency has"
		}
		why += fmt.Sprintf(", and %d %s no version kho can read", unknown, noun)
	}
	return partial(why + "; " + advice)
}

type pom struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Parent     *struct {
		GroupID      string  `xml:"groupId"`
		ArtifactID   string  `xml:"artifactId"`
		Version      string  `xml:"version"`
		RelativePath *string `xml:"relativePath"`
	} `xml:"parent"`
	Properties struct {
		All []struct {
			XMLName xml.Name
			Value   string `xml:",chardata"`
		} `xml:",any"`
	} `xml:"properties"`
	Dependencies []pomDep `xml:"dependencies>dependency"`
	Managed      []pomDep `xml:"dependencyManagement>dependencies>dependency"`
}

type pomDep struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
	Type       string `xml:"type"`
}

const maxPomParents = 5

func readPom(dir, name string) ([]provider.Package, error) {
	var chain []pom
	at := dir
	for file := name; len(chain) <= maxPomParents; file = mavenPom {
		var p pom
		data, err := readFile(filepath.Join(at, file))
		if err == nil {
			err = xml.Unmarshal(data, &p)
		}
		if len(chain) == 0 && err != nil {
			return nil, err
		}
		if len(chain) > 0 {
			want := chain[len(chain)-1].Parent
			if err != nil || strings.TrimSpace(p.ArtifactID) != strings.TrimSpace(want.ArtifactID) {
				break
			}
		}
		chain = append(chain, p)
		up := parentFolder(p)
		if up == "" {
			break
		}
		at = filepath.Join(at, up)
	}

	props := map[string]string{}
	managed := map[string]pomDep{}
	for _, p := range slices.Backward(chain) {
		for _, kv := range p.Properties.All {
			props[kv.XMLName.Local] = strings.TrimSpace(kv.Value)
		}
	}
	self := chain[0]
	if self.Parent != nil {
		props["project.parent.version"] = strings.TrimSpace(self.Parent.Version)
		props["project.version"], props["project.groupId"] = props["project.parent.version"], strings.TrimSpace(self.Parent.GroupID)
	}
	if v := strings.TrimSpace(self.Version); v != "" {
		props["project.version"] = v
	}
	if g := strings.TrimSpace(self.GroupID); g != "" {
		props["project.groupId"] = g
	}
	key := func(d pomDep) string { return fill(d.GroupID, props) + ":" + fill(d.ArtifactID, props) }
	for _, p := range slices.Backward(chain) {
		for _, d := range p.Managed {
			managed[key(d)] = d
		}
	}

	var pkgs []provider.Package
	unknown := 0
	seen := map[string]bool{}
	for _, p := range chain {
		for _, d := range p.Dependencies {
			k := key(d)
			if seen[k] {
				continue
			}
			seen[k] = true
			m := managed[k]
			if strings.TrimSpace(d.Version) == "" {
				d.Version = m.Version
			}
			if strings.TrimSpace(d.Scope) == "" {
				d.Scope = m.Scope
			}
			version := fill(d.Version, props)
			if !exactVersion(version) || strings.Contains(k, "$") {
				unknown++
				continue
			}
			pkgs = append(pkgs, provider.Package{Name: k, Version: version, Dev: fill(d.Scope, props) == "test"})
		}
	}
	return pkgs, directOnly("Maven has no lockfile, so what they pull in is not checked", unknown)
}

// Only a pom.xml in a folder above is followed, so a project can't point kho
// at any other file.
func parentFolder(p pom) string {
	if p.Parent == nil {
		return ""
	}
	if p.Parent.RelativePath == nil {
		return ".."
	}
	up := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(*p.Parent.RelativePath), mavenPom), "/")
	if up == "" || strings.Trim(up, "./") != "" || !strings.HasPrefix(up, "..") {
		return ""
	}
	return filepath.FromSlash(up)
}

var pomProperty = regexp.MustCompile(`\$\{([^}]+)\}`)

// A property can name another one, but not without end.
func fill(s string, props map[string]string) string {
	s = strings.TrimSpace(s)
	for range 5 {
		next := pomProperty.ReplaceAllStringFunc(s, func(m string) string {
			name := strings.Replace(m[2:len(m)-1], "pom.", "project.", 1)
			if v, ok := props[name]; ok && len(v) < 256 {
				return v
			}
			return m
		})
		if next == s || len(next) > 1024 {
			break
		}
		s = next
	}
	return s
}

var gradleDeclares = regexp.MustCompile(`(?m)^\s*(api|implementation|compileOnly|runtimeOnly|testImplementation|annotationProcessor|kapt|ksp)[ (]`)

// The build script is code, so kho only looks for the words that declare a
// dependency and never reads a version from it.
func gradleBuild(dir string, files map[string]bool) string {
	f := firstOf(files, "build.gradle", "build.gradle.kts")
	if f == "" {
		return ""
	}
	if data, err := readFile(filepath.Join(dir, f)); err != nil || !gradleDeclares.Match(data) {
		return ""
	}
	return f
}
