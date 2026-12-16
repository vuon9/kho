package project

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

type jsManifest struct {
	Path                 string
	Name                 string
	Dependencies         map[string]string
	DevDependencies      map[string]string
	OptionalDependencies map[string]string
}

type jsPackageJSON struct {
	Name                 string
	Dependencies         map[string]string
	DevDependencies      map[string]string
	OptionalDependencies map[string]string
	Workspaces           any
}

func readJsManifests(dir string) ([]jsManifest, error) {
	var root jsPackageJSON
	err := readJSON(filepath.Join(dir, "package.json"), &root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("package.json: %w", err)
	}
	out := []jsManifest{manifestOf("", root)}
	seen := map[string]bool{"": true}
	for _, pattern := range jsWorkspacePatterns(root.Workspaces) {
		if pattern == "" || filepath.IsAbs(pattern) || strings.HasPrefix(path.Clean(pattern), "..") {
			continue
		}
		matches, err := filepath.Glob(filepath.Join(dir, filepath.FromSlash(pattern)))
		if err != nil {
			continue
		}
		slices.Sort(matches)
		for _, match := range matches {
			rel, err := filepath.Rel(dir, match)
			if err != nil {
				continue
			}
			rel = normalizeMemberPath(rel)
			if rel == "" || strings.HasPrefix(rel, "..") || seen[rel] {
				continue
			}
			m, ok, err := readManifestAt(dir, rel)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
			seen[rel] = true
			out = append(out, m)
		}
	}
	return out, nil
}

func readManifestAt(dir, rel string) (jsManifest, bool, error) {
	rel = normalizeMemberPath(rel)
	var raw jsPackageJSON
	file := filepath.Join(dir, filepath.FromSlash(rel), "package.json")
	err := readJSON(file, &raw)
	if errors.Is(err, fs.ErrNotExist) {
		return jsManifest{}, false, nil
	}
	if err != nil {
		name := path.Join(rel, "package.json")
		return jsManifest{}, false, fmt.Errorf("%s: %w", name, err)
	}
	return manifestOf(rel, raw), true, nil
}

func manifestOf(rel string, raw jsPackageJSON) jsManifest {
	return jsManifest{
		Path:                 rel,
		Name:                 raw.Name,
		Dependencies:         raw.Dependencies,
		DevDependencies:      raw.DevDependencies,
		OptionalDependencies: raw.OptionalDependencies,
	}
}

func jsWorkspacePatterns(ws any) []string {
	if m, ok := ws.(map[string]any); ok {
		ws = m["packages"]
	}
	list, _ := ws.([]any)
	var out []string
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func normalizeMemberPath(s string) string {
	s = strings.TrimSpace(filepath.ToSlash(s))
	if s == "" {
		return ""
	}
	s = path.Clean(strings.TrimPrefix(s, "./"))
	if s == "." {
		return ""
	}
	return s
}

func isLocalRef(s string) bool {
	s = strings.TrimSpace(s)
	for _, prefix := range []string{
		"file:", "link:", "portal:", "workspace:", "git:", "git+", "github:", "gitlab:",
		"bitbucket:", "http://", "https://", "ssh://", "github.com/", "gitlab.com/",
		"bitbucket.org/", "./", "../",
	} {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

func splitNameVersion(raw string) (string, string, bool) {
	s := raw
	if i := strings.IndexByte(s, '('); i >= 0 {
		s = s[:i]
	}
	at := strings.LastIndexByte(s, '@')
	if at <= 0 || at == len(s)-1 {
		return "", "", false
	}
	return s[:at], s[at+1:], true
}

func trimQuotes(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}
