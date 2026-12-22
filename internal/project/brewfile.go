package project

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/vuon9/kho/internal/provider"
)

var brewfileEntry = regexp.MustCompile(`^\s*(brew|cask)[\s(]+(?:"([A-Za-z0-9][\w@.+/-]*)"|'([A-Za-z0-9][\w@.+/-]*)')`)

// A Brewfile is Ruby code, so kho takes only the names written as plain
// strings. It can't pin a version: the ones the machine has are filled in
// later.
func readBrewfile(dir, name string) ([]provider.Package, error) {
	data, err := readFile(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	var pkgs []provider.Package
	for line := range strings.Lines(string(data)) {
		if m := brewfileEntry.FindStringSubmatch(line); m != nil {
			pkgs = append(pkgs, provider.Package{Source: m[1], Name: m[2] + m[3]})
		}
	}
	return pkgs, nil
}
