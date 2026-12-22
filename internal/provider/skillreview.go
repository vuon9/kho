package provider

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/vuon9/kho/internal/history"
)

// SkillReview is what kho saw in the files of an installed skill.
type SkillReview struct {
	Print string
	Text  string
	Notes []SkillNote
}

func (r SkillReview) Unsafe() bool {
	for _, n := range r.Notes {
		if n.Blocks() {
			return true
		}
	}
	return false
}

func (r SkillReview) Suspicious() []SkillNote {
	var out []SkillNote
	for _, n := range r.Notes {
		if n.Suspicious() {
			out = append(out, n)
		}
	}
	return out
}

const maxSkillFiles = 5000

// ReviewSkill reads an installed skill from disk and asks no network.
func ReviewSkill(p Package) SkillReview {
	dir := RealPath(p)
	doc, sum := SkillDoc{}, sha256.New()
	err := filepath.WalkDir(dir, func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if len(doc.Files) >= maxSkillFiles {
			doc.Partial = true
			return fs.SkipAll
		}
		rel, err := filepath.Rel(dir, file)
		if err != nil {
			return err
		}
		doc.Files = append(doc.Files, filepath.ToSlash(rel))
		fmt.Fprintf(sum, "%q ", rel)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			target, _ := os.Readlink(file)
			fmt.Fprintf(sum, "-> %q\n", target)
		case d.Type().IsRegular():
			f, err := os.Open(file)
			if err != nil {
				return err
			}
			defer f.Close()
			one := sha256.New()
			if _, err := io.Copy(one, f); err != nil {
				return err
			}
			fmt.Fprintf(sum, "%x\n", one.Sum(nil))
		}
		return nil
	})
	if err != nil {
		return SkillReview{Notes: []SkillNote{NotChecked(CheckInside, err)}}
	}
	read := func(f string) (string, error) { return readSkillFile(filepath.Join(dir, filepath.FromSlash(f))) }
	if doc.Text, err = read("SKILL.md"); err != nil {
		return SkillReview{Notes: []SkillNote{NotChecked(CheckInside, err)}}
	}
	r := SkillReview{Print: hex.EncodeToString(sum.Sum(nil)), Text: doc.Text, Notes: InspectSkill(p, doc)}
	r.Notes = append(r.Notes, scanScripts(doc, read)...)
	return r
}

// A pipe or a device in a skill's folder would block the read forever.
func readSkillFile(file string) (string, error) {
	info, err := os.Stat(file)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxRepoFile))
	return string(data), err
}

// ReviewSkills is keyed by each skill's Path.
func ReviewSkills(pkgs []Package) map[string]SkillReview {
	got := make([]SkillReview, len(pkgs))
	var g errgroup.Group
	g.SetLimit(4)
	for i, p := range pkgs {
		if p.Source == "skills" && p.Path != "" {
			g.Go(func() error {
				got[i] = ReviewSkill(p)
				return nil
			})
		}
	}
	g.Wait()
	out := map[string]SkillReview{}
	for i, p := range pkgs {
		if got[i].Notes != nil {
			out[p.Path] = got[i]
		}
	}
	return out
}

// KeptSkills maps a skill's Path to the fingerprint of the files a person
// looked at and kept. Any change to those files makes the skill count again.
type KeptSkills map[string]string

func (k KeptSkills) Has(p Package, r SkillReview) bool {
	return r.Print != "" && k[p.Path] == r.Print
}

func KeptSkillsPath() string {
	return filepath.Join(filepath.Dir(history.Path()), "kept-skills.json")
}

func LoadKeptSkills(file string) KeptSkills {
	k := KeptSkills{}
	if data, err := os.ReadFile(file); err == nil {
		json.Unmarshal(data, &k)
	}
	if k == nil {
		k = KeptSkills{}
	}
	return k
}

func (k KeptSkills) Save(file string) error {
	data, err := json.MarshalIndent(k, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	return os.WriteFile(file, append(data, '\n'), 0o644)
}

// RemoveSkillCmd is for the TUI only, where a person has seen the skill. The
// skills CLI reads a leading dash as an option, and --all removes everything. Without
// --json it exits 0 even when it removed nothing.
func RemoveSkillCmd(p Package) (*exec.Cmd, error) {
	if strings.HasPrefix(p.Name, "-") || strings.ContainsAny(p.Name, "*?[]{}") {
		return nil, fmt.Errorf("the skills CLI would misread the name %q, so delete %s yourself", p.Name, p.Path)
	}
	return exec.Command("npx", "-y", "skills", "remove", p.Name, "-g", "-y", "--json"), nil
}
