package tui

import (
	"slices"
	"strings"
	"testing"

	"github.com/vuon9/kho/internal/provider"
)

func walkModel(t *testing.T) model {
	t.Helper()
	m := loaded(t)
	m.keptPath, m.kept = "", provider.KeptSkills{}
	skill := func(name string) provider.Package {
		return provider.Package{Source: "skills", Name: name, Path: "/h/.agents/skills/" + name, Agents: []string{"claude"}}
	}
	m.pkgs["skills"] = []provider.Package{skill("calm"), skill("murky"), skill("trap")}
	note := func(level string) provider.SkillReview {
		return provider.SkillReview{Print: "f1", Text: "# Read me\nDo the thing.",
			Notes: []provider.SkillNote{{Check: provider.CheckScripts, Level: level, Text: "run.sh is " + level}}}
	}
	m.reviews = map[string]provider.SkillReview{
		"/h/.agents/skills/calm":  note(provider.NoteOK),
		"/h/.agents/skills/murky": note(provider.NoteCaution),
		"/h/.agents/skills/trap":  note(provider.NoteWarn),
	}
	m.reindex()
	return selectPkg(t, m, "trap")
}

func TestSkillWalk(t *testing.T) {
	remove := func(name string) string { return "npx -y skills remove " + name + " -g -y --json" }
	tests := []struct {
		id    string
		keys  []string
		shows []string
		hides string
		ran   []string
		kept  []string
	}{
		{id: "the worst one comes first", keys: []string{"e"},
			shows: []string{"3 skills read, 2 need a look", "Skill 1 of 2", "trap", "run.sh is warning", "may have run already", "Do the thing."}},
		{id: "skip moves on", keys: []string{"e", "s"}, shows: []string{"Skill 2 of 2", "murky"}, hides: "may have run already"},
		{id: "keep is remembered", keys: []string{"e", "y", "s"},
			shows: []string{"2 looked at: 1 kept, 0 removed, 1 skipped"}, kept: []string{"/h/.agents/skills/trap"}},
		{id: "a kept skill is not asked about again", keys: []string{"e", "y", "esc", "e"}, shows: []string{"Skill 1 of 1", "murky"},
			kept: []string{"/h/.agents/skills/trap"}},
		{id: "all kept", keys: []string{"e", "y", "y", "esc", "e"}, shows: []string{"kho read 3 of 3 skills and found nothing", "2 of them you looked at before"},
			kept: []string{"/h/.agents/skills/murky", "/h/.agents/skills/trap"}},
		{id: "remove asks first", keys: []string{"e", "D"}, shows: []string{"Remove trap?", remove("trap")}},
		{id: "no goes back to the same skill", keys: []string{"e", "D", "n"}, shows: []string{"Skill 1 of 2", "trap"}},
		{id: "yes removes it and moves on", keys: []string{"e", "D", "y", "enter"}, shows: []string{"Skill 2 of 2", "murky"}, ran: []string{remove("trap")}},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			m := press(t, walkModel(t), tt.keys...)
			s := screen(m)
			for _, want := range tt.shows {
				if !strings.Contains(s, want) {
					t.Errorf("screen lacks %q:\n%s", want, s)
				}
			}
			if tt.hides != "" && strings.Contains(s, tt.hides) {
				t.Errorf("screen shows %q:\n%s", tt.hides, s)
			}
			if !slices.Equal(ran, tt.ran) {
				t.Errorf("ran %q, want %q", ran, tt.ran)
			}
			var kept []string
			for path := range m.kept {
				kept = append(kept, path)
			}
			slices.Sort(kept)
			if !slices.Equal(kept, tt.kept) {
				t.Errorf("kept %q, want %q", kept, tt.kept)
			}
		})
	}
}

func TestUnsafeSkillInTheList(t *testing.T) {
	m := walkModel(t)
	if s := screen(m); !strings.Contains(s, "⚠ unsafe") || strings.Count(s, "⚠ unsafe") != 1 {
		t.Errorf("want one unsafe skill:\n%s", s)
	}
	m = press(t, m, "e", "y", "esc")
	if s := screen(m); strings.Contains(s, "⚠ unsafe") {
		t.Errorf("a kept skill still counts:\n%s", s)
	}
}
