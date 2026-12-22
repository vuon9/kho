package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/vuon9/kho/internal/history"
	"github.com/vuon9/kho/internal/provider"
	"github.com/vuon9/kho/internal/vuln"
)

func TestCheckFlagsSkills(t *testing.T) {
	note := func(level string) []provider.SkillNote {
		return []provider.SkillNote{{Check: provider.CheckScripts, Level: level, Text: "run.sh\x1b[31m looks odd"}}
	}
	tests := []struct {
		id      string
		notes   []provider.SkillNote
		kept    provider.KeptSkills
		flagged int
		unsafe  int
		code    int
	}{
		{id: "nothing odd", notes: note(provider.NoteOK)},
		{id: "yellow is listed and stays safe", notes: note(provider.NoteCaution), flagged: 1},
		{id: "red is unsafe", notes: note(provider.NoteWarn), flagged: 1, unsafe: 1, code: ExitAtRisk},
		{id: "a kept one is quiet", notes: note(provider.NoteWarn), kept: provider.KeptSkills{"/s/lantern": "f1"}},
		{id: "a kept one that changed", notes: note(provider.NoteWarn), kept: provider.KeptSkills{"/s/lantern": "f0"}, flagged: 1, unsafe: 1, code: ExitAtRisk},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			var out, errOut bytes.Buffer
			env := Env{
				Providers: []provider.Provider{fake{name: "skills", pkgs: []provider.Package{{Source: "skills", Name: "lantern", Path: "/s/lantern"}}}},
				DB:        vuln.NewDB(), Log: history.Open(""), Out: &out, Err: &errOut,
				Now: func() time.Time { return clock },
				Scan: func(context.Context, []vuln.Query, map[string]bool) (map[string][]string, map[string]vuln.Advisory, error) {
					return nil, nil, nil
				},
				ReviewSkills: func([]provider.Package) map[string]provider.SkillReview {
					return map[string]provider.SkillReview{"/s/lantern": {Print: "f1", Notes: tt.notes}}
				},
				Kept: tt.kept,
			}
			code := Main(env, []string{"check", "--json"})
			var r Report
			if err := json.Unmarshal(out.Bytes(), &r); err != nil {
				t.Fatalf("%v: %s %s", err, out.String(), errOut.String())
			}
			if len(r.FlaggedSkills) != tt.flagged || r.Summary.UnsafeSkills != tt.unsafe || code != tt.code {
				t.Errorf("flagged %d, unsafe %d, exit %d, want %d, %d, %d", len(r.FlaggedSkills), r.Summary.UnsafeSkills, code, tt.flagged, tt.unsafe, tt.code)
			}
			if tt.flagged > 0 && bytes.ContainsRune([]byte(r.FlaggedSkills[0].Notes[0].Text), '\x1b') {
				t.Error("an escape reached the report")
			}
		})
	}
}
