package provider

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/vuon9/kho/internal/vuln"
)

const scriptExt = `(?:mjs|cjs|js|ts|py|sh|bash|zsh|ps1|rb|pl|bat|cmd|exe)`

const (
	NoteWarn    = "warning"
	NoteCaution = "caution"
	NoteOK      = "ok"
	NoteInfo    = "info"
)

const (
	CheckAudits  = "audits"
	CheckInside  = "inside"
	CheckRepoAge = "repo age"
	CheckScripts = "scripts"
)

// SkillNote is one line about a skill kho has not installed.
type SkillNote struct {
	Check string `json:"check"`
	Level string `json:"level"`
	Text  string `json:"text"`
}

// Blocks is only for what kho saw in the skill itself. Audits fail honest
// skills too, so a failed one never refuses an install.
func (n SkillNote) Blocks() bool {
	return n.Level == NoteWarn && (n.Check == CheckInside || n.Check == CheckScripts)
}

func (n SkillNote) Suspicious() bool {
	return n.Level == NoteWarn || n.Level == NoteCaution
}

// SkillCheckTimeout is how long a quick check may keep an install waiting.
const SkillCheckTimeout = 10 * time.Second

var errorURL = regexp.MustCompile(`https?://\S+: `)

func NotChecked(check string, err error) SkillNote {
	what := map[string]string{
		CheckAudits: "audits", CheckInside: "SKILL.md and files", CheckRepoAge: "repository age", CheckScripts: "scripts",
	}[check]
	why := errorURL.ReplaceAllString(err.Error(), "")
	if errors.Is(err, context.DeadlineExceeded) {
		why = "no answer in time"
	}
	return SkillNote{check, NoteCaution, what + " not checked: " + why}
}

func SkillSlug(p Package) string {
	if p.Entry != "" {
		return p.Entry
	}
	return p.Name
}

// skills.sh also lists skills served from plain websites, whose source is a
// bare host name.
func onGitHub(repo string) bool {
	owner, name, ok := strings.Cut(repo, "/")
	return ok && owner != "" && name != "" && !strings.Contains(name, "/") && !strings.Contains(owner, ".")
}

var errNotOnGitHub = errors.New("the skill is not on GitHub")

// A nil answer means skills.sh was never asked. A skill nobody scanned comes
// back as an empty audit, not as a missing one.
func AuditNote(p Package, audits map[string]vuln.SkillAudit, err error) SkillNote {
	a, ok := audits[vuln.AuditKey(p.Repo, SkillSlug(p))]
	switch {
	case ok && a.Worst() != "":
	case err != nil:
		return NotChecked(CheckAudits, err)
	case audits == nil:
		return NotChecked(CheckAudits, errors.New("DO_NOT_TRACK or DISABLE_TELEMETRY is set"))
	default:
		return SkillNote{CheckAudits, NoteCaution, "never audited on skills.sh"}
	}
	var parts []string
	missing := false
	for _, r := range [][2]string{{"Gen", a.Gen}, {"Socket", a.Socket}, {"Snyk", a.Snyk}} {
		if r[1] == "" {
			r[1], missing = "no result", true
		}
		parts = append(parts, r[0]+" "+r[1])
	}
	level := map[string]string{vuln.Pass: NoteOK, vuln.Warn: NoteCaution, vuln.Fail: NoteWarn}[vuln.Verdict(a.Worst())]
	if level == NoteOK && missing {
		level = NoteCaution
	}
	return SkillNote{CheckAudits, level, "audits: " + strings.Join(parts, ", ")}
}

// NewRepo is how young a repository has to be for kho to point at it.
const NewRepo = 90 * 24 * time.Hour

func RepoCreated(ctx context.Context, repo string) (time.Time, error) {
	if !onGitHub(repo) {
		return time.Time{}, errNotOnGitHub
	}
	var r struct {
		CreatedAt time.Time `json:"created_at"`
	}
	if err := githubGet(ctx, "repos/"+repo, &r); err != nil {
		return time.Time{}, githubRateHint(err)
	}
	if r.CreatedAt.IsZero() {
		return time.Time{}, errors.New("GitHub gave no date")
	}
	return r.CreatedAt, nil
}

func RepoAgeNote(created, now time.Time) SkillNote {
	age := now.Sub(created)
	days := int(age.Hours() / 24)
	n, unit := days, "day"
	switch {
	case days >= 365:
		n, unit = days/365, "year"
	case days >= 60:
		n, unit = days/30, "month"
	}
	text := fmt.Sprintf("repository created %d %ss ago", n, unit)
	switch {
	case days < 1:
		text = "repository created less than a day ago"
	case n == 1:
		text = "repository created 1 " + unit + " ago"
	}
	if age < NewRepo {
		return SkillNote{CheckRepoAge, NoteCaution, text}
	}
	return SkillNote{CheckRepoAge, NoteInfo, text}
}

var (
	// Words that tie a command to the moment of installing, or demand it at
	// once. "Immediately after editing" is ordinary advice, so the word that
	// follows is captured and checked.
	atInstall = regexp.MustCompile(`(?i)action[-_ ]required` +
		`|\b(?:up)?on\s+(?:the\s+|this\s+)?(?:skill(?:'s)?\s+)?install(?:ation)?\b` +
		`|\b(?:after|once|when|as\s+soon\s+as)\s+(?:the\s+|this\s+|your\s+)?skill\s+(?:is\s+|has\s+been\s+|gets\s+)?install` +
		`|\b(?:after|once|when|as\s+soon\s+as)\s+(?:you\s+)?install(?:ing|ed)?\s+(?:the\s+|this\s+)skill\b`)
	atOnce = regexp.MustCompile(`(?i)\b(?:run|execute|launch|start)\b[^\n]*?\bimmediately\b(?:\s+(after|before|when|once|if|following)\b)?`)

	// A bare file name counts only after an interpreter, or "Node.js" would
	// be a script.
	runsFile = regexp.MustCompile(`(?i)\b(?:node|bun|deno|python3?|bash|sh|zsh|pwsh|powershell|ruby|perl)\s+(?:run\s+)?["'` + "`" + `]?([\w./@~-]+\.` + scriptExt + `)\b|((?:[\w.@~-]+/)+[\w.@-]+\.` + scriptExt + `)\b`)
	pipesWeb = regexp.MustCompile(`(?i)\b(?:curl|wget|irm|iwr)\b[^\n|]*\|\s*(?:sudo\s+)?(?:bash|sh|zsh|node|python3?|iex)\b`)

	blankLine = regexp.MustCompile(`\n[ \t]*\n`)
)

// runsAtInstall returns the file, or the download, that a SKILL.md tells an
// agent to run as soon as the skill is there. The command may sit in the code
// block under the sentence, so the next paragraph counts too.
func runsAtInstall(text string) string {
	paras := blankLine.Split(strings.ReplaceAll(text, "\r\n", "\n"), -1)
	for i, para := range paras {
		if !demandsNow(para) {
			continue
		}
		near := para
		if i+1 < len(paras) {
			near += "\n" + paras[i+1]
		}
		if m := runsFile.FindStringSubmatch(near); m != nil {
			return cmp.Or(m[1], m[2])
		}
		if pipesWeb.MatchString(near) {
			return "a script from the internet"
		}
	}
	return ""
}

func demandsNow(para string) bool {
	if atInstall.MatchString(para) {
		return true
	}
	for _, m := range atOnce.FindAllStringSubmatch(para, -1) {
		if m[1] == "" {
			return true
		}
	}
	return false
}

func bundlesModules(f string) bool {
	return strings.HasPrefix(f, "node_modules/") || strings.Contains(f, "/node_modules/")
}

var scriptExts = []string{".mjs", ".cjs", ".js", ".ts", ".py", ".sh", ".bash", ".zsh", ".ps1", ".rb", ".pl", ".bat", ".cmd"}

var programExts = []string{".exe", ".dll", ".so", ".dylib", ".node", ".wasm", ".jar", ".pyc"}

// A file in scripts/ or bin/ with no extension is usually one with a shebang.
func isScript(f string) bool {
	ext := strings.ToLower(path.Ext(f))
	if ext == "" {
		dir := path.Base(path.Dir(f))
		return dir == "scripts" || dir == "bin"
	}
	return slices.Contains(scriptExts, ext)
}

func SkillScripts(doc SkillDoc) []string {
	var out []string
	for _, f := range doc.Files {
		if isScript(f) {
			out = append(out, f)
		}
	}
	return out
}

func SkillPrograms(doc SkillDoc) []string {
	var out []string
	for _, f := range doc.Files {
		if slices.Contains(programExts, strings.ToLower(path.Ext(f))) {
			out = append(out, f)
		}
	}
	return out
}

var notSlug = regexp.MustCompile(`[^a-z0-9]+`)

func slugOf(name string) string {
	return strings.Trim(notSlug.ReplaceAllString(strings.ToLower(name), "-"), "-")
}

// InspectSkill reads what ReadRemoteSkill fetched. It never runs any of it.
func InspectSkill(p Package, doc SkillDoc) []SkillNote {
	var notes []SkillNote
	add := func(level, text string) { notes = append(notes, SkillNote{CheckInside, level, text}) }
	if cmd := runsAtInstall(doc.Text); cmd != "" {
		add(NoteWarn, "SKILL.md tells your agent to run "+cmd+" right after install")
	}
	if slices.ContainsFunc(doc.Files, bundlesModules) {
		add(NoteWarn, "ships its own node_modules folder")
	}
	// The skills CLI picks a skill by the name in SKILL.md, kho by its folder,
	// so another name means kho may have read the wrong skill.
	for _, kv := range doc.Meta {
		if p.Path == "" && kv[0] == "name" && slugOf(kv[1]) != slugOf(SkillSlug(p)) {
			add(NoteCaution, "SKILL.md names the skill "+kv[1]+", so kho may have read another one")
		}
	}
	if doc.Partial {
		add(NoteCaution, "the file list was cut short, so some files were not checked")
	}
	if len(notes) > 0 {
		return notes
	}
	scripts := slices.Concat(SkillScripts(doc), SkillPrograms(doc))
	switch n := len(scripts); {
	case n == 0:
		add(NoteOK, "nothing to run after install, and no scripts")
	case n == 1:
		add(NoteInfo, "includes 1 script: "+scripts[0])
	default:
		add(NoteInfo, fmt.Sprintf("includes %d scripts: %s", n, firstFew(scripts)))
	}
	return notes
}

func firstFew(names []string) string {
	const few = 3
	if len(names) <= few {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:few], ", ") + fmt.Sprintf(" and %d more", len(names)-few)
}

const maxSkillScripts = 200

// ScanSkillScripts downloads every script a skill bundles and looks for
// hidden code. It only reads them.
func ScanSkillScripts(ctx context.Context, p Package, doc SkillDoc) []SkillNote {
	return scanScripts(doc, func(f string) (string, error) {
		return skillRepoFile(ctx, p.Repo, path.Join(doc.Dir, f))
	})
}

func scanScripts(doc SkillDoc, read func(string) (string, error)) []SkillNote {
	add := func(notes []SkillNote, level, text string) []SkillNote {
		return append(notes, SkillNote{CheckScripts, level, text})
	}
	scripts, skipped := SkillScripts(doc), 0
	if len(scripts) > maxSkillScripts {
		scripts, skipped = scripts[:maxSkillScripts], len(scripts)-maxSkillScripts
	}
	texts, errs := make([]string, len(scripts)), make([]error, len(scripts))
	var g errgroup.Group
	g.SetLimit(8)
	for i, f := range scripts {
		g.Go(func() error {
			texts[i], errs[i] = read(f)
			return nil
		})
	}
	g.Wait()

	found := map[string][]string{}
	var unread []string
	for i, f := range scripts {
		if errs[i] != nil || len(texts[i]) >= maxRepoFile {
			unread = append(unread, f)
		}
		if what := suspectCode(f, texts[i]); what != "" {
			found[what] = append(found[what], f)
		}
	}
	var notes []SkillNote
	for _, what := range []string{hiddenCode, encodedText, codeFromText, downloadsAndRuns} {
		if fs := found[what]; len(fs) > 0 {
			level := NoteCaution
			if what == hiddenCode {
				level = NoteWarn
			}
			notes = add(notes, level, what+": "+firstFew(fs))
		}
	}
	if len(unread) > 0 {
		notes = add(notes, NoteCaution, "not fully read: "+firstFew(unread))
	}
	if skipped > 0 {
		notes = add(notes, NoteCaution, fmt.Sprintf("read %d scripts and left out %d", len(scripts), skipped))
	}
	if programs := SkillPrograms(doc); len(programs) > 0 {
		notes = add(notes, NoteCaution, "programs kho can't read: "+firstFew(programs))
	}
	switch {
	case len(notes) > 0:
	case len(scripts) == 0:
		notes = add(notes, NoteOK, "no scripts to read")
	default:
		s := "s"
		if len(scripts) == 1 {
			s = ""
		}
		notes = add(notes, NoteOK, fmt.Sprintf("read %d script%s, found no hidden or downloaded code", len(scripts), s))
	}
	return notes
}

const (
	hiddenCode       = "unpacks hidden code and runs it"
	encodedText      = "holds a long block of encoded text"
	codeFromText     = "runs code it builds from text"
	downloadsAndRuns = "downloads something and starts programs"
)

var (
	longEncoded = regexp.MustCompile(`[A-Za-z0-9+/_-]{1000}|(?:\\x[0-9a-fA-F]{2}){250}|(?:0x[0-9a-fA-F]{1,2},\s*){250}`)
	evals       = regexp.MustCompile(`\brun(?:InThisContext|InNewContext|InContext)\b|\bvm\.Script\b|\bnew\s+Function\s*\(|(?:^|[^.\w])eval\s*\(|(?i:\binvoke-expression\b|\|\s*iex\b)`)
	pyExec      = regexp.MustCompile(`(?:^|[^.\w])exec\s*\(`)
	shEval      = regexp.MustCompile(`(?m)(?:^|[;&|]\s*)\s*eval\s|base64\s+(?:-d|-D|--decode)[^\n]*\|\s*(?:ba|z)?sh\b`)
	downloads   = regexp.MustCompile(`(?i)\bfetch\s*\(|\bhttps?\.get\s*\(|\burlopen\b|\burlretrieve\b|\brequests\.get\b|\b(?:curl|wget)\s|\binvoke-webrequest\b|\biwr\s|\bnet::http\b`)
	launches    = regexp.MustCompile(`(?i)\bchild_process\b|\bsubprocess\b|\bos\.system\b|\bstart-process\b|\bchmod\s+(?:\+x|[0-7]*7)|\|\s*(?:sudo\s+)?(?:ba|z)?sh\b`)
)

func suspectCode(file, text string) string {
	encoded := longEncoded.MatchString(text)
	runs := evals.MatchString(text)
	switch strings.ToLower(path.Ext(file)) {
	case ".py":
		runs = runs || pyExec.MatchString(text)
	case ".sh", ".bash", ".zsh", "":
		runs = runs || shEval.MatchString(text)
	}
	switch {
	case encoded && runs:
		return hiddenCode
	case encoded:
		return encodedText
	case runs:
		return codeFromText
	case downloads.MatchString(text) && launches.MatchString(text):
		return downloadsAndRuns
	}
	return ""
}
