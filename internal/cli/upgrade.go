package cli

import (
	"cmp"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/vuon9/kho/internal/provider"
	"github.com/vuon9/kho/internal/vuln"
)

type UpgradeResult struct {
	Upgrades []InstallResult   `json:"upgrades"`
	Held     []Held            `json:"held"`
	Errors   map[string]string `json:"errors,omitempty"`
}

// Held is an outdated or vulnerable package kho leaves as it is, and why.
type Held struct {
	Package string `json:"package"`
	From    string `json:"from"`
	To      string `json:"to,omitempty"`
	Reason  string `json:"reason"`
}

type upgradePlan struct {
	res  InstallResult
	cmd  *exec.Cmd
	held string
}

// releaseLookups is how many registries are asked at once.
const releaseLookups = 8

// One yes covers the whole list, so a version too new for advisories to have
// appeared stays out of it; kho install still takes one.
func (env Env) upgrade(args []string) int {
	fs := env.flags("upgrade")
	safe := fs.Bool("safe", false, "only versions on the same major version")
	yes := fs.Bool("yes", false, "run it; without this kho only prints what it would run")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	rest, err := parse(fs, args)
	if err != nil || len(rest) > 0 {
		fmt.Fprintln(env.Err, "usage: kho upgrade [--safe] [--yes] [--json]")
		return ExitUsage
	}
	ctx := context.Background()
	pkgs, errs := env.inventory(ctx)
	secErrs, _ := env.secure(ctx, pkgs, false)
	for key, why := range secErrs {
		errs[key] = why
	}
	plans := env.planUpgrades(ctx, pkgs, *safe)
	res := UpgradeResult{Upgrades: []InstallResult{}, Held: []Held{}, Errors: errs}
	failed := 0
	for _, p := range plans {
		if p.held != "" {
			res.Held = append(res.Held, Held{p.res.Package, p.res.From, p.res.To, p.held})
			continue
		}
		if *yes {
			if !*asJSON {
				fmt.Fprintf(env.Err, "running: %s\n", joinArgs(p.cmd.Args))
			}
			env.runInstall(p.cmd, &p.res)
			if p.res.Error != "" {
				failed++
			}
		}
		res.Upgrades = append(res.Upgrades, p.res)
	}
	if *asJSON {
		env.printJSON(res)
	} else {
		env.printUpgrades(res, *yes)
	}
	if failed > 0 {
		return ExitError
	}
	return ExitOK
}

func (env Env) planUpgrades(ctx context.Context, pkgs []provider.Package, safe bool) []upgradePlan {
	var plans []upgradePlan
	var from []provider.Package
	for _, p := range pkgs {
		var advs []vuln.Advisory
		if q, ok := provider.Query(p); ok {
			advs = env.DB.For(q)
		} else if q, ok := provider.DnfQuery(p); ok {
			advs = env.DB.For(q)
		} else if q, ok := provider.BrewQuery(p); ok && env.coverage(p) == "" {
			advs = env.DB.For(q)
		}
		// pip and Composer keep one version of a dependency for every package
		// that needs it, and its newest one can break them. A fix is worth
		// that risk, a newer version is not.
		shared := p.Dependency && (p.Source == "pip" || p.Source == "composer")
		to, fixed := p.Latest, fixFor(advs, p.Version)
		if fixed != "" && (to == "" || shared || safe && !sameMajor(p.Version, to) && sameMajor(p.Version, fixed)) {
			to = fixed
		}
		if to == "" || !p.Outdated && fixed == "" || to == p.Version {
			continue
		}
		plan := upgradePlan{res: InstallResult{Package: p.Source + "/" + p.Name, From: p.Version, To: to}}
		cmd, err := provider.InstallCmd(p, to)
		switch {
		case err != nil:
			plan.held = err.Error()
		case shared && fixed == "":
			plan.held = "another package needs it, and its newest version may not fit"
		case p.Source != "skills" && olderThan(to, p.Version):
			plan.held = "the installed version is newer"
		case safe && !sameMajor(p.Version, to):
			plan.held = "not on the same major version"
		default:
			plan.cmd, plan.res.Command = cmd, cmd.Args
		}
		if n := cleared(advs, to); n > 0 {
			plan.res.Notes = append(plan.res.Notes, "fixes "+plural(n, "advisory"))
		}
		plans, from = append(plans, plan), append(from, p)
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, releaseLookups)
	for i := range plans {
		plan, p := &plans[i], from[i]
		if plan.held != "" {
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			rel, err := env.release(ctx, p, plan.res.To)
			if err != nil && listsVersions(p) {
				plan.held = err.Error()
				return
			}
			plan.res.Published = rel.Date
			switch note := provider.AgeNote(rel.Date, env.Now()); note {
			case "":
			case provider.DateUnknown:
				plan.res.Notes = append(plan.res.Notes, note)
			default:
				plan.held = note
			}
		})
	}
	wg.Wait()
	return plans
}

func cleared(advs []vuln.Advisory, version string) int {
	n := 0
	for _, a := range advs {
		if len(a.Ranges) > 0 && !a.Affects(version) {
			n++
		}
	}
	return n
}

var majorNumber = regexp.MustCompile(`^(?:[A-Za-z][A-Za-z-]*)?(\d+)(?:[.\-+_,].*)?$`)

// sameMajor is false when either version has no major number to compare, as for
// a skill's commit.
func sameMajor(a, b string) bool {
	x, y := majorNumber.FindStringSubmatch(a), majorNumber.FindStringSubmatch(b)
	return x != nil && y != nil && x[1] == y[1]
}

var releaseNumbers = regexp.MustCompile(`^v?\d+(\.\d+)*`)

// A package can be ahead of its registry's newest version, as a pre-release or
// a Python post-release is.
func olderThan(to, from string) bool {
	c := vuln.Compare(releaseNumbers.FindString(to), releaseNumbers.FindString(from))
	return c < 0 || c == 0 && strings.HasPrefix(from, to+".post")
}

func (env Env) printUpgrades(r UpgradeResult, ran bool) {
	w := env.Out
	if len(r.Upgrades) == 0 {
		fmt.Fprintln(w, "nothing to upgrade")
	}
	for _, u := range r.Upgrades {
		line := fmt.Sprintf("%s %s to %s", u.Package, u.From, u.To)
		if len(u.Notes) > 0 {
			line += " (" + strings.Join(u.Notes, ", ") + ")"
		}
		switch {
		case u.Error != "":
			fmt.Fprintf(w, "failed: %s\n  %s\n", line, u.Error)
		case u.Ran:
			fmt.Fprintf(w, "upgraded %s\n", line)
		default:
			fmt.Fprintf(w, "%s\n  would run: %s\n", line, joinArgs(u.Command))
		}
	}
	if len(r.Held) > 0 {
		fmt.Fprintf(w, "\nleft alone, %s:\n", plural(len(r.Held), "package"))
		slices.SortStableFunc(r.Held, func(a, b Held) int { return cmp.Compare(a.Reason, b.Reason) })
		for _, h := range r.Held {
			fmt.Fprintf(w, "  %s %s to %s: %s\n", h.Package, h.From, h.To, h.Reason)
		}
	}
	for src, err := range r.Errors {
		fmt.Fprintf(env.Err, "error from %s: %s\n", src, err)
	}
	if len(r.Upgrades) > 0 && !ran {
		fmt.Fprintln(w, "\nadd --yes to run every command above")
	}
}
