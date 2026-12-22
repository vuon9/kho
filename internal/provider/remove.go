package provider

import (
	"fmt"
	"os/exec"
	"slices"
	"strings"
)

// In the order a person is likely to look for them.
var sources = []string{"brew", "cask", "npm", "bun", "pnpm", "yarn", "composer", "pipx", "uv", "pip", "cargo", "gem", "mise", "go", "skills", "dpkg", "dnf"}

func IsSource(name string) bool {
	return slices.Contains(sources, name)
}

func SourceList() string {
	return strings.Join(sources[:len(sources)-1], ", ") + " or " + sources[len(sources)-1]
}

// It never installs, so a pin and an old version are not reasons to refuse.
func RemoveCmd(p Package, force bool) (*exec.Cmd, error) {
	if p.Lockfile != "" {
		return nil, fmt.Errorf("%s comes from %s, and kho doesn't change project lockfiles", p.Name, p.Lockfile)
	}
	switch p.Source {
	case "brew":
		if force {
			// Homebrew refuses while another installed formula needs this one,
			// and --ignore-dependencies is the flag that overrides it. brew -f
			// would delete every installed version instead, so it is never used.
			return exec.Command("brew", "uninstall", "--ignore-dependencies", p.Name), nil
		}
		return exec.Command("brew", "uninstall", p.Name), nil
	case "cask":
		return exec.Command("brew", "uninstall", "--cask", p.Name), nil
	case "npm":
		return exec.Command("npm", "uninstall", "-g", p.Name), nil
	case "bun", "pnpm":
		return homeCommand(p.Source, "remove", "-g", p.Name), nil
	case "yarn":
		return homeCommand("yarn", "global", "remove", p.Name), nil
	case "cargo":
		return homeCommand("cargo", "uninstall", p.Name), nil
	case "gem":
		if p.Origin == rubyOrigin {
			return nil, fmt.Errorf("%s comes with Ruby, and gem can't uninstall it", p.Name)
		}
		// Without -a and -x gem stops to ask which versions and executables
		// to remove, and kho gives it no terminal to answer in.
		return homeCommand("gem", "uninstall", "-a", "-x", p.Name), nil
	case "pip":
		return homeCommand("python3", "-m", "pip", "uninstall", "-y", p.Name), nil
	case "pipx":
		return exec.Command("pipx", "uninstall", p.Name), nil
	case "uv":
		return exec.Command("uv", "tool", "uninstall", p.Name), nil
	case "composer":
		// This edits Composer's own global composer.json, which is a fact
		// about the machine, not a project lockfile.
		return exec.Command("composer", "global", "remove", p.Name), nil
	case "mise":
		if p.Version == "" {
			return nil, fmt.Errorf("mise needs the installed version to uninstall %s, and kho was not given one", p.Name)
		}
		return exec.Command("mise", "uninstall", p.Name+"@"+p.Version), nil
	case "go":
		if p.Path == "" {
			return nil, fmt.Errorf("go has no uninstall; remove the %s binary yourself and it stops being listed", p.Name)
		}
		return nil, fmt.Errorf("go has no uninstall; %s is %s, so remove that file yourself and it stops being listed", p.Name, p.Path)
	case "skills":
		return nil, fmt.Errorf("kho doesn't remove skills; run npx skills remove %s, or unlink it from each agent in the TUI", p.Name)
	}
	return nil, fmt.Errorf("kho can't remove %s packages yet", p.Source)
}
