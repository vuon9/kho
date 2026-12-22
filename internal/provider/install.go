package provider

import (
	"errors"
	"fmt"
	"os/exec"

	"github.com/vuon9/kho/internal/vuln"
)

// p comes from a Searcher or a Finder, so Version is empty and Latest is the
// newest version the registry gave.
func InstallNewCmd(p Package, version string) (*exec.Cmd, error) {
	if p.Source == "skills" {
		// The skills CLI installs the newest commit, so there is no version to
		// choose; the version word on a candidate is only for the screen.
		skill := p.Entry
		if skill == "" {
			skill = p.Name
		}
		if p.Repo == "" || skill == "" {
			return nil, errors.New("this skill has no repository to install from")
		}
		return exec.Command("npx", "-y", "skills", "add", p.Repo, "--skill", skill, "-g", "-y", "--json"), nil
	}
	if version == "" {
		return nil, fmt.Errorf("no version to install for %s", p.Name)
	}
	switch p.Source {
	case "brew", "cask":
		if TagVersion(version) != TagVersion(p.Latest) {
			return nil, errors.New("Homebrew can only install the newest version, " + p.Latest)
		}
		if p.Source == "cask" {
			return exec.Command("brew", "install", "--cask", p.Name), nil
		}
		return exec.Command("brew", "install", "--formula", p.Name), nil
	case "npm":
		return exec.Command("npm", "install", "-g", p.Name+"@"+version), nil
	case "bun", "pnpm":
		return homeCommand(p.Source, "add", "-g", p.Name+"@"+version), nil
	case "yarn":
		return homeCommand("yarn", "global", "add", p.Name+"@"+version), nil
	case "cargo":
		return homeCommand("cargo", "install", p.Name+"@"+version), nil
	case "gem":
		return homeCommand("gem", "install", p.Name, "-v", version), nil
	case "pip":
		return homeCommand("python3", "-m", "pip", "install", p.Name+"=="+version), nil
	case "pipx":
		return exec.Command("pipx", "install", p.Name+"=="+version), nil
	case "uv":
		return exec.Command("uv", "tool", "install", p.Name+"=="+version), nil
	case "composer":
		return exec.Command("composer", "global", "require", p.Name+":"+version), nil
	case "go":
		if p.Entry == "" {
			return nil, errors.New("this package has no main package path to install from")
		}
		return exec.Command("go", "install", p.Entry+"@"+version), nil
	}
	return nil, fmt.Errorf("kho can't install new %s packages yet", p.Source)
}

func InstallCmd(p Package, version string) (*exec.Cmd, error) {
	if p.Lockfile != "" {
		return nil, fmt.Errorf("%s comes from %s, and kho doesn't change project lockfiles", p.Name, p.Lockfile)
	}
	if p.Pinned {
		return nil, fmt.Errorf("%s is pinned, so kho leaves it where it is", p.Name)
	}
	if OffRegistry(p) {
		return nil, fmt.Errorf("%s was installed from %s, not a registry, so kho can't choose a version of it", p.Name, p.Origin)
	}
	switch p.Source {
	case "brew", "cask":
		if TagVersion(version) != TagVersion(p.Latest) {
			return nil, errors.New("Homebrew can only install the newest version, " + p.Latest)
		}
		if p.Source == "cask" {
			return exec.Command("brew", "upgrade", "--cask", p.Name), nil
		}
		return exec.Command("brew", "upgrade", p.Name), nil
	case "npm":
		return exec.Command("npm", "install", "-g", p.Name+"@"+version), nil
	case "bun", "pnpm":
		return homeCommand(p.Source, "add", "-g", p.Name+"@"+version), nil
	case "yarn":
		return homeCommand("yarn", "global", "add", p.Name+"@"+version), nil
	case "cargo":
		return homeCommand("cargo", "install", p.Name+"@"+version), nil
	case "gem":
		// gem keeps versions side by side and Ruby loads the newest.
		if vuln.Compare(version, p.Version) < 0 {
			return nil, fmt.Errorf("gem would keep %s %s beside the older one, and Ruby loads the newest", p.Name, p.Version)
		}
		return homeCommand("gem", "install", p.Name, "-v", version), nil
	case "pip":
		return homeCommand("python3", "-m", "pip", "install", p.Name+"=="+version), nil
	case "pipx":
		return exec.Command("pipx", "install", "--force", p.Name+"=="+version), nil
	case "uv":
		return exec.Command("uv", "tool", "install", "--force", p.Name+"=="+version), nil
	case "go":
		if p.Entry == "" {
			return nil, errors.New("this binary has no main package recorded to install from")
		}
		return exec.Command("go", "install", p.Entry+"@"+version), nil
	case "composer":
		return exec.Command("composer", "global", "require", p.Name+":"+version), nil
	case "mise":
		return exec.Command("mise", "install", p.Name+"@"+version), nil
	case "skills":
		if version != p.Latest {
			return nil, errors.New("the skills CLI installs only the newest commit of a skill")
		}
		return exec.Command("npx", "-y", "skills", "update", "-g", p.Name), nil
	}
	return nil, fmt.Errorf("kho can't install %s packages yet", p.Source)
}
