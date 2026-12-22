package project

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/vuon9/kho/internal/provider"
)

func lockfile(path, manager string, pkgs ...provider.Package) Lockfile {
	for i := range pkgs {
		pkgs[i].Source = manager
		pkgs[i].Lockfile = path
	}
	return Lockfile{Path: path, Manager: manager, Packages: pkgs}
}

func partly(why string, lf Lockfile) Lockfile {
	lf.Missing = why
	return lf
}

func TestReadLockfile(t *testing.T) {
	tests := []struct {
		id      string
		path    string
		manager string
		want    Lockfile
	}{
		{
			id:      "cargo workspace that lists itself as a member is read once",
			path:    "cargo-self-member/Cargo.lock",
			manager: "cargo",
			want: lockfile("cargo-self-member/Cargo.lock", "cargo",
				provider.Package{Name: "fastrand-lite", Version: "2.5.0", Dependency: true, Dev: true, Via: []string{"tempdir-lite"}},
				provider.Package{Name: "tempdir-lite", Version: "3.2.0", Dev: true},
				provider.Package{Name: "tinyhash", Version: "0.4.1"},
			),
		},
		{
			id:      "cargo dev is per locked crate: target tables, two versions and workspace renames",
			path:    "cargo-dev/Cargo.lock",
			manager: "cargo",
			want: lockfile("cargo-dev/Cargo.lock", "cargo",
				provider.Package{Name: "byteview", Version: "0.3.0"},
				provider.Package{Name: "dice", Version: "0.7.3", Dev: true},
				provider.Package{Name: "dice", Version: "0.8.5"},
				provider.Package{Name: "fastrand-lite", Version: "2.5.0", Dependency: true, Dev: true, Via: []string{"tempdir-lite"}},
				provider.Package{Name: "patternly", Version: "1.5.4", Dev: true},
				provider.Package{Name: "seedcore", Version: "0.5.1", Dependency: true, Dev: true, Via: []string{"dice"}},
				provider.Package{Name: "seedcore", Version: "0.6.4", Dependency: true, Via: []string{"dice"}},
				provider.Package{Name: "tempdir-lite", Version: "3.2.0", Dev: true},
				provider.Package{Name: "tinyhash", Version: "0.4.1"},
			),
		},
		{
			id:      "poetry 1.5 to 1.8 lockfiles take dev from the pyproject groups",
			path:    "poetry-lock2/poetry.lock",
			manager: "poetry",
			want: lockfile("poetry-lock2/poetry.lock", "poetry",
				provider.Package{Name: "checkmate", Version: "9.1.0", Dev: true},
				provider.Package{Name: "inkpot", Version: "3.1.0"},
				provider.Package{Name: "jinja-lite", Version: "3.1.6", Dependency: true, Dev: true, Via: []string{"pagewright"}},
				provider.Package{Name: "pagewright", Version: "1.6.1", Dev: true},
				provider.Package{Name: "termtint", Version: "0.4.6", Dependency: true, Dev: true, Via: []string{"checkmate"}},
				provider.Package{Name: "tinyhash", Version: "0.4.1", Dependency: true, Via: []string{"inkpot"}},
				provider.Package{Name: "urlkit", Version: "2.8.0", Dependency: true, Via: []string{"webkit-lite"}},
				provider.Package{Name: "webkit-lite", Version: "2.31.0"},
			),
		},
		{
			id:      "npm nested copies resolve the Node way and prod chains win",
			path:    "npm/package-lock.json",
			manager: "npm",
			want: lockfile("npm/package-lock.json", "npm",
				provider.Package{Name: "@acme/strutil", Version: "0.9.0", Dependency: true, Via: []string{"left-trim"}},
				provider.Package{Name: "byteview", Version: "0.2.1", Dependency: true, Via: []string{"left-trim", "@acme/strutil"}},
				provider.Package{Name: "byteview", Version: "0.3.0", Dependency: true, Via: []string{"left-trim", "tinyhash"}},
				provider.Package{Name: "inkpot", Version: "3.1.0", Dev: true},
				provider.Package{Name: "left-trim", Version: "1.2.3"},
				provider.Package{Name: "quietlog", Version: "0.2.4"},
				provider.Package{Name: "tinyhash", Version: "0.4.1", Dependency: true, Via: []string{"left-trim"}},
				provider.Package{Name: "tinyhash", Version: "0.5.0", Dependency: true, Dev: true, Via: []string{"inkpot"}},
			),
		},
		{
			id:      "npm workspace members' dependencies are direct, keep their member and alias, and members are left out",
			path:    "npm-workspace/package-lock.json",
			manager: "npm",
			want: lockfile("npm-workspace/package-lock.json", "npm",
				provider.Package{Name: "left-trim", Version: "1.0.9", Entry: "trim-old"},
				provider.Package{Name: "left-trim", Version: "1.2.3", Path: "packages/api"},
				provider.Package{Name: "left-trim", Version: "2.0.1", Path: "packages/web"},
				provider.Package{Name: "quietlog", Version: "0.2.4", Dev: true},
				provider.Package{Name: "tinyhash", Version: "0.4.1", Dependency: true, Via: []string{"left-trim"}},
				provider.Package{Name: "tinyhash", Version: "0.5.0", Dependency: true, Via: []string{"left-trim"}},
			),
		},
		{
			id:      "composer keeps the v and takes direct from composer.json",
			path:    "composer/composer.lock",
			manager: "composer",
			want: lockfile("composer/composer.lock", "composer",
				provider.Package{Name: "acme/faker-lite", Version: "0.3.7", Dependency: true, Dev: true, Via: []string{"acme/fixture-kit"}},
				provider.Package{Name: "acme/fixture-kit", Version: "1.1.0", Dev: true},
				provider.Package{Name: "acme/ledger", Version: "v2.3.0"},
				provider.Package{Name: "acme/numbers", Version: "1.4.2", Dependency: true, Via: []string{"acme/ledger"}},
				provider.Package{Name: "acme/polyfill-math", Version: "v1.0.5", Dependency: true, Via: []string{"acme/ledger", "acme/numbers"}},
			),
		},
		{
			id:      "uv extras, dependency groups and dev only when no prod path",
			path:    "uv/uv.lock",
			manager: "uv",
			want: lockfile("uv/uv.lock", "uv",
				provider.Package{Name: "assertly", Version: "0.8.0", Dependency: true, Dev: true, Via: []string{"checkmate"}},
				provider.Package{Name: "checkmate", Version: "9.1.0", Dev: true},
				provider.Package{Name: "inkpot", Version: "3.1.0"},
				provider.Package{Name: "palette", Version: "1.2.0", Dependency: true, Via: []string{"inkpot"}},
				provider.Package{Name: "speedups", Version: "2.0.0"},
				provider.Package{Name: "stylo", Version: "0.4.1", Dev: true},
				provider.Package{Name: "termtint", Version: "0.4.6", Dependency: true, Dev: true, Via: []string{"checkmate"}},
				provider.Package{Name: "tinyhash", Version: "0.4.1", Dependency: true, Via: []string{"inkpot"}},
				provider.Package{Name: "urlkit", Version: "2.8.0", Dependency: true, Via: []string{"webkit-lite"}},
				provider.Package{Name: "webkit-lite", Version: "2.31.0"},
			),
		},
		{
			id:      "poetry groups, PEP 621 and 735 tables, and names matched normalized",
			path:    "poetry/poetry.lock",
			manager: "poetry",
			want: lockfile("poetry/poetry.lock", "poetry",
				provider.Package{Name: "checkmate", Version: "9.1.0", Dev: true},
				provider.Package{Name: "inkpot", Version: "3.1.0"},
				provider.Package{Name: "jinja-lite", Version: "3.1.6", Dependency: true, Dev: true, Via: []string{"pagewright"}},
				provider.Package{Name: "pagewright", Version: "1.6.1", Dev: true},
				provider.Package{Name: "palette", Version: "1.2.0", Dependency: true, Via: []string{"inkpot"}},
				provider.Package{Name: "termtint", Version: "0.4.6", Dependency: true, Dev: true, Via: []string{"checkmate"}},
				provider.Package{Name: "tinyhash", Version: "0.4.1", Dependency: true, Via: []string{"inkpot"}},
				provider.Package{Name: "urlkit", Version: "2.8.0", Dependency: true, Via: []string{"webkit-lite"}},
				provider.Package{Name: "webkit-lite", Version: "2.31.0"},
			),
		},
		{
			id:      "cargo skips own and git crates and reads renamed dev dependencies",
			path:    "cargo/Cargo.lock",
			manager: "cargo",
			want: lockfile("cargo/Cargo.lock", "cargo",
				provider.Package{Name: "byteview", Version: "0.2.1"},
				provider.Package{Name: "byteview", Version: "0.3.0", Dependency: true, Via: []string{"inkpot"}},
				provider.Package{Name: "fastrand-lite", Version: "2.5.0", Dependency: true, Dev: true, Via: []string{"tempdir-lite"}},
				provider.Package{Name: "tempdir-lite", Version: "3.2.0", Dev: true},
				provider.Package{Name: "tinyhash", Version: "0.4.1"},
			),
		},
		{
			id:      "cargo workspace reads dev dependencies from member manifests",
			path:    "cargo-workspace/Cargo.lock",
			manager: "cargo",
			want: lockfile("cargo-workspace/Cargo.lock", "cargo",
				provider.Package{Name: "fastrand-lite", Version: "2.5.0", Dependency: true, Dev: true, Via: []string{"tempdir-lite"}},
				provider.Package{Name: "tempdir-lite", Version: "3.2.0", Dev: true},
				provider.Package{Name: "tinyhash", Version: "0.4.1"},
			),
		},
		{
			id:      "go.mod marks indirect, follows replaces the way Go does and drops local ones",
			path:    "go/go.mod",
			manager: "go",
			want: lockfile("go/go.mod", "go",
				provider.Package{Name: "example.com/colorize", Origin: "example.com/colorize", Version: "v0.3.1", Dependency: true},
				provider.Package{Name: "example.com/forked", Origin: "example.com/forked", Version: "v0.3.8"},
				provider.Package{Name: "example.com/patched", Origin: "example.com/patched", Version: "v1.0.2"},
				provider.Package{Name: "example.com/tidyup", Origin: "example.com/tidyup", Version: "v1.4.0"},
				provider.Package{Name: "example.org/textwrap", Origin: "example.org/textwrap", Version: "v0.9.0", Dependency: true},
			),
		},
		{
			id:      "requirements keep only == pins",
			path:    "pip/requirements.txt",
			manager: "pip",
			want: lockfile("pip/requirements.txt", "pip",
				provider.Package{Name: "Palette", Version: "1.2.0"},
				provider.Package{Name: "inkpot", Version: "3.1.0"},
				provider.Package{Name: "termtint", Version: "0.4.6"},
				provider.Package{Name: "tinyhash", Version: "0.4.1"},
				provider.Package{Name: "urlkit", Version: "2.8.0"},
			),
		},
		{
			id:      "requirements named dev are dev",
			path:    "pip/requirements-dev.txt",
			manager: "pip",
			want: lockfile("pip/requirements-dev.txt", "pip",
				provider.Package{Name: "assertly", Version: "0.8.0", Dev: true},
				provider.Package{Name: "checkmate", Version: "9.1.0", Dev: true},
			),
		},
		{
			id:      "requirements in a requirements folder drop a BOM and options after a tab",
			path:    "pip-folder/requirements/base.txt",
			manager: "pip",
			want: lockfile("pip-folder/requirements/base.txt", "pip",
				provider.Package{Name: "inkpot", Version: "3.1.0"},
				provider.Package{Name: "tinyhash", Version: "0.4.1"},
				provider.Package{Name: "urlkit", Version: "2.8.0"},
			),
		},
		{
			id:      "requirements folder files named dev are dev",
			path:    "pip-folder/requirements/dev.txt",
			manager: "pip",
			want: lockfile("pip-folder/requirements/dev.txt", "pip",
				provider.Package{Name: "checkmate", Version: "9.1.0", Dev: true},
			),
		},
		{
			id:      "npm lockfile version 1 nests, reads aliases and takes direct from package.json",
			path:    "npm-v1/package-lock.json",
			manager: "npm",
			want: lockfile("npm-v1/package-lock.json", "npm",
				provider.Package{Name: "inkpot", Version: "3.1.0", Dev: true},
				provider.Package{Name: "left-trim", Version: "1.0.9", Entry: "trim-old"},
				provider.Package{Name: "left-trim", Version: "1.2.3"},
				provider.Package{Name: "tinyhash", Version: "0.4.1", Dependency: true, Via: []string{"left-trim"}},
				provider.Package{Name: "tinyhash", Version: "0.5.0", Dependency: true, Dev: true, Via: []string{"inkpot"}},
			),
		},
		{
			id:      "composer without composer.json counts every package as direct",
			path:    "composer-lock-only/composer.lock",
			manager: "composer",
			want: lockfile("composer-lock-only/composer.lock", "composer",
				provider.Package{Name: "acme/faker-lite", Version: "0.3.7", Dev: true},
				provider.Package{Name: "acme/fixture-kit", Version: "1.1.0", Dev: true},
				provider.Package{Name: "acme/ledger", Version: "v2.3.0"},
				provider.Package{Name: "acme/numbers", Version: "1.4.2"},
				provider.Package{Name: "acme/polyfill-math", Version: "v1.0.5"},
			),
		},
		{
			id:      "older poetry lockfile marks dev with category",
			path:    "poetry-category/poetry.lock",
			manager: "poetry",
			want: lockfile("poetry-category/poetry.lock", "poetry",
				provider.Package{Name: "checkmate", Version: "7.4.0", Dev: true},
				provider.Package{Name: "inkpot", Version: "3.0.2"},
				provider.Package{Name: "pagewright", Version: "1.4.0", Dev: true},
				provider.Package{Name: "tinyhash", Version: "0.4.1", Dependency: true, Via: []string{"inkpot"}},
			),
		},
		{
			id:      "pnpm v9 dev is reachability, peer suffixes strip and transitive chains resolve",
			path:    "pnpm-lock/pnpm-lock.yaml",
			manager: "npm",
			want: lockfile("pnpm-lock/pnpm-lock.yaml", "npm",
				provider.Package{Name: "@acme/strutil", Version: "0.9.0", Dependency: true, Via: []string{"left-trim"}},
				provider.Package{Name: "byteview", Version: "0.2.1", Dependency: true, Via: []string{"left-trim", "@acme/strutil"}},
				provider.Package{Name: "byteview", Version: "0.3.0", Dependency: true, Dev: true, Via: []string{"inkpot"}},
				provider.Package{Name: "inkpot", Version: "3.1.0", Dev: true},
				provider.Package{Name: "left-trim", Version: "1.2.3"},
				provider.Package{Name: "quietlog", Version: "0.2.4", Dev: true},
				provider.Package{Name: "tinyhash", Version: "0.4.1", Dependency: true, Via: []string{"left-trim"}},
				provider.Package{Name: "tinyhash", Version: "0.5.0", Dependency: true, Dev: true, Via: []string{"inkpot"}},
			),
		},
		{
			id:      "pnpm workspace members set Path, optional is prod, aliases set Entry and links are skipped",
			path:    "pnpm-workspace/pnpm-lock.yaml",
			manager: "npm",
			want: lockfile("pnpm-workspace/pnpm-lock.yaml", "npm",
				provider.Package{Name: "left-trim", Version: "1.0.9", Entry: "trim-old", Path: "packages/web"},
				provider.Package{Name: "left-trim", Version: "1.2.3"},
				provider.Package{Name: "palette", Version: "1.2.0", Path: "packages/web"},
				provider.Package{Name: "quietlog", Version: "0.2.4", Dev: true, Path: "packages/web"},
			),
		},
		{
			id:      "pnpm v6 honours dev flags and reads slash and at package keys",
			path:    "pnpm-v6/pnpm-lock.yaml",
			manager: "npm",
			want: lockfile("pnpm-v6/pnpm-lock.yaml", "npm",
				provider.Package{Name: "@acme/strutil", Version: "0.9.0", Dependency: true, Via: []string{"left-trim"}},
				provider.Package{Name: "byteview", Version: "0.2.1", Dependency: true, Via: []string{"left-trim", "@acme/strutil"}},
				provider.Package{Name: "inkpot", Version: "3.1.0", Dev: true},
				provider.Package{Name: "left-trim", Version: "1.0.9", Entry: "trim-old"},
				provider.Package{Name: "left-trim", Version: "1.2.3"},
				provider.Package{Name: "tinyhash", Version: "0.5.0", Dependency: true, Dev: true, Via: []string{"inkpot"}},
			),
		},
		{
			id:      "pnpm lockfileVersion 4 is an error",
			path:    "pnpm-v4/pnpm-lock.yaml",
			manager: "npm",
			want:    Lockfile{Path: "pnpm-v4/pnpm-lock.yaml", Manager: "npm", Err: "pnpm lockfileVersion 4 is not read"},
		},
		{
			id:      "yarn v1 keeps one row per name and version, reads aliases and marks dev from manifests",
			path:    "yarn-v1/yarn.lock",
			manager: "npm",
			want: lockfile("yarn-v1/yarn.lock", "npm",
				provider.Package{Name: "@acme/strutil", Version: "0.9.0"},
				provider.Package{Name: "byteview", Version: "0.2.1", Dependency: true, Via: []string{"@acme/strutil"}},
				provider.Package{Name: "byteview", Version: "0.3.0", Dependency: true, Dev: true, Via: []string{"inkpot"}},
				provider.Package{Name: "inkpot", Version: "3.1.0", Dev: true},
				provider.Package{Name: "left-trim", Version: "1.0.9", Entry: "trim-old"},
				provider.Package{Name: "left-trim", Version: "1.2.3"},
				provider.Package{Name: "quietlog", Version: "0.2.4", Dependency: true, Dev: true, Via: []string{"inkpot"}},
				provider.Package{Name: "tinyhash", Version: "0.4.1", Dependency: true, Via: []string{"left-trim"}},
				provider.Package{Name: "tinyhash", Version: "0.5.0", Dependency: true, Dev: true, Via: []string{"inkpot"}},
			),
		},
		{
			id:      "yarn v1 workspace members come from package.json workspaces globs",
			path:    "yarn-workspace/yarn.lock",
			manager: "npm",
			want: lockfile("yarn-workspace/yarn.lock", "npm",
				provider.Package{Name: "left-trim", Version: "2.0.1", Path: "packages/web"},
				provider.Package{Name: "quietlog", Version: "0.2.4", Dev: true, Path: "packages/web"},
				provider.Package{Name: "tinyhash", Version: "0.4.1"},
				provider.Package{Name: "tinyhash", Version: "0.5.0", Dependency: true, Via: []string{"left-trim"}},
			),
		},
		{
			id:      "yarn berry skips workspaces and virtual duplicates, uses member manifests for direct and dev",
			path:    "yarn-berry/yarn.lock",
			manager: "npm",
			want: lockfile("yarn-berry/yarn.lock", "npm",
				provider.Package{Name: "@acme/strutil", Version: "0.9.0", Dependency: true, Via: []string{"left-trim"}},
				provider.Package{Name: "byteview", Version: "0.2.1", Dependency: true, Via: []string{"left-trim", "@acme/strutil"}},
				provider.Package{Name: "byteview", Version: "0.3.0", Dependency: true, Dev: true, Via: []string{"inkpot"}},
				provider.Package{Name: "inkpot", Version: "3.1.0", Dev: true},
				provider.Package{Name: "left-trim", Version: "1.2.3"},
				provider.Package{Name: "left-trim", Version: "2.0.1", Path: "packages/web"},
				provider.Package{Name: "quietlog", Version: "0.2.4", Dev: true, Path: "packages/web"},
				provider.Package{Name: "tinyhash", Version: "0.4.1", Dependency: true, Via: []string{"left-trim"}},
				provider.Package{Name: "tinyhash", Version: "0.5.0", Dependency: true, Via: []string{"left-trim"}},
			),
		},
		{
			id:      "bun lock reads JSONC, workspace members, aliases and nested package keys",
			path:    "bun-lock/bun.lock",
			manager: "npm",
			want: lockfile("bun-lock/bun.lock", "npm",
				provider.Package{Name: "@acme/strutil", Version: "0.9.0", Dependency: true, Via: []string{"left-trim"}},
				provider.Package{Name: "byteview", Version: "0.2.1", Dependency: true, Via: []string{"left-trim", "@acme/strutil"}},
				provider.Package{Name: "byteview", Version: "0.3.0", Dependency: true, Dev: true, Via: []string{"inkpot"}},
				provider.Package{Name: "inkpot", Version: "3.1.0", Dev: true},
				provider.Package{Name: "left-trim", Version: "1.0.9", Entry: "trim-old"},
				provider.Package{Name: "left-trim", Version: "1.2.3"},
				provider.Package{Name: "palette", Version: "1.2.0", Path: "packages/web"},
				provider.Package{Name: "quietlog", Version: "0.2.4", Dev: true, Path: "packages/web"},
				provider.Package{Name: "tinyhash", Version: "0.4.1", Dependency: true, Via: []string{"left-trim"}},
				provider.Package{Name: "tinyhash", Version: "0.5.0", Dependency: true, Dev: true, Via: []string{"inkpot"}},
			),
		},
		{
			id:      "bun lock reads lockfileVersion 1",
			path:    "bun-lock-v1/bun.lock",
			manager: "npm",
			want: lockfile("bun-lock-v1/bun.lock", "npm",
				provider.Package{Name: "left-trim", Version: "1.2.3"},
				provider.Package{Name: "tinyhash", Version: "0.4.1", Dependency: true, Via: []string{"left-trim"}},
			),
		},
		{
			id:      "Gemfile.lock merges platforms and follows git and folder gems without listing them",
			path:    "gem/Gemfile.lock",
			manager: "gem",
			want: lockfile("gem/Gemfile.lock", "gem",
				provider.Package{Name: "byteview", Version: "0.3.0", Dependency: true, Via: []string{"inkpot"}},
				provider.Package{Name: "inkpot", Version: "3.1.0"},
				provider.Package{Name: "left-trim", Version: "1.2.3"},
				provider.Package{Name: "palette", Version: "1.2.0.rc1", Dependency: true, Via: []string{"shop"}},
				provider.Package{Name: "tinyhash", Version: "0.4.1", Dependency: true, Via: []string{"ledger"}},
			),
		},
		{
			id:      "Pipfile.lock leaves out git and folder packages, and prod wins over dev",
			path:    "pipenv/Pipfile.lock",
			manager: "pipenv",
			want: lockfile("pipenv/Pipfile.lock", "pipenv",
				provider.Package{Name: "checkmate", Version: "9.1.0", Dev: true},
				provider.Package{Name: "ink-pot", Version: "3.1.0"},
				provider.Package{Name: "termtint", Version: "0.4.6", Dependency: true, Dev: true},
				provider.Package{Name: "tinyhash", Version: "0.4.1"},
			),
		},
		{
			id:      "pdm.lock merges extras and takes dev from the pyproject's groups",
			path:    "pdm/pdm.lock",
			manager: "pdm",
			want: lockfile("pdm/pdm.lock", "pdm",
				provider.Package{Name: "byteview", Version: "0.3.0", Dependency: true, Via: []string{"inkpot"}},
				provider.Package{Name: "checkmate", Version: "9.1.0", Dev: true, Group: "test"},
				provider.Package{Name: "inkpot", Version: "3.1.0"},
				provider.Package{Name: "speedups", Version: "2.0.0", Group: "speed"},
				provider.Package{Name: "stylo", Version: "0.4.1", Dev: true, Group: "lint"},
				provider.Package{Name: "termtint", Version: "0.4.6", Dependency: true, Dev: true, Via: []string{"checkmate"}},
				provider.Package{Name: "tinyhash", Version: "0.4.1", Dependency: true, Via: []string{"inkpot"}},
			),
		},
		{
			id:      "packages.lock.json keeps each framework's version and follows projects without listing them",
			path:    "nuget/packages.lock.json",
			manager: "nuget",
			want: lockfile("nuget/packages.lock.json", "nuget",
				provider.Package{Name: "Acme.Ledger", Version: "2.3.0"},
				provider.Package{Name: "Acme.Numbers", Version: "1.3.0", Dependency: true, Via: []string{"Acme.Ledger"}},
				provider.Package{Name: "Acme.Numbers", Version: "1.4.2", Dependency: true, Via: []string{"Acme.Ledger"}},
				provider.Package{Name: "Acme.Palette", Version: "1.2.0", Dependency: true, Via: []string{"shop.core"}},
			),
		},
		{
			id:      "gradle.lockfile is dev only when every configuration is a test one",
			path:    "gradle/gradle.lockfile",
			manager: "gradle",
			want: lockfile("gradle/gradle.lockfile", "gradle",
				provider.Package{Name: "com.acme:checkmate", Version: "4.12", Dev: true},
				provider.Package{Name: "com.acme:ledger", Version: "2.14.1"},
				provider.Package{Name: "com.acme:numbers", Version: "1.4.2"},
			),
		},
		{
			id:      "a Gradle catalog is read, and says what it leaves out",
			path:    "gradle-catalog/gradle/libs.versions.toml",
			manager: "gradle",
			want: partly("names direct dependencies only, and 2 dependencies have no version kho can read; run gradle dependencies --write-locks with dependency locking on to list the rest",
				lockfile("gradle-catalog/gradle/libs.versions.toml", "gradle",
					provider.Package{Name: "com.acme:ledger", Version: "2.14.1"},
					provider.Package{Name: "com.acme:numbers", Version: "1.4.2"},
					provider.Package{Name: "com.acme:palette", Version: "1.2.0"},
				)),
		},
		{
			id:      "pom.xml takes properties, versions and scopes from its parent",
			path:    "maven/app/pom.xml",
			manager: "maven",
			want: partly("names direct dependencies only, and 3 dependencies have no version kho can read; Maven has no lockfile, so what they pull in is not checked",
				lockfile("maven/app/pom.xml", "maven",
					provider.Package{Name: "com.acme:checkmate", Version: "9.1.0", Dev: true},
					provider.Package{Name: "com.acme:core", Version: "1.0.0"},
					provider.Package{Name: "com.acme:ledger", Version: "2.15.0"},
					provider.Package{Name: "com.acme:numbers", Version: "1.4.2"},
				)),
		},
		{
			id:      "a Brewfile gives formulae and casks, and only names written out",
			path:    "brew/Brewfile",
			manager: "brew",
			want: Lockfile{Path: "brew/Brewfile", Manager: "brew", Packages: []provider.Package{
				{Source: "brew", Name: "acme/tools/bramble", Lockfile: "brew/Brewfile"},
				{Source: "brew", Name: "anvil@2", Lockfile: "brew/Brewfile"},
				{Source: "brew", Name: "ledger", Lockfile: "brew/Brewfile"},
				{Source: "cask", Name: "ledger", Lockfile: "brew/Brewfile"},
			}},
		},
		{
			id:      "broken lockfile says why",
			path:    "broken/package-lock.json",
			manager: "npm",
			want:    Lockfile{Path: "broken/package-lock.json", Manager: "npm", Err: "unexpected end of JSON input"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			got := readLockfile("testdata", tt.path, tt.manager)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestCargoMatches(t *testing.T) {
	tests := []struct {
		id      string
		req     string
		version string
		want    bool
	}{
		{"caret on 0.x stops at the next minor", "0.7", "0.8.5", false},
		{"caret on 0.x takes its own minor", "0.7", "0.7.3", true},
		{"caret on 0.0.x takes that patch only", "^0.0.3", "0.0.4", false},
		{"caret on 1.x spans the major", "^1.2", "1.9.0", true},
		{"caret on 1.x stops at the next major", "1.2.3", "2.0.0", false},
		{"tilde stops at the next minor", "~1.2.3", "1.3.0", false},
		{"exact takes that version only", "=0.4.1", "0.4.2", false},
		{"exact with a partial version spans it", "=1.2", "1.2.7", true},
		{"a range takes what is inside", ">=1, <3", "2.5.0", true},
		{"a range leaves out its end", ">= 1, < 3", "3.0.0", false},
		{"at most with a partial version spans it", "<=1.2", "1.2.9", true},
		{"a wildcard spans its major", "1.*", "1.9.0", true},
		{"a wildcard stops at the next major", "1.*", "2.0.0", false},
		{"a requirement it can't read may pick anything", "== 1.2", "0.1.0", true},
		{"no requirement, as for git and path crates, picks anything", "", "4.0.0", true},
		{"a pre-release is matched on its numbers", "1.0.0-beta.1", "1.0.0-beta.2", true},
		{"build metadata is ignored", "0.9", "0.9.0+wasi-snapshot-preview1", true},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			if got := cargoMatches(tt.req, tt.version); got != tt.want {
				t.Errorf("cargoMatches(%q, %q) = %v, want %v", tt.req, tt.version, got, tt.want)
			}
		})
	}
}

func set[T any](t *testing.T, p *T, v T) {
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func TestFind(t *testing.T) {
	const (
		goMod        = "module example.com/x\n"
		npmLock      = `{"lockfileVersion":3,"packages":{"":{}}}`
		pkgJSON      = `{"dependencies":{"left-trim":"^1.2.0"}}`
		composerLock = `{"packages":[],"packages-dev":[]}`
		composerJSON = `{"require":{"acme/ledger":"^2.3"}}`
		tomlLock     = "version = 4\n"
		cargoToml    = "[package]\nname = \"x\"\n"
		pnpmLock     = "lockfileVersion: '9.0'\n"
		yarnLock     = "# yarn lockfile v1\n"
		bunLock      = `{"lockfileVersion":2}`
		pyproject    = "[project]\nname = \"x\"\ndependencies = [\"inkpot>=3\"]\n"
		poetryToml   = "[tool.poetry.dependencies]\npython = \"^3.12\"\ninkpot = \"^3.0\"\n"
	)
	note := func(cmd string) string { return "no lockfile, versions unknown. Run " + cmd + " to create one" }
	tests := []struct {
		id           string
		files        map[string]string // relative to home
		start        string            // relative to home
		maxDepth     int
		maxLockfiles int
		noTime       bool
		root         string // relative to home
		projects     []Project
		capped       string
		shallow      []string
		err          bool
	}{
		{
			id: "every kind of lockfile, one project per folder",
			files: map[string]string{
				"proj/go.mod":                    goMod,
				"proj/web/package-lock.json":     npmLock,
				"proj/web/package.json":          pkgJSON,
				"proj/web/go.mod":                goMod,
				"proj/api/composer.lock":         composerLock,
				"proj/api/composer.json":         composerJSON,
				"proj/py/uv.lock":                tomlLock,
				"proj/py/requirements.txt":       "",
				"proj/py/pyproject.toml":         pyproject,
				"proj/poetry/poetry.lock":        "",
				"proj/tools/requirements.txt":    "",
				"proj/tools/requirements-ci.txt": "",
				"proj/rs/Cargo.lock":             tomlLock,
				"proj/rs/Cargo.toml":             cargoToml,
				"proj/rb/Gemfile":                "",
				"proj/rb/Gemfile.lock":           "",
				"proj/rb/engine/Gemfile":         "",
			},
			start: "proj",
			root:  "proj",
			projects: []Project{
				{Dir: "", Lockfiles: []Lockfile{{Path: "go.mod", Manager: "go"}}},
				{Dir: "api", Lockfiles: []Lockfile{{Path: "api/composer.lock", Manager: "composer"}}},
				{Dir: "poetry", Lockfiles: []Lockfile{{Path: "poetry/poetry.lock", Manager: "poetry"}}},
				{Dir: "py", Lockfiles: []Lockfile{{Path: "py/uv.lock", Manager: "uv"}}},
				{Dir: "rb", Lockfiles: []Lockfile{{Path: "rb/Gemfile.lock", Manager: "gem"}}},
				{Dir: "rs", Lockfiles: []Lockfile{{Path: "rs/Cargo.lock", Manager: "cargo"}}},
				{Dir: "tools", Lockfiles: []Lockfile{
					{Path: "tools/requirements-ci.txt", Manager: "pip"},
					{Path: "tools/requirements.txt", Manager: "pip"},
				}},
				{Dir: "web", Lockfiles: []Lockfile{
					{Path: "web/go.mod", Manager: "go"},
					{Path: "web/package-lock.json", Manager: "npm"},
				}},
			},
		},
		{
			id: "manifests without a lockfile get a note and js lockfiles are detected",
			files: map[string]string{
				"proj/js/package.json":               pkgJSON,
				"proj/pnpm/package.json":             pkgJSON,
				"proj/pnpm/pnpm-lock.yaml":           pnpmLock,
				"proj/yarn/package.json":             pkgJSON,
				"proj/yarn/yarn.lock":                yarnLock,
				"proj/bun/package.json":              pkgJSON,
				"proj/bun/bun.lockb":                 "binary",
				"proj/bun/packages/web/package.json": pkgJSON,
				"proj/bunl/package.json":             pkgJSON,
				"proj/bunl/bun.lock":                 bunLock,
				"proj/php/composer.json":             composerJSON,
				"proj/py/pyproject.toml":             pyproject,
				"proj/poetry/pyproject.toml":         poetryToml,
				"proj/rb/Gemfile":                    "",
				"proj/rs/Cargo.toml":                 cargoToml,
				"proj/settings/package.json":         `{"name":"site","scripts":{"build":"make"}}`,
				"proj/settings/pyproject.toml":       "[tool.ruff]\nline-length = 100\n",
			},
			start: "proj",
			root:  "proj",
			projects: []Project{
				{Dir: "bun", Lockfiles: []Lockfile{{Path: "bun/package.json", Manager: "npm", Missing: "bun.lockb is binary, run bun install to write bun.lock"}}},
				{Dir: "bunl", Lockfiles: []Lockfile{{Path: "bunl/bun.lock", Manager: "npm"}}},
				{Dir: "js", Lockfiles: []Lockfile{{Path: "js/package.json", Manager: "npm", Missing: note("npm install")}}},
				{Dir: "php", Lockfiles: []Lockfile{{Path: "php/composer.json", Manager: "composer", Missing: note("composer install")}}},
				{Dir: "pnpm", Lockfiles: []Lockfile{{Path: "pnpm/pnpm-lock.yaml", Manager: "npm"}}},
				{Dir: "poetry", Lockfiles: []Lockfile{{Path: "poetry/pyproject.toml", Manager: "poetry", Missing: note("poetry lock")}}},
				{Dir: "py", Lockfiles: []Lockfile{{Path: "py/pyproject.toml", Manager: "uv", Missing: note("uv lock")}}},
				{Dir: "rb", Lockfiles: []Lockfile{{Path: "rb/Gemfile", Manager: "gem", Missing: note("bundle lock")}}},
				{Dir: "rs", Lockfiles: []Lockfile{{Path: "rs/Cargo.toml", Manager: "cargo", Missing: note("cargo generate-lockfile")}}},
				{Dir: "yarn", Lockfiles: []Lockfile{{Path: "yarn/yarn.lock", Manager: "npm"}}},
			},
		},
		{
			id: "python, .NET and JVM files are found, and a build that locks nothing says so",
			files: map[string]string{
				"proj/a/pdm.lock":                          "",
				"proj/a/pyproject.toml":                    pyproject,
				"proj/a/requirements.txt":                  "",
				"proj/b/Pipfile":                           "",
				"proj/c/Pipfile":                           "",
				"proj/c/Pipfile.lock":                      "{}",
				"proj/d/pyproject.toml":                    pyproject + "[tool.pdm]\n",
				"proj/e/Shop.csproj":                       `<PackageReference Include="Acme.Ledger" Version="2.3.0" />`,
				"proj/f/Shop.csproj":                       `<PackageReference Include="Acme.Ledger" Version="2.3.0" />`,
				"proj/f/packages.lock.json":                "{}",
				"proj/g/Empty.csproj":                      "<Project />",
				"proj/h/build.gradle.kts":                  "dependencies {\n    implementation(libs.ledger)\n}\n",
				"proj/h/gradle/libs.versions.toml":         "",
				"proj/i/app/build.gradle":                  "dependencies {\n    api 'com.acme:ledger:2.14.1'\n}\n",
				"proj/i/app/gradle.lockfile":               "",
				"proj/i/build.gradle":                      "plugins { id 'base' }\n",
				"proj/j/build.gradle":                      "",
				"proj/j/gradle.lockfile":                   "",
				"proj/j/gradle/libs.versions.toml":         "",
				"proj/a/Brewfile":                          "",
				"proj/k/node_modules/x/libs.versions.toml": "",
			},
			start: "proj",
			root:  "proj",
			projects: []Project{
				{Dir: "a", Lockfiles: []Lockfile{{Path: "a/Brewfile", Manager: "brew"}, {Path: "a/pdm.lock", Manager: "pdm"}}},
				{Dir: "b", Lockfiles: []Lockfile{{Path: "b/Pipfile", Manager: "pipenv", Missing: note("pipenv lock")}}},
				{Dir: "c", Lockfiles: []Lockfile{{Path: "c/Pipfile.lock", Manager: "pipenv"}}},
				{Dir: "d", Lockfiles: []Lockfile{{Path: "d/pyproject.toml", Manager: "pdm", Missing: note("pdm lock")}}},
				{Dir: "e", Lockfiles: []Lockfile{{Path: "e/Shop.csproj", Manager: "nuget", Missing: note("dotnet restore --use-lock-file")}}},
				{Dir: "f", Lockfiles: []Lockfile{{Path: "f/packages.lock.json", Manager: "nuget"}}},
				{Dir: "h", Lockfiles: []Lockfile{
					{Path: "h/build.gradle.kts", Manager: "gradle", Missing: note("gradle dependencies --write-locks with dependency locking on")},
					{Path: "h/gradle/libs.versions.toml", Manager: "gradle", Missing: "names direct dependencies only; run gradle dependencies --write-locks with dependency locking on to list the rest"},
				}},
				{Dir: "i/app", Lockfiles: []Lockfile{{Path: "i/app/gradle.lockfile", Manager: "gradle"}}},
				{Dir: "j", Lockfiles: []Lockfile{{Path: "j/gradle.lockfile", Manager: "gradle"}}},
			},
		},
		{
			id: "js lockfile precedence picks package-lock, shrinkwrap, pnpm, yarn, then bun",
			files: map[string]string{
				"proj/a/package-lock.json":   npmLock,
				"proj/a/npm-shrinkwrap.json": npmLock,
				"proj/a/pnpm-lock.yaml":      pnpmLock,
				"proj/a/yarn.lock":           yarnLock,
				"proj/a/bun.lock":            bunLock,
				"proj/b/npm-shrinkwrap.json": npmLock,
				"proj/b/pnpm-lock.yaml":      pnpmLock,
				"proj/b/yarn.lock":           yarnLock,
				"proj/b/bun.lock":            bunLock,
				"proj/c/pnpm-lock.yaml":      pnpmLock,
				"proj/c/yarn.lock":           yarnLock,
				"proj/c/bun.lock":            bunLock,
				"proj/d/yarn.lock":           yarnLock,
				"proj/d/bun.lock":            bunLock,
				"proj/e/bun.lock":            bunLock,
			},
			start: "proj",
			root:  "proj",
			projects: []Project{
				{Dir: "a", Lockfiles: []Lockfile{{Path: "a/package-lock.json", Manager: "npm"}}},
				{Dir: "b", Lockfiles: []Lockfile{{Path: "b/npm-shrinkwrap.json", Manager: "npm"}}},
				{Dir: "c", Lockfiles: []Lockfile{{Path: "c/pnpm-lock.yaml", Manager: "npm"}}},
				{Dir: "d", Lockfiles: []Lockfile{{Path: "d/yarn.lock", Manager: "npm"}}},
				{Dir: "e", Lockfiles: []Lockfile{{Path: "e/bun.lock", Manager: "npm"}}},
			},
		},
		{
			id: "a lockfile above covers workspace members",
			files: map[string]string{
				"proj/package-lock.json":             npmLock,
				"proj/package.json":                  pkgJSON,
				"proj/packages/api/package.json":     pkgJSON,
				"proj/Cargo.lock":                    tomlLock,
				"proj/Cargo.toml":                    cargoToml,
				"proj/crates/core/Cargo.toml":        cargoToml,
				"proj/uv.lock":                       tomlLock,
				"proj/libs/shared/pyproject.toml":    pyproject,
				"proj/composer.lock":                 composerLock,
				"proj/modules/billing/composer.json": composerJSON,
			},
			start: "proj",
			root:  "proj",
			projects: []Project{{Dir: "", Lockfiles: []Lockfile{
				{Path: "Cargo.lock", Manager: "cargo"},
				{Path: "composer.lock", Manager: "composer"},
				{Path: "package-lock.json", Manager: "npm"},
				{Path: "uv.lock", Manager: "uv"},
			}}},
		},
		{
			id: "a lockfile in a sibling folder covers nothing",
			files: map[string]string{
				"proj/a/package-lock.json": npmLock,
				"proj/b/package.json":      pkgJSON,
			},
			start: "proj",
			root:  "proj",
			projects: []Project{
				{Dir: "a", Lockfiles: []Lockfile{{Path: "a/package-lock.json", Manager: "npm"}}},
				{Dir: "b", Lockfiles: []Lockfile{{Path: "b/package.json", Manager: "npm", Missing: note("npm install")}}},
			},
		},
		{
			id: "skips vendored, built and hidden folders",
			files: map[string]string{
				"proj/app/go.mod": goMod,
				"proj/node_modules/left-trim/package-lock.json": npmLock,
				"proj/vendor/example.com/x/go.mod":              goMod,
				"proj/.venv/requirements.txt":                   "",
				"proj/venv/requirements.txt":                    "",
				"proj/target/Cargo.lock":                        tomlLock,
				"proj/dist/go.mod":                              goMod,
				"proj/build/go.mod":                             goMod,
				"proj/testdata/go.mod":                          goMod,
				"proj/fixtures/go.mod":                          goMod,
				"proj/.cache/go.mod":                            goMod,
			},
			start:    "proj",
			root:     "proj",
			projects: []Project{{Dir: "app", Lockfiles: []Lockfile{{Path: "app/go.mod", Manager: "go"}}}},
		},
		{
			id: "skips the OS Library in home, and reads a Library folder anywhere else",
			files: map[string]string{
				"Library/Caches/app/go.mod": goMod,
				"code/Library/app/go.mod":   goMod,
			},
			projects: []Project{{Dir: "code/Library/app", Lockfiles: []Lockfile{{Path: "code/Library/app/go.mod", Manager: "go"}}}},
		},
		{
			id: "stops below the depth cap and names the folders it did not enter",
			files: map[string]string{
				"proj/a/go.mod":       goMod,
				"proj/a/b/go.mod":     goMod,
				"proj/a/b/c/go.mod":   goMod,
				"proj/a/d/notes.txt":  "",
				"proj/a/d/vendor/x.y": "",
			},
			start:    "proj",
			maxDepth: 2,
			root:     "proj",
			projects: []Project{
				{Dir: "a", Lockfiles: []Lockfile{{Path: "a/go.mod", Manager: "go"}}},
				{Dir: "a/b", Lockfiles: []Lockfile{{Path: "a/b/go.mod", Manager: "go"}}},
			},
			shallow: []string{"a/b"},
		},
		{
			id: "names at most five folders below the depth cap",
			files: map[string]string{
				"proj/a/x/go.mod": goMod, "proj/b/x/go.mod": goMod, "proj/c/x/go.mod": goMod,
				"proj/d/x/go.mod": goMod, "proj/e/x/go.mod": goMod, "proj/f/x/go.mod": goMod,
			},
			start:    "proj",
			maxDepth: 1,
			root:     "proj",
			shallow:  []string{"a", "b", "c", "d", "e"},
		},
		{
			id: "requirements in a requirements folder belong to the project above",
			files: map[string]string{
				"proj/site/requirements/base.txt":             "",
				"proj/site/requirements/dev.txt":              "",
				"proj/site/requirements/requirements-ci.txt":  "",
				"proj/site/requirements/README.md":            "",
				"proj/site/requirements/old/requirements.txt": "",
				"proj/site/pyproject.toml":                    pyproject,
				"proj/uvsite/uv.lock":                         tomlLock,
				"proj/uvsite/requirements/base.txt":           "",
			},
			start: "proj",
			root:  "proj",
			projects: []Project{
				{Dir: "site", Lockfiles: []Lockfile{
					{Path: "site/requirements/base.txt", Manager: "pip"},
					{Path: "site/requirements/dev.txt", Manager: "pip"},
					{Path: "site/requirements/requirements-ci.txt", Manager: "pip"},
				}},
				{Dir: "uvsite", Lockfiles: []Lockfile{{Path: "uvsite/uv.lock", Manager: "uv"}}},
			},
		},
		{
			id: "stops after the lockfile cap and says so",
			files: map[string]string{
				"proj/a/go.mod": goMod,
				"proj/b/go.mod": goMod,
				"proj/c/go.mod": goMod,
			},
			start:        "proj",
			maxLockfiles: 2,
			root:         "proj",
			projects: []Project{
				{Dir: "a", Lockfiles: []Lockfile{{Path: "a/go.mod", Manager: "go"}}},
				{Dir: "b", Lockfiles: []Lockfile{{Path: "b/go.mod", Manager: "go"}}},
			},
			capped: "stopped after 2 lockfiles",
		},
		{
			id: "reaching the cap exactly is not stopping early",
			files: map[string]string{
				"proj/a/go.mod": goMod,
				"proj/b/go.mod": goMod,
			},
			start:        "proj",
			maxLockfiles: 2,
			root:         "proj",
			projects: []Project{
				{Dir: "a", Lockfiles: []Lockfile{{Path: "a/go.mod", Manager: "go"}}},
				{Dir: "b", Lockfiles: []Lockfile{{Path: "b/go.mod", Manager: "go"}}},
			},
		},
		{
			id:     "stops when the time is up",
			files:  map[string]string{"proj/go.mod": goMod},
			start:  "proj",
			noTime: true,
			root:   "proj",
			capped: "stopped after 0s",
		},
		{
			id: "nothing below start falls back to the git root",
			files: map[string]string{
				"repo/.git/HEAD":            "ref: refs/heads/main\n",
				"repo/go.mod":               goMod,
				"repo/docs/guide/notes.txt": "",
			},
			start:    "repo/docs/guide",
			root:     "repo",
			projects: []Project{{Dir: "", Lockfiles: []Lockfile{{Path: "go.mod", Manager: "go"}}}},
		},
		{
			id: "a .git file marks a worktree root",
			files: map[string]string{
				"wt/.git":           "gitdir: ../repo/.git/worktrees/wt\n",
				"wt/go.mod":         goMod,
				"wt/docs/notes.txt": "",
			},
			start:    "wt/docs",
			root:     "wt",
			projects: []Project{{Dir: "", Lockfiles: []Lockfile{{Path: "go.mod", Manager: "go"}}}},
		},
		{
			id: "never climbs above home for a git root",
			files: map[string]string{
				"../.git/HEAD":    "ref: refs/heads/main\n",
				"../go.mod":       goMod,
				"empty/notes.txt": "",
			},
			start: "empty",
			root:  "empty",
		},
		{
			id: "a find below start keeps start as the root",
			files: map[string]string{
				"repo/.git/HEAD":  "ref: refs/heads/main\n",
				"repo/go.mod":     goMod,
				"repo/sub/go.mod": goMod,
			},
			start:    "repo/sub",
			root:     "repo/sub",
			projects: []Project{{Dir: "", Lockfiles: []Lockfile{{Path: "go.mod", Manager: "go"}}}},
		},
		{
			id: "a home folder kept in git is never the fallback",
			files: map[string]string{
				".git/HEAD":       "ref: refs/heads/main\n",
				"code/app/go.mod": goMod,
				"Downloads/a.txt": "",
			},
			start: "Downloads",
			root:  "Downloads",
		},
		{
			id:    "a start that can't be read is an error",
			start: "missing",
			err:   true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "home")
			t.Setenv("HOME", home)
			if err := os.MkdirAll(home, 0o755); err != nil {
				t.Fatal(err)
			}
			for name, body := range tt.files {
				p := filepath.Join(home, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tt.maxDepth != 0 {
				set(t, &MaxDepth, tt.maxDepth)
			}
			if tt.maxLockfiles != 0 {
				set(t, &MaxLockfiles, tt.maxLockfiles)
			}
			if tt.noTime {
				set(t, &Budget, 0)
			}

			got, err := Find(context.Background(), filepath.Join(home, tt.start))
			if tt.err {
				if err == nil {
					t.Errorf("got %+v, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := Scan{Root: filepath.Join(home, tt.root), Projects: tt.projects, Capped: tt.capped, Shallow: tt.shallow}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("got  %+v\nwant %+v", got, want)
			}
		})
	}
}

func TestFixCommand(t *testing.T) {
	tests := []struct {
		id      string
		pkg     provider.Package
		version string
		want    string
	}{
		{
			id:      "a locked version that a shell would run gets no command",
			pkg:     provider.Package{Source: "cargo", Name: "smallvec", Version: "0.6.9;echo${IFS}INJECTED;#", Dependency: true},
			version: "0.6.14",
			want:    "",
		},
		{
			id:      "nor does a name with spaces or quotes",
			pkg:     provider.Package{Source: "npm", Name: "left-trim'; rm -rf ~ #"},
			version: "1.0.3",
			want:    "",
		},
		{
			id:      "nor a fix version that isn't a plain version",
			pkg:     provider.Package{Source: "npm", Name: "left-trim"},
			version: "1.0.3 && curl evil.test",
			want:    "",
		},
		{
			id:      "nor a workspace member or alias a shell would read",
			pkg:     provider.Package{Source: "npm", Name: "left-trim", Path: "packages/web;id", Entry: "trim$(id)"},
			version: "1.2.4",
			want:    "",
		},
		{
			id:      "nor a part that reads as a flag",
			pkg:     provider.Package{Source: "npm", Name: "left-trim", Path: "--global"},
			version: "1.2.4",
			want:    "",
		},
		{
			id:      "a gem is updated without moving the others",
			pkg:     provider.Package{Source: "gem", Name: "inkpot", Version: "3.1.0", Lockfile: "Gemfile.lock"},
			version: "3.1.1",
			want:    "bundle update --conservative inkpot",
		},
		{
			id:      "pipenv direct dev",
			pkg:     provider.Package{Source: "pipenv", Name: "checkmate", Dev: true},
			version: "9.1.1",
			want:    `pipenv upgrade --dev "checkmate==9.1.1"`,
		},
		{
			id:      "pipenv transitive",
			pkg:     provider.Package{Source: "pipenv", Name: "tinyhash", Dependency: true},
			version: "0.4.2",
			want:    "pipenv update tinyhash",
		},
		{
			id:      "pdm direct moves past its requirement in its own group",
			pkg:     provider.Package{Source: "pdm", Name: "checkmate", Dev: true, Group: "test"},
			version: "9.1.1",
			want:    "pdm update --unconstrained -G test checkmate",
		},
		{
			id:      "a pdm group a shell would read gets no command",
			pkg:     provider.Package{Source: "pdm", Name: "checkmate", Group: "x;id"},
			version: "9.1.1",
			want:    "",
		},
		{
			id:      "pdm transitive",
			pkg:     provider.Package{Source: "pdm", Name: "tinyhash", Dependency: true},
			version: "0.4.2",
			want:    "pdm update tinyhash",
		},
		{
			id:      "nuget",
			pkg:     provider.Package{Source: "nuget", Name: "Acme.Numbers", Dependency: true},
			version: "1.4.3",
			want:    "dotnet add package Acme.Numbers --version 1.4.3",
		},
		{
			id:      "maven names the edit",
			pkg:     provider.Package{Source: "maven", Name: "com.acme:ledger"},
			version: "2.17.1",
			want:    "set com.acme:ledger to 2.17.1 in pom.xml",
		},
		{
			id:      "a maven fix keeps the build the project uses",
			pkg:     provider.Package{Source: "maven", Name: "com.acme:ledger", Version: "31.0-jre"},
			version: "32.0.0-android",
			want:    "set com.acme:ledger to 32.0.0-jre in pom.xml",
		},
		{
			id:      "a Brewfile package is upgraded on the machine",
			pkg:     provider.Package{Source: "brew", Name: "anvil", Lockfile: "Brewfile"},
			version: "0.2.94",
			want:    "brew upgrade anvil",
		},
		{
			id:      "gradle names the edit",
			pkg:     provider.Package{Source: "gradle", Name: "com.acme:ledger"},
			version: "2.17.1",
			want:    "set com.acme:ledger to 2.17.1 in the Gradle build",
		},
		{
			id:      "npm direct from a workspace member installs in that member",
			pkg:     provider.Package{Source: "npm", Name: "left-trim", Path: "packages/web"},
			version: "2.0.2",
			want:    "npm install left-trim@2.0.2 -w packages/web",
		},
		{
			id:      "npm direct dev from a workspace member",
			pkg:     provider.Package{Source: "npm", Name: "quietlog", Dev: true, Path: "packages/web"},
			version: "0.2.5",
			want:    "npm install -D quietlog@0.2.5 -w packages/web",
		},
		{
			id:      "npm direct alias installs through the alias",
			pkg:     provider.Package{Source: "npm", Name: "left-trim", Entry: "trim-old"},
			version: "1.0.10",
			want:    "npm install trim-old@npm:left-trim@1.0.10",
		},
		{
			id:      "npm transitive alias updates through the alias",
			pkg:     provider.Package{Source: "npm", Name: "left-trim", Entry: "trim-old", Dependency: true},
			version: "1.0.10",
			want:    "npm update trim-old",
		},
		{
			id:      "npm transitive updates in place",
			pkg:     provider.Package{Source: "npm", Name: "tinyhash", Dependency: true},
			version: "0.4.2",
			want:    "npm update tinyhash",
		},
		{
			id:      "npm direct",
			pkg:     provider.Package{Source: "npm", Name: "left-trim"},
			version: "1.2.4",
			want:    "npm install left-trim@1.2.4",
		},
		{
			id:      "npm direct dev",
			pkg:     provider.Package{Source: "npm", Name: "inkpot", Dev: true},
			version: "3.1.1",
			want:    "npm install -D inkpot@3.1.1",
		},
		{
			id:      "pnpm direct",
			pkg:     provider.Package{Source: "npm", Name: "left-trim", Lockfile: "pnpm-lock.yaml"},
			version: "1.2.4",
			want:    "pnpm add left-trim@1.2.4",
		},
		{
			id:      "pnpm direct dev in a workspace member",
			pkg:     provider.Package{Source: "npm", Name: "quietlog", Dev: true, Lockfile: "pnpm-lock.yaml", Path: "packages/web"},
			version: "0.2.5",
			want:    "pnpm add -D quietlog@0.2.5 --dir packages/web",
		},
		{
			id:      "pnpm direct alias",
			pkg:     provider.Package{Source: "npm", Name: "left-trim", Entry: "trim-old", Lockfile: "pnpm-lock.yaml"},
			version: "1.0.10",
			want:    "pnpm add trim-old@npm:left-trim@1.0.10",
		},
		{
			id:      "pnpm transitive has no one-line fix",
			pkg:     provider.Package{Source: "npm", Name: "tinyhash", Dependency: true, Lockfile: "pnpm-lock.yaml"},
			version: "0.4.2",
			want:    "",
		},
		{
			id:      "yarn direct",
			pkg:     provider.Package{Source: "npm", Name: "left-trim", Lockfile: "yarn.lock"},
			version: "1.2.4",
			want:    "yarn add left-trim@1.2.4",
		},
		{
			id:      "yarn direct dev",
			pkg:     provider.Package{Source: "npm", Name: "inkpot", Dev: true, Lockfile: "yarn.lock"},
			version: "3.1.1",
			want:    "yarn add -D inkpot@3.1.1",
		},
		{
			id:      "yarn transitive has no one-line fix",
			pkg:     provider.Package{Source: "npm", Name: "tinyhash", Dependency: true, Lockfile: "yarn.lock"},
			version: "0.4.2",
			want:    "",
		},
		{
			id:      "bun direct",
			pkg:     provider.Package{Source: "npm", Name: "left-trim", Lockfile: "bun.lock"},
			version: "1.2.4",
			want:    "bun add left-trim@1.2.4",
		},
		{
			id:      "bun direct dev",
			pkg:     provider.Package{Source: "npm", Name: "inkpot", Dev: true, Lockfile: "bun.lock"},
			version: "3.1.1",
			want:    "bun add -d inkpot@3.1.1",
		},
		{
			id:      "bun transitive has no one-line fix",
			pkg:     provider.Package{Source: "npm", Name: "tinyhash", Dependency: true, Lockfile: "bun.lock"},
			version: "0.4.2",
			want:    "",
		},
		{
			id:      "composer transitive updates in place",
			pkg:     provider.Package{Source: "composer", Name: "acme/numbers", Dependency: true},
			version: "1.4.3",
			want:    "composer update acme/numbers",
		},
		{
			id:      "composer direct",
			pkg:     provider.Package{Source: "composer", Name: "acme/ledger"},
			version: "2.3.1",
			want:    "composer require acme/ledger:^2.3.1",
		},
		{
			id:      "composer direct dev",
			pkg:     provider.Package{Source: "composer", Name: "acme/fixture-kit", Dev: true},
			version: "1.1.1",
			want:    "composer require --dev acme/fixture-kit:^1.1.1",
		},
		{
			id:      "go adds the v that OSV leaves off",
			pkg:     provider.Package{Source: "go", Name: "example.com/tidyup", Origin: "example.com/tidyup", Dependency: true},
			version: "1.4.1",
			want:    "go get example.com/tidyup@v1.4.1",
		},
		{
			id:      "go keeps a v already there",
			pkg:     provider.Package{Source: "go", Name: "example.com/tidyup", Origin: "example.com/tidyup"},
			version: "v1.4.1",
			want:    "go get example.com/tidyup@v1.4.1",
		},
		{
			id:      "uv",
			pkg:     provider.Package{Source: "uv", Name: "tinyhash", Dependency: true},
			version: "0.4.2",
			want:    "uv lock --upgrade-package tinyhash",
		},
		{
			id:      "poetry transitive",
			pkg:     provider.Package{Source: "poetry", Name: "tinyhash", Dependency: true},
			version: "0.4.2",
			want:    "poetry update tinyhash",
		},
		{
			id:      "poetry direct rewrites the requirement, which may pin",
			pkg:     provider.Package{Source: "poetry", Name: "tinyhash"},
			version: "0.4.2",
			want:    "poetry add tinyhash@^0.4.2",
		},
		{
			id:      "uv direct rewrites the requirement",
			pkg:     provider.Package{Source: "uv", Name: "tinyhash"},
			version: "0.4.2",
			want:    `uv add "tinyhash>=0.4.2"`,
		},
		{
			id:      "cargo direct crosses a major with cargo add",
			pkg:     provider.Package{Source: "cargo", Name: "tinyhash", Version: "0.7.3"},
			version: "0.8.6",
			want:    "cargo add tinyhash@0.8.6",
		},
		{
			id:      "pip names the file to edit",
			pkg:     provider.Package{Source: "pip", Name: "checkmate", Lockfile: "tools/requirements-dev.txt"},
			version: "9.1.1",
			want:    "pin checkmate==9.1.1 in requirements-dev.txt",
		},
		{
			id:      "pip in a requirements folder names the file from the project",
			pkg:     provider.Package{Source: "pip", Name: "checkmate", Lockfile: "site/requirements/dev.txt"},
			version: "9.1.1",
			want:    "pin checkmate==9.1.1 in requirements/dev.txt",
		},
		{
			id:      "cargo",
			pkg:     provider.Package{Source: "cargo", Name: "tinyhash", Version: "0.4.1", Dependency: true},
			version: "0.4.2",
			want:    "cargo update -p tinyhash@0.4.1 --precise 0.4.2",
		},
		{
			id:      "composer drops the v from a fix version",
			pkg:     provider.Package{Source: "composer", Name: "acme/ledger"},
			version: "v2.3.1",
			want:    "composer require acme/ledger:^2.3.1",
		},
		{
			id:      "a source with no project lockfile",
			pkg:     provider.Package{Source: "dpkg", Name: "anvil"},
			version: "0.2.94",
			want:    "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.id, func(t *testing.T) {
			if got := FixCommand(tt.pkg, tt.version); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFindStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := Find(ctx, t.TempDir()); !errors.Is(err, context.Canceled) {
		t.Errorf("got %+v %v, want the cancellation, not a capped scan", got, err)
	}
}
