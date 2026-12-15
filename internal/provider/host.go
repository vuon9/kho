package provider

import (
	"os"
	"strconv"
	"strings"
)

// osRelease is the part of /etc/os-release kho needs to know which system
// package manager belongs here, and which OSV ecosystem its packages use.
type osRelease struct {
	ID, VersionID, IDLike string
}

var hostOS = currentOS

func currentOS() osRelease {
	for _, path := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		data, err := os.ReadFile(path)
		if err == nil {
			return parseOSRelease(string(data))
		}
	}
	return osRelease{}
}

func parseOSRelease(data string) osRelease {
	var out osRelease
	for line := range strings.SplitSeq(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			if unquoted, err := strconv.Unquote(value); err == nil {
				value = unquoted
			}
		} else if len(value) >= 2 && value[0] == '\'' && value[len(value)-1] == '\'' {
			value = value[1 : len(value)-1]
		}
		switch key {
		case "ID":
			out.ID = value
		case "VERSION_ID":
			out.VersionID = value
		case "ID_LIKE":
			out.IDLike = value
		}
	}
	return out
}

// family is the system package manager, or "" for a distribution kho does
// not read this release.
func (o osRelease) family() string {
	for _, id := range append([]string{o.ID}, strings.Fields(o.IDLike)...) {
		switch id {
		case "debian", "ubuntu":
			return "dpkg"
		case "fedora", "rhel", "centos", "rocky", "almalinux", "ol", "amzn":
			return "dnf"
		}
	}
	return ""
}

// osv is the release-scoped OSV ecosystem for this host, or "" when OSV has
// no verified name for it. Only the distribution kho names get a claim; a
// derivative keeps the packages and gets a coverage gap instead.
func (o osRelease) osv() string {
	switch o.ID {
	case "debian":
		if numeric(o.VersionID) {
			return "Debian:" + o.VersionID
		}
	case "ubuntu":
		if dotted(o.VersionID) {
			if ubuntuLTS(o.VersionID) {
				return "Ubuntu:" + o.VersionID + ":LTS"
			}
			return "Ubuntu:" + o.VersionID
		}
	}
	return ""
}

// Ubuntu releases an LTS in April of every even year.
func ubuntuLTS(version string) bool {
	year, month, ok := strings.Cut(version, ".")
	if !ok || month != "04" {
		return false
	}
	n, err := strconv.Atoi(year)
	return err == nil && n%2 == 0
}

func numeric(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func dotted(s string) bool {
	if s == "" || !strings.Contains(s, ".") {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if !numeric(part) {
			return false
		}
	}
	return true
}
