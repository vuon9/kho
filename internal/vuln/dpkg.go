package vuln

import "strings"

// CompareFor orders versions in the way the query's ecosystem does.
func CompareFor(ecosystem, a, b string) int {
	name, _, _ := strings.Cut(ecosystem, ":")
	if name == "Debian" || name == "Ubuntu" {
		return CompareDpkg(a, b)
	}
	return Compare(a, b)
}

// CompareDpkg follows dpkg's version ordering: [epoch:]upstream[-revision].
func CompareDpkg(a, b string) int {
	ae, au, ar, aok := splitDebVersion(a)
	be, bu, br, bok := splitDebVersion(b)
	if !aok || !bok {
		return Compare(a, b)
	}
	if c := compareDigits(ae, be); c != 0 {
		return c
	}
	if c := verrevcmp(au, bu); c != 0 {
		return c
	}
	return verrevcmp(ar, br)
}

func splitDebVersion(v string) (epoch, upstream, revision string, ok bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", "", "", false
	}
	epoch = "0"
	if i := strings.IndexByte(v, ':'); i >= 0 {
		if i == 0 || !digits(v[:i]) {
			return "", "", "", false
		}
		epoch = strings.TrimLeft(v[:i], "0")
		if epoch == "" {
			epoch = "0"
		}
		v = v[i+1:]
	}
	if v == "" {
		return "", "", "", false
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		if i == len(v)-1 || i == 0 {
			return "", "", "", false
		}
		upstream, revision = v[:i], v[i+1:]
	} else {
		upstream = v
	}
	return epoch, upstream, revision, true
}

func digits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func compareDigits(a, b string) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// verrevcmp checks non-digits, then numerics, left to right. The order is
// ~ first, then the end, then letters, then everything else.
func verrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		firstDiff := 0
		for (i < len(a) && !isdigit(a[i])) || (j < len(b) && !isdigit(b[j])) {
			ac, bc := 0, 0
			if i < len(a) {
				ac = dpkgOrder(a[i])
			}
			if j < len(b) {
				bc = dpkgOrder(b[j])
			}
			if ac != bc {
				return ac - bc
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		for i < len(a) && isdigit(a[i]) && j < len(b) && isdigit(b[j]) {
			if firstDiff == 0 {
				firstDiff = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if i < len(a) && isdigit(a[i]) {
			return 1
		}
		if j < len(b) && isdigit(b[j]) {
			return -1
		}
		if firstDiff != 0 {
			return firstDiff
		}
	}
	return 0
}

func dpkgOrder(c byte) int {
	switch {
	case isdigit(c):
		return 0
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		return int(c)
	case c == '~':
		return -1
	case c != 0:
		return int(c) + 256
	}
	return 0
}

func isdigit(c byte) bool { return c >= '0' && c <= '9' }
