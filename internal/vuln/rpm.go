package vuln

import "strings"

// Fedora names the data `dnf advisory` reads. OSV has no such ecosystem, so a
// query with it must never go to OSV.
const Fedora = "Fedora"

// CompareRPM follows rpm's ordering of [epoch:]version[-release].
func CompareRPM(a, b string) int {
	ae, av, ar := splitEVR(a)
	be, bv, br := splitEVR(b)
	if c := rpmvercmp(ae, be); c != 0 {
		return c
	}
	if c := rpmvercmp(av, bv); c != 0 {
		return c
	}
	return rpmvercmp(ar, br)
}

func splitEVR(evr string) (epoch, version, release string) {
	epoch, rest, ok := strings.Cut(evr, ":")
	if !ok {
		epoch, rest = "0", evr
	}
	version, release, _ = strings.Cut(rest, "-")
	return epoch, version, release
}

func rpmvercmp(a, b string) int {
	alnum := func(c byte) bool { return isdigit(c) || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
	separator := func(r rune) bool { return r != '~' && r != '^' && (r > 127 || !alnum(byte(r))) }
	for {
		a, b = strings.TrimLeftFunc(a, separator), strings.TrimLeftFunc(b, separator)
		// A tilde sorts before everything, even the end.
		if at, bt := strings.HasPrefix(a, "~"), strings.HasPrefix(b, "~"); at || bt {
			if at != bt {
				return boolRank(bt) - boolRank(at)
			}
			a, b = a[1:], b[1:]
			continue
		}
		// A caret sorts after the end and before anything else.
		if ac, bc := strings.HasPrefix(a, "^"), strings.HasPrefix(b, "^"); ac || bc {
			switch {
			case ac && bc:
				a, b = a[1:], b[1:]
				continue
			case ac && b == "":
				return 1
			case bc && a == "":
				return -1
			case ac:
				return -1
			}
			return 1
		}
		if a == "" || b == "" {
			return boolRank(a != "") - boolRank(b != "")
		}
		sa, sb := segment(a), segment(b)
		a, b = a[len(sa):], b[len(sb):]
		switch {
		case isdigit(sa[0]) != isdigit(sb[0]):
			return boolRank(isdigit(sa[0])) - boolRank(isdigit(sb[0]))
		case isdigit(sa[0]):
			if c := compareDigits(strings.TrimLeft(sa, "0"), strings.TrimLeft(sb, "0")); c != 0 {
				return c
			}
		default:
			if c := strings.Compare(sa, sb); c != 0 {
				return c
			}
		}
	}
}

// segment is the leading run of digits or of letters.
func segment(s string) string {
	i := 1
	for i < len(s) && isdigit(s[i]) == isdigit(s[0]) && (isdigit(s[i]) || s[i]|0x20 >= 'a' && s[i]|0x20 <= 'z') {
		i++
	}
	return s[:i]
}
