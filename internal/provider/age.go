package provider

import (
	"fmt"
	"time"
)

// Three days is also how long Dependabot waits by default.
const VeryNew = 72 * time.Hour

const DateUnknown = "publish date unknown"

// AgeNote is "" for a release old enough that advisories had time to appear.
func AgeNote(published, now time.Time) string {
	if published.IsZero() {
		return DateUnknown
	}
	age := now.Sub(published)
	if age >= VeryNew {
		return ""
	}
	when := "less than an hour ago"
	if h := int(age.Hours()); h >= 48 {
		when = fmt.Sprintf("%d days ago", h/24)
	} else if h > 1 {
		when = fmt.Sprintf("%d hours ago", h)
	} else if h == 1 {
		when = "1 hour ago"
	}
	return "published " + when + "; a bad release may not be reported yet"
}
