package httpapi

import (
	"fmt"
	"time"
)

// FormatInstant renders a time the way Java's Instant.toString() (ISO_INSTANT) does: UTC, a
// trailing Z, and fractional seconds in a block of 0, 3, 6 or 9 digits. This keeps the audit
// timestamps byte-identical with the Java endpoint, so nothing is lost in the comparison.
func FormatInstant(t time.Time) string {
	t = t.UTC()
	base := t.Format("2006-01-02T15:04:05")
	n := t.Nanosecond()
	if n == 0 {
		return base + "Z"
	}
	digits := 9
	switch {
	case n%1_000_000 == 0:
		digits = 3
	case n%1_000 == 0:
		digits = 6
	}
	return base + "." + fmt.Sprintf("%09d", n)[:digits] + "Z"
}
