package httpapi

import (
	"testing"
	"time"
)

func TestFormatInstantMatchesJava(t *testing.T) {
	cases := []struct {
		nsec int
		want string
	}{
		{0, "2026-12-31T08:58:44Z"},
		{100_000_000, "2026-12-31T08:58:44.100Z"},
		{123_000_000, "2026-12-31T08:58:44.123Z"},
		{123_456_000, "2026-12-31T08:58:44.123456Z"},
		{123_456_789, "2026-12-31T08:58:44.123456789Z"},
	}
	for _, c := range cases {
		at := time.Date(2026, 12, 31, 8, 58, 44, c.nsec, time.UTC)
		if got := FormatInstant(at); got != c.want {
			t.Errorf("nsec %d: got %q, want %q", c.nsec, got, c.want)
		}
	}
}

func TestFormatInstantConvertsToUTC(t *testing.T) {
	paris := time.FixedZone("CET", 3600)
	at := time.Date(2026, 12, 31, 9, 58, 44, 0, paris)
	if got := FormatInstant(at); got != "2026-12-31T08:58:44Z" {
		t.Errorf("got %q, want the UTC instant", got)
	}
}
