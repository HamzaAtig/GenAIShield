package httpapi

import (
	"strconv"
	"strings"
)

// JavaDouble renders a float the way Java's Double.toString (and so Jackson) does: an
// integer-valued double keeps a trailing ".0". This keeps the policy thresholds byte-identical
// with the Java endpoint, where Go's default would drop the decimal (2.0 becomes "2").
type JavaDouble float64

// MarshalJSON writes the value with at least one fractional digit.
func (d JavaDouble) MarshalJSON() ([]byte, error) {
	s := strconv.FormatFloat(float64(d), 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return []byte(s), nil
}
