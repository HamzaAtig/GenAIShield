package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
)

// The Java actuator binds a write argument through a conversion service, so a number or a boolean
// may arrive as a JSON string ("30", "true"). These types accept what Java accepts, so a client
// written against the Java service keeps working. A missing field, a null and an empty string all
// mean "not set". Anything else that does not fit the type is refused.

var errNotBindable = errors.New("value does not fit the parameter")

// text returns the trimmed content when the JSON value is a string.
func text(raw []byte) (string, bool) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return strings.TrimSpace(s), true
}

func isNull(raw []byte) bool { return bytes.Equal(bytes.TrimSpace(raw), []byte("null")) }

// optInt is an optional integer of at most the given bit size.
type optInt struct {
	set   bool
	value int64
	bits  int
}

func (o *optInt) parse(raw []byte, bits int) error {
	literal := string(bytes.TrimSpace(raw))
	if s, ok := text(raw); ok {
		if s == "" {
			return nil
		}
		literal = s
	} else if isNull(raw) {
		return nil
	}
	n, err := strconv.ParseInt(literal, 10, bits)
	if err != nil {
		return errNotBindable
	}
	o.set, o.value, o.bits = true, n, bits
	return nil
}

// optInt32 is an optional 32-bit integer, the Java Integer parameter.
type optInt32 struct{ optInt }

func (o *optInt32) UnmarshalJSON(raw []byte) error { return o.parse(raw, 32) }

// optInt64 is an optional 64-bit integer, the Java Long parameter.
type optInt64 struct{ optInt }

func (o *optInt64) UnmarshalJSON(raw []byte) error { return o.parse(raw, 64) }

func (o optInt) intPtr() *int {
	if !o.set {
		return nil
	}
	n := int(o.value)
	return &n
}

func (o optInt) int64Ptr() *int64 {
	if !o.set {
		return nil
	}
	n := o.value
	return &n
}

// optFloat is an optional decimal number, the Java Double parameter.
type optFloat struct {
	set   bool
	value float64
}

func (o *optFloat) UnmarshalJSON(raw []byte) error {
	literal := string(bytes.TrimSpace(raw))
	if s, ok := text(raw); ok {
		if s == "" {
			return nil
		}
		literal = s
	} else if isNull(raw) {
		return nil
	} else if len(literal) > 0 && (literal[0] == 't' || literal[0] == 'f' || literal[0] == '{' || literal[0] == '[') {
		return errNotBindable
	}
	f, err := strconv.ParseFloat(literal, 64)
	if err != nil {
		return errNotBindable
	}
	o.set, o.value = true, f
	return nil
}

func (o optFloat) ptr() *float64 {
	if !o.set {
		return nil
	}
	f := o.value
	return &f
}

// optBool is an optional boolean, the Java Boolean parameter. As a string it takes the words the
// Spring converter takes.
type optBool struct {
	set   bool
	value bool
}

func (o *optBool) UnmarshalJSON(raw []byte) error {
	switch literal := string(bytes.TrimSpace(raw)); literal {
	case "true":
		o.set, o.value = true, true
		return nil
	case "false":
		o.set, o.value = true, false
		return nil
	case "null":
		return nil
	case "1":
		// A number reaches the Java converter as its text: 1 and 0 are booleans, 2 is not.
		o.set, o.value = true, true
		return nil
	case "0":
		o.set, o.value = true, false
		return nil
	}
	s, ok := text(raw)
	if !ok {
		return errNotBindable
	}
	switch strings.ToLower(s) {
	case "":
		return nil
	case "true", "on", "yes", "1":
		o.set, o.value = true, true
	case "false", "off", "no", "0":
		o.set, o.value = true, false
	default:
		return errNotBindable
	}
	return nil
}

func (o optBool) ptr() *bool {
	if !o.set {
		return nil
	}
	b := o.value
	return &b
}
