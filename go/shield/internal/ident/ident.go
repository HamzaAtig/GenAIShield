// Package ident holds the allow-list an identifier must match before it is trusted: a tenant, a
// role, a document id. It is the Go counterpart of the Java SafeIdentifier, with the same rule:
// a letter or a digit first, then letters, digits, dot, underscore or hyphen, 128 characters at most.
package ident

// MaxLen is the longest identifier accepted.
const MaxLen = 128

// Safe reports whether s matches [A-Za-z0-9][A-Za-z0-9._-]{0,127}.
func Safe(s string) bool {
	if s == "" || len(s) > MaxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if alnum {
			continue
		}
		if i > 0 && (c == '.' || c == '_' || c == '-') {
			continue
		}
		return false
	}
	return true
}
