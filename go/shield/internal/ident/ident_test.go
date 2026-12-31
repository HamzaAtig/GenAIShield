package ident

import (
	"strings"
	"testing"
)

// The cases follow the Java SafeIdentifier pattern [A-Za-z0-9][A-Za-z0-9._-]{0,127}.
func TestSafe(t *testing.T) {
	good := []string{"a", "tenant-a", "T1", "a.b_c-d", "0", strings.Repeat("a", 128)}
	bad := []string{"", "-a", ".a", "_a", "a b", "a;b", "a'b", "a/b", "é", "a\n", strings.Repeat("a", 129)}
	for _, s := range good {
		if !Safe(s) {
			t.Errorf("%q should be safe", s)
		}
	}
	for _, s := range bad {
		if Safe(s) {
			t.Errorf("%q should be refused", s)
		}
	}
}
