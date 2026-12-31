package sentinel

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// The expected keys follow the Java CallerKey.
func TestCallerKey(t *testing.T) {
	cases := map[string]string{
		"":                               "unknown",
		"   ":                            "unknown",
		"203.0.113.7":                    "203.0.113.7",
		"2001:db8:1:2:3:4:5:6":           "2001:db8:1:2::/64",
		"2001:0db8:0001:0002::1":         "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff:ffff:ffff:ff": "2001:db8:1:2::/64",
		"::1":                            "0:0:0:0::/64",
		"[::1]":                          "0:0:0:0::/64",
		"fe80::1%en0":                    "fe80:0:0:0::/64",
		"::ffff:1.2.3.4":                 "1.2.3.4",
		"zz:zz":                          "unknown",
	}
	for in, want := range cases {
		if got := CallerKey(in); got != want {
			t.Errorf("CallerKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClientAddress(t *testing.T) {
	proxies, err := ParseProxies([]string{"10.0.0.1", "172.16.0.0/12"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	cases := []struct {
		name, peer, forwarded string
		proxies               Proxies
		want                  string
	}{
		{"no proxy listed, header ignored", "198.51.100.9:4000", "1.1.1.1", nil, "198.51.100.9"},
		{"peer is not a proxy, header ignored", "198.51.100.9:4000", "1.1.1.1", proxies, "198.51.100.9"},
		{"peer is the proxy", "10.0.0.1:4000", "203.0.113.7", proxies, "203.0.113.7"},
		{"a client wrote its own entry first", "10.0.0.1:4000", "6.6.6.6, 203.0.113.7", proxies, "203.0.113.7"},
		{"two of our proxies in a row", "10.0.0.1:4000", "203.0.113.7, 172.16.3.4", proxies, "203.0.113.7"},
		{"proxy sent no header", "10.0.0.1:4000", "", proxies, "10.0.0.1"},
		{"only proxies in the header", "10.0.0.1:4000", "172.16.3.4", proxies, "10.0.0.1"},
		{"ipv6 peer", "[2001:db8::1]:4000", "", nil, "2001:db8::1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = c.peer
			if c.forwarded != "" {
				r.Header.Set("X-Forwarded-For", c.forwarded)
			}
			if got := c.proxies.ClientAddress(r); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
	if _, err := ParseProxies([]string{"not-an-address"}); err == nil {
		t.Error("a bad proxy entry was accepted")
	}
}

// The expected keys were computed outside this code base, from the definition the Java
// Honeytokens uses: HMAC-SHA256 of "caller:<caller>" then of "check:<id>", sixteen hex digits each.
func TestHoneytokensMatchTheReference(t *testing.T) {
	h := NewHoneytokens("test-secret")
	cases := map[string]string{
		"203.0.113.7":         "gs_live_6b81a0bb89a8b47a3828353eeee498c1",
		"account:tenant-a/u1": "gs_live_3a8576115543f29fa857d3f1d32d72f3",
	}
	for caller, want := range cases {
		if got := h.IssueFor(caller); got != want {
			t.Errorf("IssueFor(%q) = %s, want %s", caller, got, want)
		}
		if id, ok := h.FindIn("x-api-key: " + want + " trailing"); !ok || id != h.IDOf(caller) {
			t.Errorf("own key not recognized: %q %v", id, ok)
		}
	}
	if NewHoneytokens("parity-secret").IssueFor("127.0.0.1") != "gs_live_5af5ace600b7b4c072e4be12f3963595" {
		t.Error("another secret gives another key")
	}
}

func TestHoneytokensRefuseLookalikes(t *testing.T) {
	h := NewHoneytokens("test-secret")
	for _, text := range []string{
		"",
		"gs_live_",
		"gs_live_6b81a0bb89a8b47a0000000000000000",      // right id, wrong check
		"gs_live_00000000000000003828353eeee498c1",      // wrong id, a real check of another id
		"GS_LIVE_6B81A0BB89A8B47A3828353EEEE498C1",      // upper case is not the format
		NewHoneytokens("other").IssueFor("203.0.113.7"), // signed with another secret
	} {
		if id, ok := h.FindIn(text); ok {
			t.Errorf("%q recognized as %s", text, id)
		}
	}
	// A lookalike before the real one does not hide it.
	text := "gs_live_6b81a0bb89a8b47a0000000000000000 gs_live_6b81a0bb89a8b47a3828353eeee498c1"
	if _, ok := h.FindIn(text); !ok {
		t.Error("the real key after a lookalike was missed")
	}
}

func TestHoneytokensWithoutASecretStillWork(t *testing.T) {
	a, b := NewHoneytokens(""), NewHoneytokens("")
	key := a.IssueFor("c")
	if _, ok := a.FindIn(key); !ok {
		t.Error("own key not recognized")
	}
	if _, ok := b.FindIn(key); ok {
		t.Error("two instances without a secret should not share keys")
	}
}

func TestDecoys(t *testing.T) {
	for _, path := range []string{"/.env", "/api/v1/admin/config", "/actuator/env"} {
		page, ok := DecoyPage(path, "gs_live_TOKEN")
		if !ok || !strings.Contains(page.Body, "gs_live_TOKEN") || strings.Contains(page.Body, "{{token}}") {
			t.Errorf("%s: decoy wrong: %v %q", path, ok, page.Body)
		}
	}
	if _, ok := DecoyPage("/.ENV", "t"); ok {
		t.Error("a decoy path is matched exactly")
	}
	if !IsScannerPath("/.git/config") || !IsScannerPath("/WP-Login.php") || IsScannerPath("/actuator/audit") {
		t.Error("scanner paths wrong")
	}
}
