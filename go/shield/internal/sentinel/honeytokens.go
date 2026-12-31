package sentinel

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"regexp"
	"strings"
)

const (
	tokenPrefix = "gs_live_"
	tokenPart   = 16
)

var tokenFormat = regexp.MustCompile(tokenPrefix + "([0-9a-f]{16})([0-9a-f]{16})")

// Honeytokens are fake admin keys that open nothing. Each caller gets its own, always the same
// one, so a key seen later from another address still names the caller that stole it. Same
// derivation as the Java Honeytokens: with the same secret, both services issue and recognize
// the same keys.
type Honeytokens struct {
	secret []byte
}

// NewHoneytokens builds the issuer. Without a configured secret, keys issued before a restart
// are no longer recognized.
func NewHoneytokens(configuredSecret string) *Honeytokens {
	if strings.TrimSpace(configuredSecret) == "" {
		secret := make([]byte, 32)
		_, _ = rand.Read(secret)
		return &Honeytokens{secret: secret}
	}
	return &Honeytokens{secret: []byte(configuredSecret)}
}

// IssueFor returns the caller's key.
func (h *Honeytokens) IssueFor(caller string) string {
	id := h.IDOf(caller)
	return tokenPrefix + id + h.sign("check:"+id)
}

// IDOf is the public part of the key: safe to log, it links the theft and the use.
func (h *Honeytokens) IDOf(caller string) string {
	return h.sign("caller:" + caller)
}

// FindIn returns the id of the first genuine key found in the text.
func (h *Honeytokens) FindIn(text string) (string, bool) {
	if !strings.Contains(text, tokenPrefix) {
		return "", false
	}
	for _, m := range tokenFormat.FindAllStringSubmatch(text, -1) {
		if subtle.ConstantTimeCompare([]byte(h.sign("check:"+m[1])), []byte(m[2])) == 1 {
			return m[1], true
		}
	}
	return "", false
}

func (h *Honeytokens) sign(value string) string {
	mac := hmac.New(sha256.New, h.secret)
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))[:tokenPart]
}
