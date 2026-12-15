package proxy

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strings"
)

// Credentials is a single username/password for the listener. Both values are
// compared as SHA-256 digests in constant time, and both comparisons always
// run, so timing reveals neither which field was wrong nor the length.
type Credentials struct{ user, pass [sha256.Size]byte }

func NewCredentials(user, pass string) *Credentials {
	return &Credentials{sha256.Sum256([]byte(user)), sha256.Sum256([]byte(pass))}
}

func (c *Credentials) Check(user, pass string) bool {
	u, p := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(pass))
	return subtle.ConstantTimeCompare(c.user[:], u[:])&subtle.ConstantTimeCompare(c.pass[:], p[:]) == 1
}

// checkBasic validates a "Proxy-Authorization" header value.
func (c *Credentials) checkBasic(h string) bool {
	scheme, enc, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return false
	}
	user, pass, _ := strings.Cut(string(raw), ":")
	return c.Check(user, pass)
}
