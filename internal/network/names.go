package network

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/Vasant18/muster/internal/catalog"
)

// ValidName lower-cases a host name and removes one trailing dot; ok is false
// when it is not 1 to 253 bytes of a-z 0-9 - _ . with labels of 1 to 63 bytes.
func ValidName(s string) (string, bool) { return catalog.NormalizeName(s) }

// ValidIdent is ValidName for a user or a device name taken from a proxy, which
// may also hold @ and a backslash.
func ValidIdent(s string) (string, bool) {
	if n, ok := catalog.NormalizeName(s); ok {
		return n, true
	}
	if len(s) == 0 || len(s) > 253 || strings.TrimSuffix(s, ".") != s {
		return "", false
	}
	b := []byte(s)
	start := 0
	for i := 0; i <= len(b); i++ {
		if i < len(b) {
			c := b[i]
			switch {
			case c >= 'A' && c <= 'Z':
				b[i] = c + 'a' - 'A'
				continue
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '@', c == '\\':
				continue
			case c != '.':
				return "", false
			}
		}
		if n := i - start; n == 0 || n > 63 {
			return "", false
		}
		start = i + 1
	}
	return string(b), true
}

func sum12(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])[:12]
}

// uaProduct reduces a user agent to its product token: the text before the
// first "/" or space, of A-Za-z0-9._- and at most 40 characters, with a short
// plain version. "" when nothing usable remains.
func uaProduct(ua string) string {
	end := strings.IndexAny(ua, "/ ")
	token := ua
	rest := ""
	if end >= 0 {
		token, rest = ua[:end], ua[end:]
	}
	if len(token) == 0 || len(token) > 40 || !tokenChars(token, false) {
		return ""
	}
	if after, ok := strings.CutPrefix(rest, "/"); ok {
		v, _, _ := strings.Cut(after, " ")
		if len(v) >= 1 && len(v) <= 20 && tokenChars(v, false) {
			return token + "/" + v
		}
	}
	return token
}

func tokenChars(s string, allowSlash bool) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || allowSlash && c == '/') {
			return false
		}
	}
	return true
}

// plainText cleans a string from a log for the one place it is listed (an
// unread field name): printable ASCII only, anything else becomes "_", and the
// result is cut at n bytes.
func plainText(s string, n int) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < n; i++ {
		c := s[i]
		if c >= 0x20 && c < 0x7f && !strings.ContainsRune("=+@\"'\\<>|`", rune(c)) {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}
