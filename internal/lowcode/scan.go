package lowcode

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/redact"
)

// secretHosts are hosts whose address, with its path, is itself the secret.
var secretHosts = []struct{ host, prefix string }{
	{"discord.com", "/api/webhooks/"}, {"discordapp.com", "/api/webhooks/"}, {"hooks.slack.com", "/"},
	{"hooks.zapier.com", "/hooks/"}, {"outlook.office.com", "/webhook"}, {"webhook.office.com", "/"},
}

// scanner finds secret-looking values in a subtree. It stores a fingerprint,
// a length class and a guessed kind of each, and the path to it; never the value.
type scanner struct {
	eng  *redact.Engine
	key  redact.Key
	rd   *rd
	file int
}

const maxLocation = 16

// isExpr reports a value that a platform evaluates: an n8n expression, a
// template, or a Zapier mapping. It is data here and is never evaluated.
func isExpr(s string) bool {
	return strings.HasPrefix(s, "=") || strings.Contains(s, "{{") || strings.Contains(s, "${")
}

// walk scans every key and string below n. node names the node it sits in.
func (s *scanner) walk(n *parse.Node, agent, node string, path []string, line int) {
	if n == nil {
		return
	}
	switch n.Kind {
	case parse.String:
		s.value(n, lastKey(path), agent, node, path, line)
	case parse.Map:
		pair := pairKey(n)
		for _, e := range n.Entries {
			if s.eng.MatchesShape([]byte(e.Key)) {
				s.add(agent, node, append(path, e.Key), "token-shape", e.Key, false, e.Line+line-1)
			}
			if pair != "" && e.Key == "value" && e.Value.Kind == parse.String {
				s.value(e.Value, pair, agent, node, append(path, e.Key), line)
				continue
			}
			s.walk(e.Value, agent, node, append(path, e.Key), line)
		}
	case parse.List:
		for i, it := range n.Items {
			s.walk(it, agent, node, append(path, strconv.Itoa(i)), line)
		}
	}
}

func lastKey(path []string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if _, err := strconv.Atoi(path[i]); err != nil {
			return path[i]
		}
	}
	return ""
}

// pairKey returns the name of a name/value pair such as a header parameter
// {"name": "Authorization", "value": "..."}, so the value is judged by its name.
func pairKey(m *parse.Node) string {
	name := m.Get("name")
	if name == nil || name.Kind != parse.String || m.Get("value") == nil {
		return ""
	}
	return name.Value
}

func (s *scanner) value(n *parse.Node, key, agent, node string, path []string, line int) {
	v := n.Value
	if len(v) > MaxString {
		s.rd.limit(LimitStringLength, 1)
		v = v[:MaxString]
	}
	if len(v) < 4 || isExpr(v) {
		return
	}
	kind, inURL := s.classify(key, v)
	if kind == "" {
		return
	}
	s.add(agent, node, path, kind, v, inURL, n.Line+line-1)
}

func (s *scanner) classify(key, v string) (kind string, inURL bool) {
	if u := secretURL(v); u {
		return "webhook-url", true
	}
	switch {
	case s.eng.MatchesShape([]byte(v)):
		return "token-shape", strings.Contains(v, "://")
	case key != "" && s.eng.IsSecretKey(key) && !s.eng.KeepValue(v):
		return "secret-key", strings.Contains(v, "://")
	}
	if r := s.eng.Textual([]byte(v), s.key); r.Skipped == "" && r.Redactions > 0 {
		return "key-value", false
	}
	return "", false
}

func secretURL(v string) bool {
	if !strings.Contains(v, "://") {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(v))
	if err != nil || u.Host == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for _, h := range secretHosts {
		if (host == h.host || strings.HasSuffix(host, "."+h.host)) && strings.HasPrefix(u.Path, h.prefix) && u.Path != h.prefix {
			return true
		}
	}
	return false
}

func (s *scanner) add(agent, node string, path []string, kind, secret string, inURL bool, line int) {
	loc := make([]string, 0, maxLocation)
	for i, seg := range path {
		if i == maxLocation {
			break
		}
		if len(seg) > MaxUnknownLen {
			seg = cutUTF8(seg, MaxUnknownLen)
		}
		if s.eng.MatchesShape([]byte(seg)) {
			seg = "(secret-shaped name)"
		}
		loc = append(loc, seg)
	}
	fp := s.key.Fingerprint([]byte(secret))
	id := agent + "\x00" + node + "\x00" + strings.Join(loc, "\x1f") + "\x00" + fp
	if s.rd.seenLit[id] {
		return
	}
	s.rd.seenLit[id] = true
	if s.rd.litCount[agent] >= MaxLiterals {
		s.rd.limit(LimitLiteralsPerAgt, 1)
		return
	}
	s.rd.litCount[agent]++
	s.rd.imp.Rows.Literals = append(s.rd.imp.Rows.Literals, Literal{Where: Where{File: s.file, Line: max(line, 0)}, Agent: agent, Node: node,
		Location: loc, KindGuess: kind, LengthClass: redact.LenClass(len(secret)), Fingerprint: fp, InURL: inURL})
}

func cutUTF8(s string, n int) string {
	if n >= len(s) {
		return s
	}
	for n > 0 && n < len(s) && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// safeEndpoint reduces a URL to what is safe to keep: scheme, host, port and a
// short path of plain segments. The query, the user information and a path that
// may hold a token are dropped. A URL that is an expression gives "".
func safeEndpoint(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || isExpr(raw) || len(raw) > 2048 {
		return "", raw != ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "ws" && u.Scheme != "wss") {
		return "", false
	}
	out := u.Scheme + "://" + strings.ToLower(u.Host)
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	plain := u.Path == "" || len(segs) <= 4
	for _, sg := range segs {
		if len(sg) > 32 || strings.IndexFunc(sg, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.')
		}) >= 0 || secretURL(raw) {
			plain = false
		}
	}
	switch {
	case u.Path == "" || u.Path == "/":
	case plain:
		out += "/" + strings.Join(segs, "/")
	default:
		out += "/*"
	}
	return out, false
}
