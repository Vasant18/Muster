package catalog

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// AI domain list categories.
const (
	CatModelAPI        = "model-api"
	CatAgentPlatform   = "agent-platform"
	CatCodingAssistant = "coding-assistant"
	CatMCPServer       = "mcp-server"
	CatModelHub        = "model-hub"
	CatChatApp         = "chat-app"
)

var aiCategories = []string{CatModelAPI, CatAgentPlatform, CatCodingAssistant, CatMCPServer, CatModelHub, CatChatApp}

// AIEntry is one service of the AI domain list and the names it uses.
type AIEntry struct {
	Key       string   `json:"key"`
	Match     string   `json:"match"` // exact, suffix or pattern
	Domain    string   `json:"domain"`
	Provider  string   `json:"provider"`
	Category  string   `json:"category"`
	Shared    bool     `json:"shared"`
	Tools     []string `json:"tools,omitempty"`
	Source    string   `json:"source"`
	Confirmed bool     `json:"confirmed"`
	Retired   bool     `json:"retired,omitempty"`
}

// CountsForRule reports whether traffic to the entry is software on a machine
// and not a person in a browser or a download.
func (e AIEntry) CountsForRule() bool {
	switch e.Category {
	case CatModelAPI, CatAgentPlatform, CatCodingAssistant, CatMCPServer:
		return !e.Shared
	}
	return false
}

// AIList is the AI domain list (ai-domains.json).
type AIList struct {
	Schema  string    `json:"schema"`
	Version string    `json:"version"`
	Entries []AIEntry `json:"entries"`

	byKey  map[string]int
	exact  map[string]int
	suffix map[string]int
	pats   []patternEntry
}

type patternEntry struct {
	labels []string
	at     int
}

const maxAIEntries = 2000

var (
	aiKeyRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	aiProviderRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)
	aiToolRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)
	aiVersionRe  = regexp.MustCompile(`^[0-9]{4}\.(0[1-9]|1[0-2])\.[0-9]{1,4}$`)
	aiDomainRe   = regexp.MustCompile(`^[a-z0-9*][a-z0-9*.-]*$`)
)

// sharedApexes serve far more than AI: an entry under one needs a literal
// label of its own.
var sharedApexes = []string{"amazonaws.com", "googleapis.com", "azure.com", "windows.net", "cloudfront.net", "github.com",
	"githubusercontent.com", "herokuapp.com", "vercel.app", "workers.dev", "pages.dev", "netlify.app"}

// publicSuffixes lists the common two-label public suffixes; a single label is
// refused for being one.
var publicSuffixes = []string{"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "co.in", "co.nz",
	"com.br", "com.cn", "co.za", "com.mx", "com.sg", "com.hk"}

// ParseAIDomains reads and checks the AI domain list.
func ParseAIDomains(b []byte) (*AIList, error) {
	var l AIList
	if err := strict(b, &l, "ai-domains"); err != nil {
		return nil, err
	}
	if !aiVersionRe.MatchString(l.Version) {
		return nil, invalid("ai-domains: version")
	}
	if len(l.Entries) > maxAIEntries {
		return nil, invalid("ai-domains: %d entries; the limit is %d", len(l.Entries), maxAIEntries)
	}
	l.byKey, l.exact, l.suffix = map[string]int{}, map[string]int{}, map[string]int{}
	for i, e := range l.Entries {
		if err := checkAIEntry(e); err != nil {
			return nil, err
		}
		if _, dup := l.byKey[e.Key]; dup {
			return nil, invalid("ai-domains: key %q is repeated", e.Key)
		}
		l.byKey[e.Key] = i
		if e.Retired {
			continue
		}
		switch e.Match {
		case "exact":
			l.exact[e.Domain] = i
		case "suffix":
			l.suffix[e.Domain] = i
		default:
			l.pats = append(l.pats, patternEntry{labels: strings.Split(e.Domain, "."), at: i})
		}
	}
	return &l, nil
}

func checkAIEntry(e AIEntry) error {
	switch {
	case !aiKeyRe.MatchString(e.Key):
		return invalid("ai-domains: key %q", e.Key)
	case !slices.Contains([]string{"exact", "suffix", "pattern"}, e.Match):
		return invalid("ai-domains: %s: match", e.Key)
	case !slices.Contains(aiCategories, e.Category):
		return invalid("ai-domains: %s: category", e.Key)
	case !aiProviderRe.MatchString(e.Provider):
		return invalid("ai-domains: %s: provider", e.Key)
	case len(e.Tools) > 20:
		return invalid("ai-domains: %s: too many tools", e.Key)
	}
	for i, t := range e.Tools {
		if !aiToolRe.MatchString(t) || slices.Contains(e.Tools[:i], t) {
			return invalid("ai-domains: %s: tool", e.Key)
		}
	}
	if u, err := url.Parse(e.Source); err != nil || u.Scheme != "https" || u.Host == "" || len(e.Source) > 500 {
		return invalid("ai-domains: %s: source is not an https page", e.Key)
	}
	return checkAIDomain(e)
}

func checkAIDomain(e AIEntry) error {
	d := e.Domain
	if len(d) < 3 || len(d) > 253 || !aiDomainRe.MatchString(d) || strings.HasSuffix(d, ".") || strings.Contains(d, "..") {
		return invalid("ai-domains: %s: domain", e.Key)
	}
	labels := strings.Split(d, ".")
	for _, l := range labels {
		if len(l) > 63 {
			return invalid("ai-domains: %s: label over 63 bytes", e.Key)
		}
	}
	stars := strings.Count(d, "*")
	if e.Match == "pattern" && stars != 1 || e.Match != "pattern" && stars != 0 {
		return invalid("ai-domains: %s: a pattern holds exactly one *, and no other entry holds one", e.Key)
	}
	if len(labels) < 2 || slices.Contains(publicSuffixes, d) {
		return invalid("ai-domains: %s: the domain is a public suffix", e.Key)
	}
	if e.Match == "exact" {
		return nil
	}
	rest := d
	for _, apex := range sharedApexes {
		if rest == apex {
			rest = ""
		} else if r, ok := strings.CutSuffix(rest, "."+apex); ok {
			rest = r
		}
	}
	for _, l := range strings.Split(rest, ".") {
		if len(strings.ReplaceAll(l, "*", "")) >= 4 {
			return nil
		}
	}
	return invalid("ai-domains: %s: the entry would match too much; it needs a label of its own with four or more literal characters", e.Key)
}

// NormalizeName lower-cases a DNS name and removes one trailing dot. ok is
// false when the name is not 1 to 253 bytes of a-z 0-9 - _ . with labels of 1
// to 63 bytes.
func NormalizeName(s string) (string, bool) {
	s = strings.TrimSuffix(s, ".")
	if len(s) == 0 || len(s) > 253 {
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
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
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

// Match finds the entry a name belongs to. Matching is on whole labels; a
// retired entry matches nothing.
func (l *AIList) Match(name string) (AIEntry, bool) {
	name, ok := NormalizeName(name)
	if !ok || l == nil {
		return AIEntry{}, false
	}
	if i, ok := l.exact[name]; ok {
		return l.Entries[i], true
	}
	for rest := name; rest != ""; {
		if i, ok := l.suffix[rest]; ok {
			return l.Entries[i], true
		}
		_, after, found := strings.Cut(rest, ".")
		if !found {
			break
		}
		rest = after
	}
	have := strings.Split(name, ".")
	for _, p := range l.pats {
		if matchPattern(p.labels, have) {
			return l.Entries[p.at], true
		}
	}
	return AIEntry{}, false
}

// matchPattern compares labels one to one; * stands for at least one
// character of a single label.
func matchPattern(pat, have []string) bool {
	if len(pat) != len(have) {
		return false
	}
	for i, p := range pat {
		pre, post, star := strings.Cut(p, "*")
		if !star {
			if p != have[i] {
				return false
			}
			continue
		}
		h := have[i]
		if len(h) < len(pre)+len(post)+1 || !strings.HasPrefix(h, pre) || !strings.HasSuffix(h, post) {
			return false
		}
	}
	return true
}

// Entry looks a key up, retired entries included, so an old import resolves.
func (l *AIList) Entry(key string) (AIEntry, bool) {
	if l == nil {
		return AIEntry{}, false
	}
	i, ok := l.byKey[key]
	if !ok {
		return AIEntry{}, false
	}
	return l.Entries[i], true
}
