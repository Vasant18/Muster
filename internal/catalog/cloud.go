package catalog

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// CloudPermission is one cloud action, role or tool type and what it lets an
// agent do.
type CloudPermission struct {
	Provider string        `json:"provider"`
	Action   string        `json:"action"`
	Classes  []model.Class `json:"classes"`
	Admin    bool          `json:"admin"`
	Secrets  bool          `json:"secrets"`
	Source   string        `json:"source"`
}

// CloudSignal lists the words that show a workload runs an agent framework.
type CloudSignal struct {
	Framework    string   `json:"framework"`
	EnvPrefixes  []string `json:"env_prefixes"`
	CommandWords []string `json:"command_words"`
}

// CloudGrant is what the catalogue knows about one grant. Unknown is true when
// part or all of the grant has no entry: the agent then also gets unknown-tools.
type CloudGrant struct {
	Known   bool
	Unknown bool
	Admin   bool
	Secrets bool
	Classes []model.Class
}

// Cloud providers.
const (
	CloudAWS        = "aws"
	CloudAzure      = "azure"
	CloudGCP        = "gcp"
	CloudKubernetes = "kubernetes"
)

var cloudProviders = []string{CloudAWS, CloudAzure, CloudGCP, CloudKubernetes}

// ParseCloud reads and checks the cloud permission catalogue
// (cloud-permissions.json). The result holds only the cloud fields.
func ParseCloud(b []byte) (*Catalog, error) {
	var f struct {
		Schema      string            `json:"schema"`
		Permissions []CloudPermission `json:"permissions"`
		Signals     []CloudSignal     `json:"signals"`
	}
	if err := strict(b, &f, "cloud-catalog"); err != nil {
		return nil, err
	}
	if len(f.Permissions) > 5000 || len(f.Signals) > 200 {
		return nil, invalid("cloud-catalog: too many entries")
	}
	seen := map[string]bool{}
	for _, p := range f.Permissions {
		key := p.Provider + "\x00" + strings.ToLower(p.Action)
		switch {
		case !slices.Contains(cloudProviders, p.Provider), p.Action == "" || len(p.Action) > 200:
			return nil, invalid("cloud-catalog: provider or action of %q", p.Action)
		case seen[key]:
			return nil, invalid("cloud-catalog: %q is listed twice", p.Action)
		case checkClasses(p.Classes, "cloud-catalog "+p.Action) != nil:
			return nil, invalid("cloud-catalog: classes of %q", p.Action)
		case !strings.HasPrefix(p.Source, "https://") || len(p.Source) > 500:
			return nil, invalid("cloud-catalog: %q names no vendor page", p.Action)
		}
		seen[key] = true
	}
	for _, s := range f.Signals {
		if s.Framework == "" || len(s.Framework) > 100 || len(s.EnvPrefixes) > 50 || len(s.CommandWords) > 50 {
			return nil, invalid("cloud-catalog: signal of %q", s.Framework)
		}
		for _, w := range append(slices.Clone(s.EnvPrefixes), s.CommandWords...) {
			if len(w) < 3 || len(w) > 100 {
				return nil, invalid("cloud-catalog: signal word of %q", s.Framework)
			}
		}
	}
	return &Catalog{CloudPermissions: f.Permissions, CloudSignals: f.Signals}, nil
}

// CloudLookup says what a granted action lets an agent do. A wildcard matches
// every entry it covers; a wildcard over a whole AWS service, or a grant with
// no entry, is also unknown. Names compare without case, so a differently
// written name is read as the riskier known one.
func (c *Catalog) CloudLookup(provider, action string) CloudGrant {
	if provider == CloudKubernetes {
		return c.k8sLookup(action)
	}
	var g CloudGrant
	lower := strings.ToLower(action)
	exact := false
	for i := range c.CloudPermissions {
		e := &c.CloudPermissions[i]
		if e.Provider != provider {
			continue
		}
		pat := strings.ToLower(e.Action)
		switch {
		case pat == lower:
			exact = true
			g.add(e)
		case hasWildcard(lower) && !hasWildcard(pat) && glob(lower, pat):
			g.add(e)
		}
	}
	g.Unknown = !g.Known || (!exact && provider == CloudAWS && strings.HasSuffix(lower, ":*"))
	return g
}

func (g *CloudGrant) add(e *CloudPermission) {
	g.Known = true
	g.Admin = g.Admin || e.Admin
	g.Secrets = g.Secrets || e.Secrets
	for _, cl := range e.Classes {
		if !slices.Contains(g.Classes, cl) {
			g.Classes = append(g.Classes, cl)
		}
	}
}

func hasWildcard(s string) bool { return strings.ContainsAny(s, "*?") }

// glob matches s against a pattern with * and ?, both of which may match
// anything including a separator.
func glob(pat, s string) bool {
	px, sx := 0, 0
	star, mark := -1, 0
	for sx < len(s) {
		switch {
		case px < len(pat) && (pat[px] == '?' || pat[px] == s[sx]):
			px++
			sx++
		case px < len(pat) && pat[px] == '*':
			star, mark = px, sx
			px++
		case star >= 0:
			px = star + 1
			mark++
			sx = mark
		default:
			return false
		}
	}
	for px < len(pat) && pat[px] == '*' {
		px++
	}
	return px == len(pat)
}

// k8sLookup reads a Kubernetes grant written "verb resource". A specific entry
// beats a generic one (a verb on any resource); a write verb with no entry for
// its resource is write-data. A generic administrator verb (escalate, bind,
// impersonate) applies only when the grant names that verb.
func (c *Catalog) k8sLookup(action string) CloudGrant {
	var g CloudGrant
	verb, res, ok := strings.Cut(strings.ToLower(action), " ")
	if !ok {
		for i := range c.CloudPermissions {
			if e := &c.CloudPermissions[i]; e.Provider == CloudKubernetes && strings.EqualFold(e.Action, action) {
				g.add(e)
			}
		}
		g.Unknown = !g.Known
		return g
	}
	overlap := func(a, b string) bool { return a == "*" || b == "*" || a == b }
	if verb == "*" && res == "*" {
		for i := range c.CloudPermissions {
			if e := &c.CloudPermissions[i]; e.Provider == CloudKubernetes && e.Action == "* *" {
				g.add(e)
			}
		}
		g.Unknown = !g.Known
		return g
	}
	specific := false
	for i := range c.CloudPermissions {
		e := &c.CloudPermissions[i]
		ev, er, ok := strings.Cut(strings.ToLower(e.Action), " ")
		if e.Provider != CloudKubernetes || !ok || ev == "*" || er == "*" {
			continue
		}
		if overlap(verb, ev) && overlap(res, er) {
			g.add(e)
			if verb == ev && res == er {
				specific = true
			}
		}
	}
	if !specific {
		for i := range c.CloudPermissions {
			e := &c.CloudPermissions[i]
			ev, er, ok := strings.Cut(strings.ToLower(e.Action), " ")
			if e.Provider == CloudKubernetes && ok && er == "*" && ev != "*" && (verb == ev || verb == "*" && !e.Admin) {
				g.add(e)
			}
		}
	}
	g.Unknown = !g.Known
	return g
}

// CloudSignalsIn lists the frameworks whose words appear in the given command
// words and environment variable names. Words match whole tokens, and a
// prefix matches the start of a variable name.
func (c *Catalog) CloudSignalsIn(words, envNames []string) []string {
	var out []string
	for _, s := range c.CloudSignals {
		hit := false
		for _, w := range words {
			if slices.ContainsFunc(s.CommandWords, func(x string) bool { return strings.EqualFold(x, w) }) {
				out = append(out, "word:"+s.Framework)
				hit = true
				break
			}
		}
		if hit {
			continue
		}
		for _, n := range envNames {
			if slices.ContainsFunc(s.EnvPrefixes, func(p string) bool { return strings.HasPrefix(strings.ToUpper(n), p) }) {
				out = append(out, "env:"+s.Framework)
				break
			}
		}
	}
	return out
}
