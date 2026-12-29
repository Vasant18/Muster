package catalog

import (
	"slices"
	"strings"
	"unicode"

	"github.com/Vasant18/muster/internal/model"
)

// SaaSScope is one vendor permission and what it lets an app do.
type SaaSScope struct {
	Vendor       string        `json:"vendor"`
	Resource     string        `json:"resource"`
	Name         string        `json:"name"`
	ExceptSuffix string        `json:"except_suffix,omitempty"`
	Kind         string        `json:"kind"`
	Abilities    []string      `json:"abilities"`
	Classes      []model.Class `json:"classes"`
	Broad        bool          `json:"broad"`
	Source       string        `json:"source"`
}

// SaaSAgentName lists product names that mark an app as an agent.
type SaaSAgentName struct {
	Tool  string   `json:"tool"`
	Words []string `json:"words"`
}

// SaaSGrant is what the catalogue knows about one permission. Known is false
// for a permission with no entry; Broad can still be true then.
type SaaSGrant struct {
	Known     bool
	Broad     bool
	Classes   []model.Class
	Abilities []string
}

const (
	googleScopePrefix = "https://www.googleapis.com/auth/"
	graphResource     = "00000003-0000-0000-c000-000000000000"
)

var (
	saasVendors   = []string{"microsoft", "google", "slack", "github", "okta"}
	saasKinds     = []string{"application", "delegated", "any"}
	saasAbilities = []string{"read-mail", "send-mail", "read-files", "write-files", "write-repo", "admin", "read-chat",
		"post-chat", "read-issues", "write-issues"}
	saasTools = []string{"entra", "copilot-studio", "google-workspace", "slack", "github-app", "okta"}
)

// ParseScopes reads and checks the scope catalogue (scopes.json). The result
// holds only the SaaS fields.
func ParseScopes(b []byte) (*Catalog, error) {
	var f struct {
		Schema     string          `json:"schema"`
		Scopes     []SaaSScope     `json:"scopes"`
		AgentNames []SaaSAgentName `json:"agent_names"`
	}
	if err := strict(b, &f, "scopes"); err != nil {
		return nil, err
	}
	if len(f.Scopes) > 2000 || len(f.AgentNames) > 100 {
		return nil, invalid("scopes: too many entries")
	}
	for _, s := range f.Scopes {
		switch {
		case !slices.Contains(saasVendors, s.Vendor), !slices.Contains(saasKinds, s.Kind):
			return nil, invalid("scopes: vendor or kind of %q", s.Name)
		case s.Name == "" || len(s.Name) > 200 || len(s.Resource) > 200 || len(s.ExceptSuffix) > 40:
			return nil, invalid("scopes: name, resource or suffix of %q", s.Name)
		case len(s.Classes) == 0, checkClasses(s.Classes, "scopes "+s.Name) != nil:
			return nil, invalid("scopes: classes of %q", s.Name)
		case !strings.HasPrefix(s.Source, "https://") || len(s.Source) > 500:
			return nil, invalid("scopes: %q names no vendor page", s.Name)
		}
		for _, a := range s.Abilities {
			if !slices.Contains(saasAbilities, a) {
				return nil, invalid("scopes: ability of %q", s.Name)
			}
		}
	}
	for _, n := range f.AgentNames {
		if !slices.Contains(saasTools, n.Tool) || len(n.Words) > 500 {
			return nil, invalid("scopes: agent names of %q", n.Tool)
		}
		for _, w := range n.Words {
			if len(w) < 3 || len(w) > 100 {
				return nil, invalid("scopes: agent name word")
			}
		}
	}
	return &Catalog{SaaSScopes: f.Scopes, SaaSAgentNames: f.AgentNames}, nil
}

// SaaSLookup finds the entry for a permission. kind is "application" or
// "delegated". An exact entry beats a prefix entry, a longer prefix beats a
// shorter one. Names compare without case, so a differently written name is
// read as the riskier known one.
func (c *Catalog) SaaSLookup(vendor, resource, name, kind string) SaaSGrant {
	if vendor == "google" && name != "" && !strings.Contains(name, "://") {
		name = googleScopePrefix + name
	}
	lower := strings.ToLower(name)
	var best *SaaSScope
	bestLen := -1
	for i := range c.SaaSScopes {
		e := &c.SaaSScopes[i]
		if e.Vendor != vendor || !strings.EqualFold(e.Resource, resource) || (e.Kind != "any" && e.Kind != kind) {
			continue
		}
		if e.ExceptSuffix != "" && strings.HasSuffix(lower, strings.ToLower(e.ExceptSuffix)) {
			continue
		}
		pat := strings.ToLower(e.Name)
		n := -1
		if prefix, ok := strings.CutSuffix(pat, "*"); ok {
			if strings.HasPrefix(lower, prefix) {
				n = len(prefix)
			}
		} else if lower == pat {
			n = len(lower) + 1
		}
		if n > bestLen {
			best, bestLen = e, n
		}
	}
	var g SaaSGrant
	if best != nil {
		g = SaaSGrant{Known: true, Broad: best.Broad, Classes: slices.Clone(best.Classes), Abilities: slices.Clone(best.Abilities)}
	}
	if vendor == "microsoft" && strings.EqualFold(resource, graphResource) &&
		(strings.HasSuffix(lower, ".readwrite.all") || strings.HasSuffix(lower, ".fullcontrol.all")) {
		g.Broad = true
	}
	return g
}

// SaaSAgentWord returns the listed product name that appears as whole words
// in an app's name.
func (c *Catalog) SaaSAgentWord(tool, name string) (string, bool) {
	have := words(name)
	if len(have) == 0 {
		return "", false
	}
	for _, n := range c.SaaSAgentNames {
		if n.Tool != tool {
			continue
		}
		for _, w := range n.Words {
			want := words(w)
			for i := 0; len(want) > 0 && i+len(want) <= len(have); i++ {
				if slices.Equal(have[i:i+len(want)], want) {
					return w, true
				}
			}
		}
	}
	return "", false
}

func words(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}
