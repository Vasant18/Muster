package catalog

import (
	"slices"
	"strings"
	"unicode"

	"github.com/Vasant18/muster/internal/model"
)

// LowCodeOp lists the classes of one operation of an integration node.
type LowCodeOp struct {
	Operation string        `json:"operation"`
	Resource  string        `json:"resource,omitempty"`
	Classes   []model.Class `json:"classes"`
	Admin     bool          `json:"admin,omitempty"`
}

// LowCodeEntry says what a node type, a Zapier step or an Agentforce action
// type lets an agent do.
type LowCodeEntry struct {
	Platform     string        `json:"platform"`
	Match        string        `json:"match"`
	Role         string        `json:"role"`
	TriggerKind  string        `json:"trigger_kind,omitempty"`
	Classes      []model.Class `json:"classes"`
	Operations   []LowCodeOp   `json:"operations,omitempty"`
	Admin        bool          `json:"admin"`
	Secrets      bool          `json:"secrets"`
	UnknownTools bool          `json:"unknown_tools,omitempty"`
	Confirmed    bool          `json:"confirmed"`
	Source       string        `json:"source"`
}

// LowCodeAIStep is a Zapier app whose steps call a model.
type LowCodeAIStep struct {
	App       string `json:"app"`
	Confirmed bool   `json:"confirmed"`
	Source    string `json:"source"`
}

// LowCodeSysPerm is a Salesforce system permission and what holding it means.
type LowCodeSysPerm struct {
	Name      string        `json:"name"`
	Classes   []model.Class `json:"classes"`
	Admin     bool          `json:"admin"`
	Confirmed bool          `json:"confirmed"`
	Source    string        `json:"source"`
}

// LowCodeGrant is what the catalogue knows about one node, step or action.
// Known is false for a type with no entry; the node is then unknown-tools.
type LowCodeGrant struct {
	Known        bool
	Role         string
	TriggerKind  string
	Classes      []model.Class
	UnknownTools bool
	Admin        bool
	Secrets      bool
	Confirmed    bool
}

var (
	lowCodePlatforms = []string{"n8n", "zapier", "agentforce"}
	lowCodeRoles     = []string{"agent", "tool", "trigger", "code", "mcp-client", "mcp-server", "sub-workflow", "model", "memory", "other"}
	lowCodeTriggers  = []string{"webhook", "chat", "form", "mcp-server", "schedule", "manual", "email", "app-event", "sub-workflow", "poll", "other"}
)

type lowCodeFile struct {
	Schema      string           `json:"schema"`
	Entries     []LowCodeEntry   `json:"entries"`
	AIHosts     []string         `json:"ai_hosts"`
	AISteps     []LowCodeAIStep  `json:"ai_steps"`
	SystemPerms []LowCodeSysPerm `json:"system_permissions"`
}

// ParseLowCode reads and checks the low-code catalogue (lowcode.json). The
// result holds only the low-code fields.
func ParseLowCode(b []byte) (*Catalog, error) {
	var f lowCodeFile
	if err := strict(b, &f, "lowcode-catalog"); err != nil {
		return nil, err
	}
	if len(f.Entries) > 3000 || len(f.AIHosts) > 200 || len(f.AISteps) > 100 || len(f.SystemPerms) > 500 {
		return nil, invalid("lowcode: too many entries")
	}
	seen := map[string]bool{}
	for _, e := range f.Entries {
		key := e.Platform + "\x00" + lowCodeKey(e.Platform, e.Match)
		switch {
		case !slices.Contains(lowCodePlatforms, e.Platform), !slices.Contains(lowCodeRoles, e.Role):
			return nil, invalid("lowcode: platform or role of %q", e.Match)
		case e.TriggerKind != "" && !slices.Contains(lowCodeTriggers, e.TriggerKind), e.Role == "trigger" && e.TriggerKind == "":
			return nil, invalid("lowcode: trigger kind of %q", e.Match)
		case e.Match == "" || len(e.Match) > 200 || len(e.Operations) > 200:
			return nil, invalid("lowcode: match of %q", e.Match)
		case !strings.HasPrefix(e.Source, "https://") || len(e.Source) > 500:
			return nil, invalid("lowcode: %q names no vendor page", e.Match)
		case seen[key]:
			return nil, invalid("lowcode: %q is listed twice", e.Match)
		case checkClasses(e.Classes, "lowcode "+e.Match) != nil:
			return nil, invalid("lowcode: classes of %q", e.Match)
		}
		seen[key] = true
		for _, o := range e.Operations {
			if o.Operation == "" || len(o.Operation) > 100 || checkClasses(o.Classes, "lowcode "+e.Match) != nil {
				return nil, invalid("lowcode: operation of %q", e.Match)
			}
		}
	}
	for _, h := range f.AIHosts {
		if len(h) < 3 || len(h) > 253 || strings.ToLower(h) != h || strings.ContainsAny(h, "/: ") {
			return nil, invalid("lowcode: AI host")
		}
	}
	for _, s := range f.AISteps {
		if len(s.App) < 3 || len(s.App) > 100 || !strings.HasPrefix(s.Source, "https://") {
			return nil, invalid("lowcode: AI step")
		}
	}
	for _, p := range f.SystemPerms {
		if p.Name == "" || len(p.Name) > 100 || checkClasses(p.Classes, "lowcode "+p.Name) != nil || !strings.HasPrefix(p.Source, "https://") {
			return nil, invalid("lowcode: system permission %q", p.Name)
		}
	}
	return &Catalog{LowCode: f.Entries, LowCodeAIHosts: f.AIHosts, LowCodeAISteps: f.AISteps, LowCodeSysPerms: f.SystemPerms}, nil
}

// lowCodeKey is how an entry or a lookup is compared. Zapier and Agentforce
// names compare without case, spaces and punctuation; n8n types compare as
// written, because two types that differ only in case are different nodes.
func lowCodeKey(platform, s string) string {
	if platform == "n8n" {
		return s
	}
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '/' || r == '*' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// LowCodeLookup finds the entry for a node type and operation. For Zapier the
// type is the app and the entry may name the action as app/action. An exact
// entry beats a prefix entry, and a longer prefix beats a shorter one. A node
// of type X-Tool is the tool form of the node X when X has an entry.
func (c *Catalog) LowCodeLookup(platform, typ, operation string) LowCodeGrant {
	e, ok := c.lowCodeEntry(platform, typ, operation)
	if !ok && platform == "n8n" {
		if base, cut := strings.CutSuffix(typ, "Tool"); cut {
			e, ok = c.lowCodeEntry(platform, base, operation)
		}
	}
	if !ok {
		return LowCodeGrant{}
	}
	g := LowCodeGrant{Known: true, Role: e.Role, TriggerKind: e.TriggerKind, Classes: slices.Clone(e.Classes), UnknownTools: e.UnknownTools,
		Admin: e.Admin, Secrets: e.Secrets, Confirmed: e.Confirmed}
	if len(e.Operations) > 0 {
		matched := false
		for _, o := range e.Operations {
			if operation != "" && o.Operation == operation {
				matched = true
				g.Classes = append(g.Classes, o.Classes...)
				g.Admin = g.Admin || o.Admin
			}
		}
		g.UnknownTools = g.UnknownTools || !matched
	}
	slices.Sort(g.Classes)
	g.Classes = slices.Compact(g.Classes)
	return g
}

func (c *Catalog) lowCodeEntry(platform, typ, operation string) (LowCodeEntry, bool) {
	want := lowCodeKey(platform, typ)
	withAction := want
	if platform == "zapier" && operation != "" {
		withAction = want + "/" + lowCodeKey(platform, operation)
	}
	var best *LowCodeEntry
	bestLen := -1
	for i := range c.LowCode {
		e := &c.LowCode[i]
		if e.Platform != platform {
			continue
		}
		pat := lowCodeKey(platform, e.Match)
		n := -1
		if prefix, ok := strings.CutSuffix(pat, "*"); ok {
			if strings.HasPrefix(want, prefix) {
				n = len(prefix)
			}
		} else if pat == want || pat == withAction {
			n = len(pat) + 1
		}
		if n > bestLen {
			best, bestLen = e, n
		}
	}
	if best == nil {
		return LowCodeEntry{}, false
	}
	return *best, true
}

// LowCodeAIHost reports whether a host name is a model API of the catalogue.
// The host is compared and never contacted.
func (c *Catalog) LowCodeAIHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, h := range c.LowCodeAIHosts {
		if h == host {
			return true
		}
		if suffix, ok := strings.CutPrefix(h, "*"); ok && strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			return true
		}
	}
	return false
}

// LowCodeAIStep reports whether a Zapier app is one whose steps call a model.
func (c *Catalog) LowCodeAIStep(app string) bool {
	want := lowCodeKey("zapier", app)
	return want != "" && slices.ContainsFunc(c.LowCodeAISteps, func(s LowCodeAIStep) bool { return lowCodeKey("zapier", s.App) == want })
}

// LowCodeSystemPermission finds a Salesforce system permission by name.
func (c *Catalog) LowCodeSystemPermission(name string) (LowCodeSysPerm, bool) {
	for _, p := range c.LowCodeSysPerms {
		if strings.EqualFold(p.Name, name) {
			return p, true
		}
	}
	return LowCodeSysPerm{}, false
}
