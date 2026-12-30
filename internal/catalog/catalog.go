// Package catalog holds what Muster knows about tools, MCP servers, OAuth
// scopes, AI domains, agent actions, frameworks, standards labels and suggested
// roles. The data is embedded JSON, versioned, and checked when it loads.
package catalog

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Vasant18/muster/internal/model"
)

//go:embed data/catalog.json data/standards.json data/roles.json data/scopes.json data/lowcode.json data/ai-domains.json data/cloud-permissions.json
var data embed.FS

// Server is a known MCP server.
type Server struct {
	Key              string                   `json:"key"`
	Match            Match                    `json:"match"`
	Classes          []model.Class            `json:"classes"`
	Reach            model.Reach              `json:"reach,omitempty"`
	PerTool          map[string][]model.Class `json:"per_tool,omitempty"`
	NarrowableByArgs bool                     `json:"narrowable_by_args,omitempty"`
	Note             string                   `json:"note,omitempty"`
}

// Match lists what identifies a server: package names without a version, an
// image without tag or digest, a URL host, or a command's base name.
type Match struct {
	NPM     []string `json:"npm,omitempty"`
	PyPI    []string `json:"pypi,omitempty"`
	Docker  []string `json:"docker,omitempty"`
	URLHost []string `json:"url_host,omitempty"`
	Command []string `json:"command,omitempty"`
}

// MatchKind names one of the Match lists.
type MatchKind string

const (
	ByNPM     MatchKind = "npm"
	ByPyPI    MatchKind = "pypi"
	ByDocker  MatchKind = "docker"
	ByURLHost MatchKind = "url_host"
	ByCommand MatchKind = "command"
)

func (m Match) list(k MatchKind) []string {
	switch k {
	case ByNPM:
		return m.NPM
	case ByPyPI:
		return m.PyPI
	case ByDocker:
		return m.Docker
	case ByURLHost:
		return m.URLHost
	case ByCommand:
		return m.Command
	}
	return nil
}

// Tool is a built-in tool of an agent product.
type Tool struct {
	Tool     string        `json:"tool"`
	Name     string        `json:"name"`
	Classes  []model.Class `json:"classes"`
	ReadOnly bool          `json:"read_only,omitempty"`
}

// GalleryHosts are the hosts of one product's own extension gallery (MS-064).
type GalleryHosts struct {
	Tool  string   `json:"tool"`
	Hosts []string `json:"hosts"`
}

// InstructionReaders lists the tools that read one shared instruction file or
// folder (editors.md, "Instruction readers table").
type InstructionReaders struct {
	File  string   `json:"file"`
	Tools []string `json:"tools"`
}

// Scope is an OAuth scope and what it grants.
type Scope struct {
	Provider string        `json:"provider"`
	Scope    string        `json:"scope"`
	Classes  []model.Class `json:"classes"`
	Broad    bool          `json:"broad,omitempty"`
}

// AIDomain is an entry of the old ai_domains member, which no longer holds
// data: the AI domain list (ai-domains.json) replaced it.
type AIDomain struct {
	Domain   string `json:"domain"`
	Suffix   bool   `json:"suffix,omitempty"`
	Shared   bool   `json:"shared,omitempty"`
	Provider string `json:"provider,omitempty"`
}

// AgentAction is a CI action that runs an agent.
type AgentAction struct {
	Uses        string   `json:"uses"`
	GuardInputs []string `json:"guard_inputs,omitempty"`
	OpenValues  []string `json:"open_values,omitempty"`
}

// AgentCLI is the command name of an agent product.
type AgentCLI struct {
	Pattern string `json:"pattern"`
	Tool    string `json:"tool,omitempty"`
}

// AgentProcess is the program of an agent product as a process list shows it:
// the file name of the executable without ".exe", and, when the name alone
// would fit another program, a part its path must contain, written with "/".
type AgentProcess struct {
	Tool  string `json:"tool"`
	Name  string `json:"name"`
	Under string `json:"under,omitempty"`
}

// AgentImage is a container image that runs an agent, written without a tag
// and, for Docker Hub, without the registry.
type AgentImage struct {
	Image string          `json:"image"`
	Tool  string          `json:"tool"`
	Kind  model.AgentKind `json:"kind"`
}

// Framework is an agent framework found through dependencies or imports.
type Framework struct {
	Name    string   `json:"name"`
	PyPI    []string `json:"pypi,omitempty"`
	NPM     []string `json:"npm,omitempty"`
	Imports []string `json:"imports,omitempty"`
}

// Labels are the standards a rule maps to.
type Labels struct {
	OWASPAgentic []string `json:"owasp_agentic,omitempty"`
	OWASPMCP     []string `json:"owasp_mcp,omitempty"`
	MITREATLAS   []string `json:"mitre_atlas,omitempty"`
}

// All lists every label, in the order agentic, MCP, ATLAS.
func (l Labels) All() []string {
	return slices.Concat(l.OWASPAgentic, l.OWASPMCP, l.MITREATLAS)
}

// Role is a suggested role for an agent, chosen by capability classes: the
// first role whose All classes are all present and whose None classes are all
// absent.
type Role struct {
	Name string        `json:"name"`
	All  []model.Class `json:"all"`
	None []model.Class `json:"none,omitempty"`
	Note string        `json:"note,omitempty"`
}

// Catalog is the loaded catalogue.
type Catalog struct {
	Schema              string         `json:"schema"`
	Version             string         `json:"version"`
	Servers             []Server       `json:"servers,omitempty"`
	Tools               []Tool         `json:"tools,omitempty"`
	Scopes              []Scope        `json:"scopes,omitempty"`
	AIDomains           []AIDomain     `json:"ai_domains,omitempty"`
	AgentActions        []AgentAction  `json:"agent_actions,omitempty"`
	AgentCLIs           []AgentCLI     `json:"agent_clis,omitempty"`
	AgentImages         []AgentImage   `json:"agent_images,omitempty"`
	AgentProcesses      []AgentProcess `json:"agent_processes,omitempty"`
	Frameworks          []Framework    `json:"frameworks,omitempty"`
	SkillSourcesAllowed []string       `json:"skill_sources_allowed,omitempty"`
	TypoTargets         []string       `json:"typo_targets,omitempty"`

	GalleryHosts       []GalleryHosts       `json:"gallery_hosts,omitempty"`
	InstructionReaders []InstructionReaders `json:"instruction_readers,omitempty"`

	SaaSScopes     []SaaSScope     `json:"-"`
	SaaSAgentNames []SaaSAgentName `json:"-"`

	LowCode          []LowCodeEntry    `json:"-"`
	LowCodeAIHosts   []string          `json:"-"`
	LowCodeAISteps   []LowCodeAIStep   `json:"-"`
	LowCodeSysPerms  []LowCodeSysPerm  `json:"-"`
	AIList           *AIList           `json:"-"`
	CloudPermissions []CloudPermission `json:"-"`
	CloudSignals     []CloudSignal     `json:"-"`

	StandardsVersion string            `json:"-"`
	Standards        map[string]Labels `json:"-"`
	RolesVersion     string            `json:"-"`
	Roles            []Role            `json:"-"`
}

var (
	builtinOnce sync.Once
	builtin     *Catalog
	builtinErr  error
)

// Builtin is the embedded catalogue, loaded and checked once. The result is
// shared: callers must not change it.
func Builtin() (*Catalog, error) {
	builtinOnce.Do(func() { builtin, builtinErr = loadBuiltin() })
	return builtin, builtinErr
}

func loadBuiltin() (*Catalog, error) {
	b, err := data.ReadFile("data/catalog.json")
	if err != nil {
		return nil, err
	}
	c, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("built-in catalog: %w", err)
	}
	if b, err = data.ReadFile("data/standards.json"); err != nil {
		return nil, err
	}
	var st struct {
		Schema  string            `json:"schema"`
		Version string            `json:"version"`
		Rules   map[string]Labels `json:"rules"`
	}
	if err := strict(b, &st, "standards"); err != nil {
		return nil, err
	}
	if err := checkStandards(st.Rules); err != nil {
		return nil, err
	}
	c.StandardsVersion, c.Standards = st.Version, st.Rules
	if b, err = data.ReadFile("data/roles.json"); err != nil {
		return nil, err
	}
	var ro struct {
		Schema  string `json:"schema"`
		Version string `json:"version"`
		Roles   []Role `json:"roles"`
	}
	if err := strict(b, &ro, "roles"); err != nil {
		return nil, err
	}
	if err := checkRoles(ro.Roles); err != nil {
		return nil, err
	}
	c.RolesVersion, c.Roles = ro.Version, ro.Roles
	if b, err = data.ReadFile("data/scopes.json"); err != nil {
		return nil, err
	}
	sc, err := ParseScopes(b)
	if err != nil {
		return nil, err
	}
	c.SaaSScopes, c.SaaSAgentNames = sc.SaaSScopes, sc.SaaSAgentNames
	if b, err = data.ReadFile("data/lowcode.json"); err != nil {
		return nil, err
	}
	lc, err := ParseLowCode(b)
	if err != nil {
		return nil, err
	}
	c.LowCode, c.LowCodeAIHosts, c.LowCodeAISteps, c.LowCodeSysPerms = lc.LowCode, lc.LowCodeAIHosts, lc.LowCodeAISteps, lc.LowCodeSysPerms
	if b, err = data.ReadFile("data/ai-domains.json"); err != nil {
		return nil, err
	}
	if c.AIList, err = ParseAIDomains(b); err != nil {
		return nil, err
	}
	if b, err = data.ReadFile("data/cloud-permissions.json"); err != nil {
		return nil, err
	}
	cl, err := ParseCloud(b)
	if err != nil {
		return nil, err
	}
	c.CloudPermissions, c.CloudSignals = cl.CloudPermissions, cl.CloudSignals
	return c, nil
}

// strict decodes a versioned data file, refusing unknown fields and a schema
// other than muster.<kind>/1.x.
func strict(b []byte, v any, kind string) error {
	var head struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(b, &head); err != nil {
		return fmt.Errorf("%s: %w", kind, ErrInvalid)
	}
	if _, err := model.CheckSchema(head.Schema, kind, 1); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil || dec.More() {
		return fmt.Errorf("%s: %w", kind, ErrInvalid)
	}
	return nil
}

// ErrInvalid is returned for catalogue data that does not follow its format.
var ErrInvalid = errors.New("catalog: data does not follow its format")

// Parse reads and checks catalogue JSON (the built-in file, or a local file
// converted to JSON by its reader).
func Parse(b []byte) (*Catalog, error) {
	var c Catalog
	if err := strict(b, &c, "catalog"); err != nil {
		return nil, err
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	return &c, nil
}

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, a...)...)
}

func checkClasses(cs []model.Class, where string) error {
	for _, c := range cs {
		if !c.Valid() {
			return invalid("%s: unknown class", where)
		}
	}
	return nil
}

func (c *Catalog) check() error {
	if c.Version == "" {
		return invalid("no version")
	}
	keys := map[string]bool{}
	seen := map[string]string{}
	for _, s := range c.Servers {
		if s.Key == "" || keys[s.Key] {
			return invalid("server key %q empty or repeated", s.Key)
		}
		keys[s.Key] = true
		if err := checkClasses(s.Classes, "server "+s.Key); err != nil {
			return err
		}
		switch s.Reach {
		case "", model.ReachLocal, model.ReachProject, model.ReachAccount, model.ReachInternet:
		default:
			return invalid("server %s: reach", s.Key)
		}
		for tool, cs := range s.PerTool {
			if err := checkClasses(cs, "server "+s.Key+" tool "+tool); err != nil {
				return err
			}
			for _, cl := range cs {
				if !slices.Contains(s.Classes, cl) {
					return invalid("server %s: tool %s has a class the server does not list", s.Key, tool)
				}
			}
		}
		n := 0
		for _, k := range []MatchKind{ByNPM, ByPyPI, ByDocker, ByURLHost, ByCommand} {
			for _, v := range s.Match.list(k) {
				id := string(k) + ":" + normal(k, v)
				if prev, dup := seen[id]; dup {
					return invalid("%s matches both %s and %s", id, prev, s.Key)
				}
				seen[id] = s.Key
				n++
			}
		}
		if n == 0 {
			return invalid("server %s matches nothing", s.Key)
		}
	}
	tools := map[string]bool{}
	for _, t := range c.Tools {
		k := t.Tool + "\x00" + t.Name
		if t.Tool == "" || t.Name == "" || tools[k] {
			return invalid("tool %s/%s empty or repeated", t.Tool, t.Name)
		}
		tools[k] = true
		if err := checkClasses(t.Classes, "tool "+t.Name); err != nil {
			return err
		}
	}
	for _, s := range c.Scopes {
		if s.Provider == "" || s.Scope == "" {
			return invalid("scope without provider or name")
		}
		if err := checkClasses(s.Classes, "scope "+s.Scope); err != nil {
			return err
		}
	}
	for _, d := range c.AIDomains {
		if d.Domain == "" || d.Domain != strings.ToLower(d.Domain) || strings.HasPrefix(d.Domain, ".") {
			return invalid("AI domain %q", d.Domain)
		}
	}
	procs := map[AgentProcess]bool{}
	for _, p := range c.AgentProcesses {
		if p.Tool == "" || p.Name == "" || strings.ContainsAny(p.Name, `/\`) || strings.HasSuffix(p.Name, ".exe") ||
			strings.Contains(p.Under, `\`) || procs[p] {
			return invalid("agent process %s/%s is empty, has a path or \".exe\", or is repeated", p.Tool, p.Name)
		}
		procs[p] = true
	}
	if err := c.checkEditors(); err != nil {
		return err
	}
	images := map[string]bool{}
	for _, i := range c.AgentImages {
		if i.Image == "" || i.Image != imageName(i.Image) || images[i.Image] {
			return invalid("agent image %q has a tag, a default registry or capitals, or is repeated", i.Image)
		}
		images[i.Image] = true
		if i.Tool == "" || (i.Kind != model.LocalAssistant && i.Kind != model.FrameworkApp && i.Kind != model.WorkflowAgent) {
			return invalid("agent image %s: tool or kind", i.Image)
		}
	}
	return nil
}

var ruleID = regexp.MustCompile(`^MS-[0-9]{3}$`)
var label = regexp.MustCompile(`^(ASI[0-9]{2}|MCP[0-9]{2}|AML\.T[0-9]{4}(\.[0-9]{3})?)$`)

func checkStandards(rules map[string]Labels) error {
	if len(rules) == 0 {
		return invalid("standards: empty")
	}
	for r, l := range rules {
		if !ruleID.MatchString(r) {
			return invalid("standards: rule %q", r)
		}
		for _, x := range l.All() {
			if !label.MatchString(x) {
				return invalid("standards: %s label %q", r, x)
			}
		}
		for _, x := range l.OWASPAgentic {
			if !strings.HasPrefix(x, "ASI") {
				return invalid("standards: %s agentic label %q", r, x)
			}
		}
		for _, x := range l.OWASPMCP {
			if !strings.HasPrefix(x, "MCP") {
				return invalid("standards: %s MCP label %q", r, x)
			}
		}
		for _, x := range l.MITREATLAS {
			if !strings.HasPrefix(x, "AML.") {
				return invalid("standards: %s ATLAS label %q", r, x)
			}
		}
	}
	return nil
}

func checkRoles(roles []Role) error {
	if len(roles) == 0 || len(roles[len(roles)-1].All) != 0 || len(roles[len(roles)-1].None) != 0 {
		return invalid("roles: the last role must match everything")
	}
	names := map[string]bool{}
	for _, r := range roles {
		if !validRoleName(r.Name) || names[r.Name] {
			return invalid("roles: name %q", r.Name)
		}
		names[r.Name] = true
		if err := checkClasses(slices.Concat(r.All, r.None), "role "+r.Name); err != nil {
			return err
		}
	}
	return nil
}

// role names go into the agent plan as shell words.
var roleName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)

func validRoleName(s string) bool { return roleName.MatchString(s) }

func normal(k MatchKind, v string) string {
	if k == ByCommand {
		return v
	}
	return strings.ToLower(v)
}

var galleryHost = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

func (c *Catalog) checkEditors() error {
	tools := map[string]bool{}
	for _, g := range c.GalleryHosts {
		if g.Tool == "" || tools[g.Tool] || len(g.Hosts) == 0 {
			return invalid("gallery hosts of %q: tool empty or repeated, or no hosts", g.Tool)
		}
		tools[g.Tool] = true
		for _, h := range g.Hosts {
			if !galleryHost.MatchString(h) {
				return invalid("gallery host %q of %s is not a lower case host name or *.host name", h, g.Tool)
			}
		}
	}
	files := map[string]bool{}
	for _, r := range c.InstructionReaders {
		k := strings.ToLower(r.File)
		if k == "" || files[k] || len(r.Tools) == 0 || strings.HasPrefix(r.File, "/") || strings.HasSuffix(r.File, "/") ||
			strings.ContainsAny(r.File, `\`) || strings.Contains(r.File, "..") || strings.Contains(r.File, "//") {
			return invalid("instruction readers of %q: not a relative path, repeated, or no tools", r.File)
		}
		files[k] = true
		seen := map[string]bool{}
		for _, t := range r.Tools {
			if t == "" || seen[t] {
				return invalid("instruction readers of %s: tool %q empty or repeated", r.File, t)
			}
			seen[t] = true
		}
	}
	return nil
}
