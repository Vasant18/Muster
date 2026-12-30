package model

import "time"

// Evidence says where a record was learned: the file, and the place in it.
type Evidence struct {
	Source  ID   `json:"source"`
	Path    Text `json:"path"`
	Line    int  `json:"line,omitempty"`   // 1-based; 0 when the whole file
	Pointer Text `json:"pointer,omitzero"` // path into the parsed tree; its keys come from the file
}

// Common is the part every record has. Go structs mirror the $defs of
// census.schema.json one to one.
type Common struct {
	ID         ID         `json:"id"`
	Kind       Kind       `json:"kind"`
	Tenant     string     `json:"tenant"`
	Confidence Confidence `json:"confidence"`
	Evidence   []Evidence `json:"evidence"`
	Hash       string     `json:"hash,omitempty"`
	FirstSeen  time.Time  `json:"first_seen,omitzero"`
	LastSeen   time.Time  `json:"last_seen,omitzero"`
	Ambiguous  bool       `json:"ambiguous,omitempty"`
}

// Rec gives access to the common part.
func (c *Common) Rec() *Common { return c }

func (c *Common) RecordID() ID          { return c.ID }
func (c *Common) RecordKind() Kind      { return c.Kind }
func (c *Common) Conf() Confidence      { return c.Confidence }
func (c *Common) Evidences() []Evidence { return c.Evidence }

// Record is any of the fourteen record types. All of them are used by pointer.
type Record interface {
	Rec() *Common
	RecordID() ID
	RecordKind() Kind
	Conf() Confidence
	Evidences() []Evidence
}

// Org is the customer organisation of a tenant.
type Org struct {
	Common
	Name Text   `json:"name,omitzero"`
	Slug string `json:"slug,omitempty"`
}

// Host is one machine a bundle came from.
type Host struct {
	Common
	Hostname    Text      `json:"hostname,omitzero"`
	OS          OS        `json:"os,omitempty"`
	Arch        string    `json:"arch,omitempty"`
	Users       []Text    `json:"users,omitempty"`
	CollectedAt time.Time `json:"collected_at,omitzero"`
	Stale       bool      `json:"stale,omitempty"`
}

// Agent is one installed agent: a tool, for one OS user, on one host.
type Agent struct {
	Common
	Name        Text            `json:"name"`
	AgentKind   AgentKind       `json:"agent_kind"`
	Tool        string          `json:"tool"`
	ToolVersion Text            `json:"tool_version,omitzero"`
	Host        ID              `json:"host,omitempty"`
	OSUser      Text            `json:"os_user,omitzero"`
	Owner       ID              `json:"owner,omitempty"`
	OwnerSource OwnerSource     `json:"owner_source,omitempty"`
	Modes       map[string]Text `json:"modes,omitempty"` // values come from the file
	SeenRunning bool            `json:"seen_running,omitempty"`
	Registry    Registry        `json:"registry,omitempty"`
	Contexts    []ID            `json:"contexts,omitempty"`
	Verdict     Verdict         `json:"verdict,omitempty"`
	Score       *int            `json:"score,omitempty"`
}

// Leg is one leg of the trifecta: private data (P), untrusted input (U) or a
// way out (X).
type Leg struct {
	State   LegState `json:"state"`
	Because []ID     `json:"because,omitempty"` // capability IDs
}

// Legs holds the three legs of a context.
type Legs struct {
	P Leg `json:"P"`
	U Leg `json:"U"`
	X Leg `json:"X"`
}

// Context is an agent in one project (or in no project: the user context).
type Context struct {
	Common
	Agent         ID      `json:"agent"`
	Project       Text    `json:"project,omitzero"`
	Servers       []ID    `json:"servers,omitempty"`
	ActiveServers []ID    `json:"active_servers,omitempty"`
	Sandbox       Sandbox `json:"sandbox,omitempty"`
	Legs          Legs    `json:"legs"`
	Verdict       Verdict `json:"verdict"`
}

// McpServer is one MCP server definition.
type McpServer struct {
	Common
	Name         Text      `json:"name,omitzero"`
	Transport    Transport `json:"transport"`
	Package      Text      `json:"package,omitzero"`
	Pin          Pin       `json:"pin,omitempty"`
	RemoteHost   Text      `json:"remote_host,omitzero"`
	Scheme       string    `json:"scheme,omitempty"`
	Auth         Auth      `json:"auth,omitempty"`
	Command      Text      `json:"command,omitzero"`
	Args         []Text    `json:"args,omitempty"`
	ToolsAllow   []Text    `json:"tools_allow,omitempty"`
	ToolsDeny    []Text    `json:"tools_deny,omitempty"`
	Trust        bool      `json:"trust,omitempty"`
	CatalogEntry string    `json:"catalog_entry,omitempty"`
	UsedBy       []ID      `json:"used_by,omitempty"`
}

// Skill is one skill directory.
type Skill struct {
	Common
	Name          Text   `json:"name,omitzero"`
	Source        Text   `json:"source,omitzero"`
	Dir           Text   `json:"dir,omitzero"`
	Digest        string `json:"digest,omitempty"`
	Version       Text   `json:"version,omitzero"` // declared by the skill; "" when absent or unreadable
	HasScripts    bool   `json:"has_scripts,omitempty"`
	DeclaredTools []Text `json:"declared_tools,omitempty"`
	Agent         ID     `json:"agent,omitempty"`
}

// Hook is one lifecycle hook.
type Hook struct {
	Common
	Context   ID      `json:"context,omitempty"`
	Event     Text    `json:"event,omitzero"`
	Matcher   Text    `json:"matcher,omitzero"`
	Handler   Handler `json:"handler,omitempty"`
	Command   Text    `json:"command,omitzero"`
	RunsShell bool    `json:"runs_shell,omitempty"`
	Scope     Scope   `json:"scope,omitempty"`
}

// Credential is a secret an agent can use. It never holds the value: only
// where it is, a keyed fingerprint and a length class.
type Credential struct {
	Common
	Agent        ID          `json:"agent,omitempty"`
	Place        Place       `json:"place,omitempty"`
	KeyName      Text        `json:"key_name,omitzero"`
	KindGuess    string      `json:"kind_guess,omitempty"`
	Fingerprint  string      `json:"fingerprint,omitempty"`
	LengthClass  LengthClass `json:"length_class,omitempty"`
	FileMode     string      `json:"file_mode,omitempty"`
	SharedFolder bool        `json:"shared_folder,omitempty"`
}

// Permission is one allow, ask or deny rule.
type Permission struct {
	Common
	Context     ID       `json:"context,omitempty"`
	Scope       Scope    `json:"scope,omitempty"`
	Decision    Decision `json:"decision,omitempty"`
	Rule        Text     `json:"rule,omitzero"`
	ToolPattern Text     `json:"tool_pattern,omitzero"`
	// Rank is the precedence of the layer the rule came from in the tool's own
	// order: a higher rank wins. 0 means the collector gives none and the flat
	// order applies (deny, then ask, then allow).
	Rank int `json:"rank,omitempty"`
}

// Capability is something a context can do, and whether a person is asked.
type Capability struct {
	Common
	Context     ID       `json:"context,omitempty"`
	Class       Class    `json:"class"`
	Autonomy    Autonomy `json:"autonomy"`
	Reach       Reach    `json:"reach,omitempty"`
	DerivedFrom []ID     `json:"derived_from,omitempty"`
	NarrowedTo  Text     `json:"narrowed_to,omitzero"`
}

// Owner is a person or team an agent is attributed to.
type Owner struct {
	Common
	Principal Text `json:"principal,omitzero"`
	Name      Text `json:"name,omitzero"`
	Team      Text `json:"team,omitzero"`
	Shared    bool `json:"shared,omitempty"`
}

// Location is a file or directory on a host.
type Location struct {
	Common
	Host       ID        `json:"host,omitempty"`
	Path       Text      `json:"path,omitzero"`
	Mode       string    `json:"mode,omitempty"`
	UID        *int      `json:"uid,omitempty"` // a pointer: uid 0 is root, not "unknown"
	Size       int64     `json:"size,omitempty"`
	MTime      time.Time `json:"mtime,omitzero"`
	LinkTarget Text      `json:"link_target,omitzero"`
}

// Source is one collected file, named by the digest of its redacted bytes.
type Source struct {
	Common
	Path             Text       `json:"path,omitzero"`
	SHA256           string     `json:"sha256,omitempty"`
	Size             int64      `json:"size,omitempty"`
	Collector        string     `json:"collector,omitempty"`
	CollectorVersion string     `json:"collector_version,omitempty"`
	Format           string     `json:"format,omitempty"`
	Parse            ParseState `json:"parse,omitempty"`
}

// Acceptance is a person's decision to accept a finding's risk until a date.
type Acceptance struct {
	Reason  Text   `json:"reason,omitzero"`
	By      Text   `json:"by,omitzero"`
	Expires string `json:"expires,omitempty"` // YYYY-MM-DD
}

// Finding is one rule that matched one subject.
type Finding struct {
	Common
	Rule        string       `json:"rule"`
	Subject     ID           `json:"subject"`
	Dimension   string       `json:"dimension,omitempty"` // MS-110: which setting became looser
	Severity    Severity     `json:"severity"`
	Labels      []string     `json:"labels,omitempty"`
	Explanation Text         `json:"explanation,omitzero"`
	Points      float64      `json:"points"`
	State       FindingState `json:"state"`
	Accepted    *Acceptance  `json:"accepted,omitempty"`
	Opened      time.Time    `json:"opened,omitzero"`
	Closed      time.Time    `json:"closed,omitzero"`
}

// Note is a problem a parser or collector met with a file. Notes never stop a
// census: the analysis turns them into MS-9xx findings.
type Note struct {
	Rule    string `json:"rule"`             // MS-900 parse or limit, MS-901 unknown format, MS-902 skipped, MS-903 secret in a bundle, MS-904 hosts disagree
	Reason  string `json:"reason,omitempty"` // short code: depth, budget, aliases, time, too-large, binary, not-utf8, link, unreadable, internal
	Source  ID     `json:"source,omitempty"`
	Subject ID     `json:"subject,omitempty"` // the record the note is about, when it is not a file (MS-904)
	Path    Text   `json:"path,omitzero"`
	Line    int    `json:"line,omitempty"`
	Pointer Text   `json:"pointer,omitzero"`
	Keys    []Text `json:"keys,omitempty"` // names only, never values
	Message Text   `json:"message,omitzero"`
}

// New returns an empty record of kind k with its kind set, or nil for an
// unknown kind.
func New(k Kind) Record {
	var r Record
	switch k {
	case KindOrg:
		r = &Org{}
	case KindHost:
		r = &Host{}
	case KindAgent:
		r = &Agent{}
	case KindContext:
		r = &Context{}
	case KindMcpServer:
		r = &McpServer{}
	case KindSkill:
		r = &Skill{}
	case KindHook:
		r = &Hook{}
	case KindCredential:
		r = &Credential{}
	case KindPermission:
		r = &Permission{}
	case KindCapability:
		r = &Capability{}
	case KindOwner:
		r = &Owner{}
	case KindLocation:
		r = &Location{}
	case KindSource:
		r = &Source{}
	case KindFinding:
		r = &Finding{}
	default:
		return nil
	}
	r.Rec().Kind = k
	return r
}
