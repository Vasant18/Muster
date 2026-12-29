// Package lowcode reads the exports an administrator takes from a low-code
// platform (n8n, Zapier, Salesforce Agentforce) and turns them into agent
// records. It reads bytes it is given and never opens a file, a connection or
// a process. Every file is hostile input: code in a workflow is data and is
// never run, an expression is data and is never evaluated, and no credential
// value is ever kept.
package lowcode

import (
	"errors"
	"slices"
	"time"

	"github.com/Vasant18/muster/internal/redact"
)

// Schema is the stored import format this build writes.
const Schema = "muster.lowcode-import/1.0"

// Platforms the importer knows.
const (
	N8n        = "n8n"
	Zapier     = "zapier"
	Agentforce = "agentforce"
)

// Kind names one export file. The operator gives it; it is never guessed.
type Kind string

const (
	N8nWorkflows          Kind = "n8n-workflows"
	N8nUsers              Kind = "n8n-users"
	ZapierZaps            Kind = "zapier-zaps"
	ZapierConnections     Kind = "zapier-connections"
	ZapierAgents          Kind = "zapier-agents"
	ZapierMCP             Kind = "zapier-mcp"
	ZapierMembers         Kind = "zapier-members"
	SFOrg                 Kind = "sf-org"
	AgentforceMetadata    Kind = "agentforce-metadata"
	AgentforceAgents      Kind = "agentforce-agents"
	SalesforceUsers       Kind = "salesforce-users"
	SalesforcePermissions Kind = "salesforce-permissions"
)

var platformOf = map[Kind]string{
	N8nWorkflows: N8n, N8nUsers: N8n,
	ZapierZaps: Zapier, ZapierConnections: Zapier, ZapierAgents: Zapier, ZapierMCP: Zapier, ZapierMembers: Zapier,
	SFOrg: Agentforce, AgentforceMetadata: Agentforce, AgentforceAgents: Agentforce, SalesforceUsers: Agentforce, SalesforcePermissions: Agentforce,
}

// PlatformOf returns the platform a kind belongs to.
func PlatformOf(k Kind) (string, bool) {
	p, ok := platformOf[k]
	return p, ok
}

// Limits of one import.
const (
	MaxFileBytes    = 32 << 20
	MaxSetBytes     = 128 << 20
	MaxFiles        = 32
	MaxRows         = 100_000
	MaxJSONNodes    = 4_000_000
	MaxNesting      = 64
	MaxWorkflows    = 20_000
	MaxNodesPerFlow = 2_000
	MaxCallDepth    = 8
	MaxString       = 64 << 10
	MaxMembers      = 20_000
	MaxMemberBytes  = 4 << 20
	MaxMetaBytes    = 256 << 20
	MaxMetaDepth    = 12
	MaxLiterals     = 200 // per agent
	MaxUnknown      = 100
	MaxUnknownLen   = 200
	MaxUnreadable   = 40
	MaxSignals      = 100
	MaxDynamic      = 40
	MaxNodeRows     = 2_000_000
	MaxCredRows     = 1_000_000
	MaxLiteralRows  = 100_000
	MaxGrantRows    = 1_000_000
	MaxOwnerRows    = 200_000
)

// Member is one file of the Agentforce metadata folder, as the command read
// it. Path is relative to the folder and only decides what the file is read
// as; it is never opened here.
type Member struct {
	Path string
	Data []byte
}

// File is one export file as the operator gave it. For agentforce-metadata
// the content is in Members.
type File struct {
	Name    string // as typed on the command line; only for messages
	Kind    Kind
	Data    []byte
	ModTime time.Time

	Members []Member
	Ignored int // files of the folder that are of a kind that is not read
	Linked  int // files with a read suffix that were links or not regular files, and so not opened
}

// Options are what one import is run with.
type Options struct {
	Tenant     string
	Platform   string
	Account    string
	ExportedAt time.Time // zero: the oldest modification time
	Now        time.Time
	Partial    bool              // the operator accepts a set that a file says is cut short
	Complete   bool              // Zapier: the Zap export holds every user's Zaps
	Columns    map[string]string // field -> header, for headers the alias table lacks
	Engine     *redact.Engine    // nil: the built-in rules
	Key        redact.Key        // the tenant's collection key, for literal fingerprints
}

// ErrRefused is wrapped by every refusal; the command maps it to exit 3.
var ErrRefused = errors.New("lowcode: refused")

// RefusedError names the file and why the whole set is refused. Reason holds a
// category word first and never a byte of file content that is not quoted.
type RefusedError struct {
	File   string
	Reason string
	Line   int
}

func (e *RefusedError) Error() string { return "lowcode: refused: " + e.Reason }

func (e *RefusedError) Unwrap() error { return ErrRefused }

// Import is the stored form of one import set: muster.lowcode-import/1.0.
type Import struct {
	Schema            string         `json:"schema"`
	Tenant            string         `json:"tenant"`
	Platform          string         `json:"platform"`
	Account           string         `json:"account"`
	ExportedAt        time.Time      `json:"exported_at"`
	ImportedAt        time.Time      `json:"imported_at"`
	Partial           bool           `json:"partial"`
	Complete          bool           `json:"complete,omitempty"`
	Files             []InputFile    `json:"files"`
	RulesNotEvaluated []NotEvaluated `json:"rules_not_evaluated"`
	LimitsReached     []LimitReached `json:"limits_reached,omitempty"`
	Rows              Rows           `json:"rows"`
}

// InputFile is the manifest line of one input file.
type InputFile struct {
	Kind           Kind     `json:"kind"`
	SHA256         string   `json:"sha256"`
	Size           int      `json:"size"`
	Rows           int      `json:"rows"`
	Pages          int      `json:"pages,omitempty"`
	Members        int      `json:"members,omitempty"`
	MembersIgnored int      `json:"members_ignored,omitempty"`
	UnknownFields  []string `json:"unknown_fields,omitempty"`
	Partial        bool     `json:"partial"`
}

// NotEvaluated is a rule these files cannot decide, and why.
type NotEvaluated struct {
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
}

// LimitReached is a limit that cut a reading short, with its count.
type LimitReached struct {
	Limit string `json:"limit"`
	Count int    `json:"count"`
}

// Names of the limits that are reported and do not refuse the set.
const (
	LimitCallDepth      = "call-depth"
	LimitStringLength   = "string-length"
	LimitLiteralsPerAgt = "literals-per-agent"
)

// Rows are the normalised rows, holding only the fields the importer reads.
type Rows struct {
	Agents         []Agent         `json:"agents,omitempty"`
	Nodes          []Node          `json:"nodes,omitempty"`
	Triggers       []Trigger       `json:"triggers,omitempty"`
	CredentialRefs []CredentialRef `json:"credential_refs,omitempty"`
	Literals       []Literal       `json:"literals,omitempty"`
	OwnerLinks     []OwnerLink     `json:"owner_links,omitempty"`
	Users          []User          `json:"users,omitempty"`
	Connections    []Connection    `json:"connections,omitempty"`
	Grants         []Grant         `json:"grants,omitempty"`
}

// Where points a row at its input file (an index into Files) and line.
type Where struct {
	File       int      `json:"file"`
	Line       int      `json:"line,omitempty"`
	Unreadable []string `json:"unreadable,omitempty"`
}

// Tristate is yes, no or unknown.
type Tristate string

const (
	Yes     Tristate = "yes"
	No      Tristate = "no"
	Unknown Tristate = "unknown"
)

// Agent kinds.
const (
	KindN8nWorkflow = "n8n-workflow"
	KindZap         = "zap"
	KindZapierAgent = "zapier-agent"
	KindZapierMCP   = "zapier-mcp-server"
	KindAgentforce  = "agentforce-agent"
)

// RunAs says whose identity an agent acts with.
type RunAs struct {
	Kind string `json:"kind"` // agent-user, invoking-user, owner, connection-owner or unknown
	User string `json:"user,omitempty"`
}

// Agent is one workflow, Zap, Zapier agent, MCP server or Agentforce agent.
// Whether it is an agent is decided when the census is built.
type Agent struct {
	Where
	ID        string   `json:"id"`
	Kind      string   `json:"kind"`
	Name      string   `json:"name"`
	State     string   `json:"state"` // enabled, disabled or unknown
	AgentType string   `json:"agent_type,omitempty"`
	Audience  string   `json:"audience,omitempty"`
	RunAs     *RunAs   `json:"run_as,omitempty"`
	Container string   `json:"container,omitempty"`
	Signals   []string `json:"signals,omitempty"`
	Topics    int      `json:"topics,omitempty"`
	CallPol   string   `json:"call_policy,omitempty"`
	Created   string   `json:"created,omitempty"`
	Updated   string   `json:"updated,omitempty"`
}

// Node is one node, step or action.
type Node struct {
	Where
	Agent        string   `json:"agent"`
	ID           string   `json:"id"`
	Name         string   `json:"name,omitempty"`
	Type         string   `json:"type"`
	Role         string   `json:"role"`
	Disabled     Tristate `json:"disabled,omitempty"`
	AsTool       Tristate `json:"as_tool,omitempty"`
	Resource     string   `json:"resource,omitempty"`
	Operation    string   `json:"operation,omitempty"`
	Endpoint     string   `json:"endpoint,omitempty"`
	EndpointAuth string   `json:"endpoint_auth,omitempty"`
	Approval     string   `json:"approval,omitempty"`
	Target       string   `json:"target,omitempty"`
	RunMode      string   `json:"run_mode,omitempty"`
	Dynamic      []string `json:"dynamic,omitempty"`
}

// Trigger is how a workflow starts.
type Trigger struct {
	Where
	Agent          string   `json:"agent"`
	Node           string   `json:"node"`
	Kind           string   `json:"kind"`
	Authentication string   `json:"authentication"`
	IPAllowlist    Tristate `json:"ip_allowlist,omitempty"`
	Methods        []string `json:"methods,omitempty"`
	PathShape      string   `json:"path_shape,omitempty"`
	Enabled        Tristate `json:"enabled,omitempty"`
}

// Reference is a credential as a workflow names it: type, name and ID, never a value.
type Reference struct {
	Type string `json:"type"`
	Name string `json:"name"`
	ID   string `json:"id,omitempty"`
}

// CredentialRef is a credential a node uses.
type CredentialRef struct {
	Where
	Agent string    `json:"agent"`
	Node  string    `json:"node"`
	Ref   Reference `json:"ref"`
}

// Literal is a secret-looking value found in a node. Only a fingerprint is kept.
type Literal struct {
	Where
	Agent       string   `json:"agent"`
	Node        string   `json:"node"`
	Location    []string `json:"location"`
	KindGuess   string   `json:"kind_guess"`
	LengthClass string   `json:"length_class"`
	Fingerprint string   `json:"fingerprint"`
	InURL       bool     `json:"in_url,omitempty"`
}

// OwnerLink says a principal owns, created or is the home project of an agent.
type OwnerLink struct {
	Where
	Agent     string `json:"agent"`
	Principal string `json:"principal"`
	Role      string `json:"role"` // owner, creator, maker or project
	Via       string `json:"via"`  // id, email, username or name
}

// User is one user of the platform.
type User struct {
	Where
	ID      string `json:"id"`
	Login   string `json:"login,omitempty"`
	Mail    string `json:"mail,omitempty"`
	Profile string `json:"profile,omitempty"`
	State   string `json:"state"` // active, disabled, pending or unknown
}

// Connection is one Zapier app connection.
type Connection struct {
	Where
	ID         string   `json:"id"`
	App        string   `json:"app"`
	Title      string   `json:"title,omitempty"`
	OwnerEmail string   `json:"owner_email,omitempty"`
	OwnerName  string   `json:"owner_name,omitempty"`
	Managed    Tristate `json:"managed,omitempty"`
	Shared     Tristate `json:"shared,omitempty"`
	SharedWith []string `json:"shared_with,omitempty"`
	Status     string   `json:"status,omitempty"`
	Created    string   `json:"created,omitempty"`
	Updated    string   `json:"updated,omitempty"`
}

// Grant is a permission set assigned to a Salesforce user.
type Grant struct {
	Where
	Identity    string   `json:"identity"`
	Set         string   `json:"permission_set"`
	Via         string   `json:"via"` // permission-set, permission-set-group or profile
	SystemPerms []string `json:"system_permissions,omitempty"`
	Resolved    Tristate `json:"resolved,omitempty"`
}

func oneOf(s string, list ...string) bool { return slices.Contains(list, s) }
