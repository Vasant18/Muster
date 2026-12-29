// Package cloud reads the inventories an administrator exports from a cloud
// account or a cluster (AWS, Azure, Google Cloud, Kubernetes) and turns them
// into agent records. It reads bytes it is given and never opens a file, a
// connection or a process. Every file is hostile input.
package cloud

import (
	"errors"
	"slices"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/redact"
)

// Schema is the stored import format this build writes.
const Schema = "muster.cloud-import/1.0"

// Provider is where an inventory comes from.
type Provider string

const (
	AWS        Provider = "aws"
	Azure      Provider = "azure"
	GCP        Provider = "gcp"
	Kubernetes Provider = "kubernetes"
)

// Kind names one export file. The operator gives it; it is never guessed.
type Kind string

const (
	AWSAgents          Kind = "aws-agents"
	AWSAgentAliases    Kind = "aws-agent-aliases"
	AWSActionGroups    Kind = "aws-action-groups"
	AWSAgentKBs        Kind = "aws-agent-knowledge-bases"
	AWSAgentCollabs    Kind = "aws-agent-collaborators"
	AWSRuntimes        Kind = "aws-runtimes"
	AWSGateways        Kind = "aws-gateways"
	AWSGatewayTargets  Kind = "aws-gateway-targets"
	AWSLambdaFunctions Kind = "aws-lambda-functions"
	AWSRoles           Kind = "aws-roles"
	AWSTags            Kind = "aws-tags"
	AWSEvents          Kind = "aws-events"

	AzureAccounts        Kind = "azure-accounts"
	AzureProjects        Kind = "azure-projects"
	AzureAgents          Kind = "azure-agents"
	AzureRoleAssignments Kind = "azure-role-assignments"
	AzureRoleDefinitions Kind = "azure-role-definitions"

	GCPProject Kind = "gcp-project"
	GCPAgents  Kind = "gcp-agents"
	GCPAssets  Kind = "gcp-assets"
	GCPPolicy  Kind = "gcp-policy"
	GCPRoles   Kind = "gcp-roles"
	GCPEvents  Kind = "gcp-events"

	K8sNamespaces      Kind = "k8s-namespaces"
	K8sWorkloads       Kind = "k8s-workloads"
	K8sServiceAccounts Kind = "k8s-serviceaccounts"
	K8sRBAC            Kind = "k8s-rbac"
	K8sNetwork         Kind = "k8s-network"
	K8sCustom          Kind = "k8s-custom"
	K8sPodIdentity     Kind = "k8s-pod-identity"
)

var kindProvider = map[Kind]Provider{
	AWSAgents: AWS, AWSAgentAliases: AWS, AWSActionGroups: AWS, AWSAgentKBs: AWS, AWSAgentCollabs: AWS, AWSRuntimes: AWS,
	AWSGateways: AWS, AWSGatewayTargets: AWS, AWSLambdaFunctions: AWS, AWSRoles: AWS, AWSTags: AWS, AWSEvents: AWS,
	AzureAccounts: Azure, AzureProjects: Azure, AzureAgents: Azure, AzureRoleAssignments: Azure, AzureRoleDefinitions: Azure,
	GCPProject: GCP, GCPAgents: GCP, GCPAssets: GCP, GCPPolicy: GCP, GCPRoles: GCP, GCPEvents: GCP,
	K8sNamespaces: Kubernetes, K8sWorkloads: Kubernetes, K8sServiceAccounts: Kubernetes, K8sRBAC: Kubernetes,
	K8sNetwork: Kubernetes, K8sCustom: Kubernetes, K8sPodIdentity: Kubernetes,
}

// ProviderOf returns the provider a kind belongs to.
func ProviderOf(k Kind) (Provider, bool) {
	p, ok := kindProvider[k]
	return p, ok
}

// KindsOf lists the kinds of a provider, sorted.
func KindsOf(p Provider) []Kind {
	var out []Kind
	for k, v := range kindProvider {
		if v == p {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// ValidProvider reports whether s names a provider.
func ValidProvider(s string) bool {
	switch Provider(s) {
	case AWS, Azure, GCP, Kubernetes:
		return true
	}
	return false
}

// Limits of one import (cloud.md, "Reading the files").
const (
	MaxFileBytes  = 64 << 20
	MaxSetBytes   = 256 << 20
	MaxFiles      = 32
	MaxRows       = 100_000
	MaxJSONNodes  = 4_000_000
	MaxDocuments  = 100_000
	MaxString     = 64 << 10
	MaxUnknown    = 100
	MaxUnknownLen = 200
	MaxUnreadable = 40
	MaxLocations  = 10_000
)

// File is one export file as the operator gave it.
type File struct {
	Name    string // as typed on the command line; only for messages
	Kind    Kind
	Data    []byte
	ModTime time.Time
}

// Options are what one import is run with.
type Options struct {
	Tenant     string
	Provider   Provider
	Account    string
	Locations  []string  // --location: places the operator says the set covers
	ExportedAt time.Time // zero: the oldest modification time
	Now        time.Time
	Partial    bool // the operator accepts a partial set
	Catalog    *catalog.Catalog
	Engine     *redact.Engine
	Key        redact.Key
}

// Refusal codes. Each appears in the message so that a log can be searched for it.
const (
	CodeTooLarge      = "too-large"
	CodeEncoding      = "encoding"
	CodeMalformed     = "malformed"
	CodeMissingField  = "missing-field"
	CodeEnvelope      = "envelope"
	CodeNotExport     = "not-an-export"
	CodeAccount       = "account-mismatch"
	CodePartial       = "partial"
	CodeSet           = "set"
	CodeOlderImported = "older-than-imported"
)

// ErrRefused is wrapped by every refusal; the command maps it to exit 3.
var ErrRefused = errors.New("cloud: refused")

// RefusedError names the file and why the whole set is refused. Reason never
// holds a byte of file content that is not escaped by the caller.
type RefusedError struct {
	File   string
	Code   string
	Reason string
}

func (e *RefusedError) Error() string { return "cloud: refused: " + e.Code + ": " + e.Reason }

func (e *RefusedError) Unwrap() error { return ErrRefused }

// Import is the stored form of one import set: muster.cloud-import/1.0.
type Import struct {
	Schema            string         `json:"schema"`
	Tenant            string         `json:"tenant"`
	Provider          Provider       `json:"provider"`
	Account           string         `json:"account"`
	Locations         []string       `json:"locations"`
	ExportedAt        time.Time      `json:"exported_at"`
	ImportedAt        time.Time      `json:"imported_at"`
	Partial           bool           `json:"partial"`
	Files             []InputFile    `json:"files"`
	RulesNotEvaluated []NotEvaluated `json:"rules_not_evaluated"`
	Rows              Rows           `json:"rows"`
}

// InputFile is the manifest line of one input file.
type InputFile struct {
	Kind          Kind     `json:"kind"`
	SHA256        string   `json:"sha256"`
	Size          int      `json:"size"`
	Rows          int      `json:"rows"`
	Pages         int      `json:"pages,omitempty"`
	UnknownFields []string `json:"unknown_fields,omitempty"`
	Partial       bool     `json:"partial"`
}

// NotEvaluated is a rule these files cannot decide, and why.
type NotEvaluated struct {
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
}

// Rows are the normalised rows, holding only the fields the importer reads.
type Rows struct {
	Agents    []Agent    `json:"agents,omitempty"`
	Tools     []Tool     `json:"tools,omitempty"`
	Grants    []Grant    `json:"grants,omitempty"`
	Secrets   []Secret   `json:"secrets,omitempty"`
	Endpoints []Endpoint `json:"endpoints,omitempty"`
	Creators  []Creator  `json:"creators,omitempty"`
}

// Where points a row at its input file (an index into Files) and lists the
// fields that were present and could not be read.
type Where struct {
	File       int      `json:"file"`
	Unreadable []string `json:"unreadable,omitempty"`
}

// Tristate is yes, no or unknown.
type Tristate string

const (
	Yes     Tristate = "yes"
	No      Tristate = "no"
	Unknown Tristate = "unknown"
)

// Agent types as the schema lists them.
const (
	TypeBedrockAgent     = "bedrock-agent"
	TypeAgentCoreRuntime = "agentcore-runtime"
	TypeAgentCoreGateway = "agentcore-gateway"
	TypeAzureFoundry     = "azure-foundry"
	TypeVertexEngine     = "vertex-agent-engine"
	TypeWorkload         = "workload"
	TypeCustomAgent      = "custom-agent"
)

// States of an agent.
const (
	StateEnabled  = "enabled"
	StateDisabled = "disabled"
	StateUnknown  = "unknown"
)

// Identity is a cloud identity an agent acts as, and how.
type Identity struct {
	ID       string   `json:"id"`
	How      string   `json:"how"` // role, tool or workload-identity
	Resolved Tristate `json:"resolved,omitempty"`
	Mounted  Tristate `json:"mounted,omitempty"`
}

// Identity uses.
const (
	HowRole     = "role"
	HowTool     = "tool"
	HowWorkload = "workload-identity"
)

// OwnerTag is a tag, label or annotation that names an owner.
type OwnerTag struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	From  string `json:"from"` // resource, role, namespace, project or account
}

// Agent is one agent, runtime, gateway or workload that may be an agent.
type Agent struct {
	Where
	Resource     string     `json:"resource"`
	Type         string     `json:"type"`
	Name         string     `json:"name"`
	Location     string     `json:"location"`
	State        string     `json:"state,omitempty"`
	WorkloadKind string     `json:"workload_kind,omitempty"`
	Namespace    string     `json:"namespace,omitempty"`
	Images       []string   `json:"images,omitempty"`
	Signals      []string   `json:"signals,omitempty"`
	EnvNames     []string   `json:"env_names,omitempty"`
	SecretRefs   []string   `json:"secret_refs,omitempty"`
	Identities   []Identity `json:"identities,omitempty"`
	OwnerTags    []OwnerTag `json:"owner_tags,omitempty"`
	Repo         string     `json:"repo,omitempty"`
	HostNetwork  Tristate   `json:"host_network,omitempty"`
	Privileged   bool       `json:"privileged,omitempty"`
}

// Tool is something an agent can use.
type Tool struct {
	Where
	Agent    string   `json:"agent"`
	Kind     string   `json:"kind"`
	Name     string   `json:"name"`
	Type     string   `json:"type,omitempty"`
	Endpoint string   `json:"endpoint,omitempty"`
	Auth     string   `json:"authentication,omitempty"`
	Approval string   `json:"approval,omitempty"`
	Identity string   `json:"identity,omitempty"`
	Enabled  Tristate `json:"enabled,omitempty"`
}

// Tool kinds and authentication values as the schema lists them.
const (
	ToolFunction  = "function"
	ToolMCP       = "mcp"
	ToolOpenAPI   = "openapi"
	ToolCode      = "code"
	ToolBrowser   = "browser"
	ToolSearch    = "search"
	ToolKnowledge = "knowledge"
	ToolMemory    = "memory"
	ToolAgent     = "agent"
	ToolOther     = "other"

	AuthNone    = "none"
	AuthKey     = "key"
	AuthOAuth   = "oauth"
	AuthIAM     = "iam"
	AuthUnknown = "unknown"

	ApprovalAsk  = "ask"
	ApprovalNone = "none"
)

// Grant is one permission an identity holds.
type Grant struct {
	Where
	Identity    string `json:"identity"`
	Action      string `json:"action"`
	Resource    string `json:"resource"`
	Conditional bool   `json:"conditional,omitempty"`
	Negated     bool   `json:"negated,omitempty"`
	Policy      string `json:"policy,omitempty"`
}

// Secret is a secret-looking value an agent holds: never the value.
type Secret struct {
	Where
	Agent       string `json:"agent"`
	KeyName     string `json:"key_name"`
	KindGuess   string `json:"kind_guess"`
	LengthClass string `json:"length_class"`
	Fingerprint string `json:"fingerprint"`
}

// Endpoint says how an agent can be called.
type Endpoint struct {
	Where
	Agent          string `json:"agent"`
	Authentication string `json:"authentication"`
	Exposure       string `json:"exposure"` // public, cluster or unknown
}

// Creator says who created a resource, from an audit event.
type Creator struct {
	Where
	Resource string `json:"resource"`
	User     string `json:"user"`
	Time     string `json:"time,omitempty"`
}
