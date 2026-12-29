package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// Confidence says how a record was learned.
type Confidence string

const (
	Declared Confidence = "declared" // read from a configuration the tool itself uses
	Observed Confidence = "observed" // seen in a log, a grant or a process list
	Inferred Confidence = "inferred" // derived by a documented rule
	Presumed Confidence = "presumed" // expected from the platform, not seen
)

// Severity orders findings. It is written as its name in JSON.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) Name() string {
	if s < Info || s > Critical {
		return "invalid"
	}
	return severityNames[s]
}

// ParseSeverity reads a severity name.
func ParseSeverity(name string) (Severity, bool) {
	i := slices.Index(severityNames, name)
	return Severity(i), i >= 0
}

func (s Severity) MarshalJSON() ([]byte, error) {
	if s < Info || s > Critical {
		return nil, fmt.Errorf("model: invalid severity %d", int(s))
	}
	return json.Marshal(severityNames[s])
}

func (s *Severity) UnmarshalJSON(b []byte) error {
	var name string
	if err := json.Unmarshal(b, &name); err != nil {
		return err
	}
	v, ok := ParseSeverity(name)
	if !ok {
		return errors.New("model: unknown severity") // the name is input: not repeated
	}
	*s = v
	return nil
}

// Class is a capability class: what a tool or server lets an agent do.
type Class string

const (
	ReadPrivateData Class = "read-private-data"
	IngestUntrusted Class = "ingest-untrusted"
	CommunicateOut  Class = "communicate-out"
	ExecuteCode     Class = "execute-code"
	WriteData       Class = "write-data"
	ManageIdentity  Class = "manage-identity"
	Persist         Class = "persist"
	UnknownTools    Class = "unknown-tools"
)

// Classes lists every capability class.
var Classes = []Class{ReadPrivateData, IngestUntrusted, CommunicateOut, ExecuteCode, WriteData,
	ManageIdentity, Persist, UnknownTools}

func (c Class) Valid() bool { return slices.Contains(Classes, c) }

// Autonomy says whether a person is asked before a capability is used.
type Autonomy string

const (
	Deny            Autonomy = "deny"
	Ask             Autonomy = "ask"
	Autonomous      Autonomy = "autonomous"
	AutonomyUnknown Autonomy = "unknown"
)

// Looser reports whether a is looser than b (autonomous > unknown > ask > deny).
// Unknown ranks above ask: the riskier reading wins.
func (a Autonomy) Looser(b Autonomy) bool { return autonomyRank(a) > autonomyRank(b) }

func autonomyRank(a Autonomy) int {
	switch a {
	case Deny:
		return 0
	case Ask:
		return 1
	case AutonomyUnknown:
		return 2
	case Autonomous:
		return 3
	}
	return 2
}

// Reach is how far a capability reaches.
type Reach string

const (
	ReachLocal    Reach = "local"
	ReachProject  Reach = "project"
	ReachAccount  Reach = "account"
	ReachInternet Reach = "internet"
	ReachUnknown  Reach = "unknown"
)

// AgentKind is what sort of agent a record is.
type AgentKind string

const (
	CodingAgent      AgentKind = "coding-agent"
	DesktopAssistant AgentKind = "desktop-assistant"
	LocalAssistant   AgentKind = "local-assistant"
	FrameworkApp     AgentKind = "framework-app"
	CIAgent          AgentKind = "ci-agent"
	SaaSAgent        AgentKind = "saas-agent"
	CloudAgent       AgentKind = "cloud-agent"
	WorkflowAgent    AgentKind = "workflow-agent"
	ObservedClient   AgentKind = "observed-client"
)

// OwnerSource says how an owner was attributed.
type OwnerSource string

const (
	OwnerSaaSDeclared    OwnerSource = "saas-declared"
	OwnerCloudDeclared   OwnerSource = "cloud-declared"
	OwnerCloudCreator    OwnerSource = "cloud-creator"
	OwnerLowcodeDeclared OwnerSource = "lowcode-declared"
	OwnerLowcodeCreator  OwnerSource = "lowcode-creator"
	OwnerNetworkUser     OwnerSource = "network-user"
	OwnerFileOwner       OwnerSource = "file-owner"
	OwnerCommitAuthor    OwnerSource = "commit-author"
	OwnerConsent         OwnerSource = "consent"
	OwnerNone            OwnerSource = "none"
)

// Registry is an agent's standing against the AgentShield registry.
type Registry string

const (
	RegistryKnown       Registry = "known"
	RegistryUnknown     Registry = "unknown"
	RegistryNotCompared Registry = "not-compared"
)

// Verdict is the trifecta verdict of a context or an agent.
type Verdict string

const (
	VerdictTrifecta         Verdict = "trifecta"
	VerdictTrifectaPossible Verdict = "trifecta-possible"
	VerdictTwoLegs          Verdict = "two-legs"
	VerdictNone             Verdict = "none"
)

// LegState is the state of one trifecta leg.
type LegState string

const (
	LegYes      LegState = "yes"
	LegPossible LegState = "possible"
	LegNo       LegState = "no"
)

// Sandbox is a context's sandbox, as the configuration states it.
type Sandbox string

const (
	SandboxNone                    Sandbox = "none"
	SandboxReadOnly                Sandbox = "read-only"
	SandboxWorkspaceWrite          Sandbox = "workspace-write"
	SandboxWorkspaceWriteNoNetwork Sandbox = "workspace-write-no-network"
	SandboxUnknown                 Sandbox = "unknown"
)

// Transport is how an agent talks to an MCP server.
type Transport string

const (
	TransportStdio   Transport = "stdio"
	TransportHTTP    Transport = "http"
	TransportSSE     Transport = "sse"
	TransportWS      Transport = "ws"
	TransportUnknown Transport = "unknown"
)

// Remote reports whether the transport reaches over the network.
func (t Transport) Remote() bool { return t == TransportHTTP || t == TransportSSE || t == TransportWS }

// Pin is how exactly a server's package or image is pinned.
type Pin string

const (
	PinExact         Pin = "exact"
	PinRange         Pin = "range"
	PinLatest        Pin = "latest"
	PinNone          Pin = "none"
	PinDigest        Pin = "digest"
	PinNotApplicable Pin = "not-applicable"
)

// Auth is how a remote server authenticates the agent.
type Auth string

const (
	AuthNone    Auth = "none"
	AuthHeader  Auth = "header"
	AuthOAuth   Auth = "oauth"
	AuthUnknown Auth = "unknown"
)

// Handler is the kind of a hook's handler.
type Handler string

const (
	HandlerCommand Handler = "command"
	HandlerHTTP    Handler = "http"
	HandlerPrompt  Handler = "prompt"
	HandlerAgent   Handler = "agent"
	HandlerMCP     Handler = "mcp"
	HandlerUnknown Handler = "unknown"
)

// Scope is where a setting was written. Precedence differs per product; the
// collectors document it.
type Scope string

const (
	ScopeManaged Scope = "managed"
	ScopeFlag    Scope = "flag"
	ScopeLocal   Scope = "local"
	ScopeProject Scope = "project"
	ScopeUser    Scope = "user"
)

// Decision is a permission rule's decision.
type Decision string

const (
	DecisionAllow Decision = "allow"
	DecisionAsk   Decision = "ask"
	DecisionDeny  Decision = "deny"
)

// Place is where a credential was found.
type Place string

const (
	PlaceEnvLiteral       Place = "env-literal"
	PlaceEnvReference     Place = "env-reference"
	PlaceHeaderLiteral    Place = "header-literal"
	PlaceHeaderReference  Place = "header-reference"
	PlaceFile             Place = "file"
	PlaceKeychainPresumed Place = "keychain-presumed"
	PlaceHelperCommand    Place = "helper-command"
	PlaceConfigLiteral    Place = "config-literal"
	PlaceReference        Place = "platform-reference"
)

// Literal reports whether the credential's value sits in the file itself.
func (p Place) Literal() bool {
	return p == PlaceEnvLiteral || p == PlaceHeaderLiteral || p == PlaceConfigLiteral
}

// LengthClass is a secret's length, rounded up to a class, never exact.
type LengthClass string

const (
	L8   LengthClass = "l8"
	L16  LengthClass = "l16"
	L32  LengthClass = "l32"
	L64  LengthClass = "l64"
	L128 LengthClass = "l128"
	LX   LengthClass = "lx"
)

// LengthClassOf rounds a length in bytes up to its class.
func LengthClassOf(n int) LengthClass {
	switch {
	case n <= 8:
		return L8
	case n <= 16:
		return L16
	case n <= 32:
		return L32
	case n <= 64:
		return L64
	case n <= 128:
		return L128
	}
	return LX
}

// ParseState is how a source file was read.
type ParseState string

const (
	ParseOK        ParseState = "ok"
	ParseNotes     ParseState = "notes"
	ParseRefused   ParseState = "refused"
	ParseTooLarge  ParseState = "too-large"
	ParseBinary    ParseState = "binary"
	ParseNotParsed ParseState = "not-parsed"
)

// FindingState is the state of a finding.
type FindingState string

const (
	StateOpen     FindingState = "open"
	StateAccepted FindingState = "accepted"
	StateFixed    FindingState = "fixed"
)

// OS is a host's operating system.
type OS string

const (
	Darwin  OS = "darwin"
	Linux   OS = "linux"
	Windows OS = "windows"
	OtherOS OS = "other"
)
