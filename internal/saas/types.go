// Package saas reads the exports an administrator takes from a SaaS platform
// and turns them into agent records. It reads bytes it is given and never
// opens a file, a connection or a process. Every file is hostile input.
package saas

import (
	"errors"
	"time"
)

// Schema is the stored import format this build writes.
const Schema = "muster.saas-import/1.0"

// Kind names one export file. The operator gives it; it is never guessed.
type Kind string

const (
	EntraGrants            Kind = "entra-grants"
	EntraServicePrincipals Kind = "entra-service-principals"
	EntraAppRoles          Kind = "entra-app-roles"
	EntraOwners            Kind = "entra-owners"
	EntraAgentIdentities   Kind = "entra-agent-identities"
	EntraSponsors          Kind = "entra-sponsors"
	EntraUsers             Kind = "entra-users"
	GoogleAppsConfigured   Kind = "google-apps-configured"
	GoogleAppsAccessed     Kind = "google-apps-accessed"
	GoogleTokens           Kind = "google-tokens"
	GoogleUsers            Kind = "google-users"
	CopilotInventory       Kind = "copilot-studio-inventory"
	SlackApps              Kind = "slack-apps"
	SlackApproved          Kind = "slack-approved-apps"
	GitHubInstallations    Kind = "github-installations"
	GitHubAudit            Kind = "github-audit"
	OktaApps               Kind = "okta-apps"
	OktaGrants             Kind = "okta-grants"
	OktaOwners             Kind = "okta-owners"
	OktaAIAgents           Kind = "okta-ai-agents"
	OktaUsers              Kind = "okta-users"
)

// Vendors the importer knows.
const (
	Microsoft = "microsoft"
	Google    = "google"
	Slack     = "slack"
	GitHub    = "github"
	Okta      = "okta"
)

// VendorOf returns the vendor a kind belongs to.
func VendorOf(k Kind) (string, bool) {
	switch k {
	case EntraGrants, EntraServicePrincipals, EntraAppRoles, EntraOwners, EntraAgentIdentities, EntraSponsors, EntraUsers, CopilotInventory:
		return Microsoft, true
	case GoogleAppsConfigured, GoogleAppsAccessed, GoogleTokens, GoogleUsers:
		return Google, true
	case SlackApps, SlackApproved:
		return Slack, true
	case GitHubInstallations, GitHubAudit:
		return GitHub, true
	case OktaApps, OktaGrants, OktaOwners, OktaAIAgents, OktaUsers:
		return Okta, true
	}
	return "", false
}

// Limits of one import (saas.md, "Reading the files").
const (
	MaxFileBytes  = 32 << 20
	MaxSetBytes   = 128 << 20
	MaxFiles      = 32
	MaxRows       = 100_000
	MaxJSONNodes  = 2_000_000
	MaxString     = 64 << 10
	MaxUnknown    = 100
	MaxUnknownLen = 200
	MaxUnreadable = 40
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
	Vendor     string
	Account    string
	ExportedAt time.Time // zero: the oldest modification time
	Now        time.Time
	Partial    bool              // the operator accepts a partial set
	Columns    map[string]string // field -> header, for headers the alias table lacks
}

// ErrRefused is wrapped by every refusal; the command maps it to exit 3.
var ErrRefused = errors.New("saas: refused")

// RefusedError names the file and why the whole set is refused. Reason never
// holds a byte of file content that is not escaped by the caller.
type RefusedError struct {
	File   string
	Reason string
	Line   int
}

func (e *RefusedError) Error() string {
	s := "saas: refused: " + e.Reason
	return s
}

func (e *RefusedError) Unwrap() error { return ErrRefused }

// Import is the stored form of one import set: muster.saas-import/1.0.
type Import struct {
	Schema            string         `json:"schema"`
	Tenant            string         `json:"tenant"`
	Vendor            string         `json:"vendor"`
	Account           string         `json:"account"`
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
	Grants             []Grant             `json:"grants,omitempty"`
	Apps               []App               `json:"apps,omitempty"`
	AppRoleAssignments []AppRoleAssignment `json:"app_role_assignments,omitempty"`
	OwnerLinks         []OwnerLink         `json:"owner_links,omitempty"`
	AgentIdentities    []AgentIdentity     `json:"agent_identities,omitempty"`
	Users              []User              `json:"users,omitempty"`
	CopilotAgents      []CopilotAgent      `json:"copilot_agents,omitempty"`
	GoogleApps         []GoogleApp         `json:"google_apps,omitempty"`
	Tokens             []Token             `json:"tokens,omitempty"`
	SlackApps          []SlackApp          `json:"slack_apps,omitempty"`
	Installations      []Installation      `json:"installations,omitempty"`
	AuditInstalls      []AuditInstall      `json:"audit_installs,omitempty"`
	OktaApps           []OktaApp           `json:"okta_apps,omitempty"`
	OktaGrants         []OktaGrant         `json:"okta_grants,omitempty"`
	OktaOwners         []OktaOwner         `json:"okta_owners,omitempty"`
	OktaAIAgents       []OktaAIAgent       `json:"okta_ai_agents,omitempty"`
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

// Grant is one delegated permission grant (Entra).
type Grant struct {
	Where
	ID          string   `json:"id,omitempty"`
	ClientID    string   `json:"client_id"`
	ResourceID  string   `json:"resource_id"`
	Scopes      []string `json:"scopes"`
	ConsentType string   `json:"consent_type"` // AllPrincipals, Principal or unknown
	PrincipalID *string  `json:"principal_id,omitempty"`
}

// AppRole is a permission an application offers.
type AppRole struct {
	ID    string `json:"id"`
	Value string `json:"value"`
}

// App is one service principal (Entra).
type App struct {
	Where
	ObjectID        string    `json:"object_id"`
	AppID           string    `json:"app_id"`
	Name            string    `json:"name"`
	PublisherTenant string    `json:"publisher_tenant,omitempty"`
	Type            string    `json:"type,omitempty"`
	Enabled         Tristate  `json:"enabled"`
	AppRoles        []AppRole `json:"app_roles,omitempty"`
}

// AppRoleAssignment is an application permission given to a principal.
type AppRoleAssignment struct {
	Where
	PrincipalID   string `json:"principal_id"`
	PrincipalType string `json:"principal_type"`
	ResourceID    string `json:"resource_id"`
	AppRoleID     string `json:"app_role_id"`
	Created       string `json:"created,omitempty"`
}

// OwnerLink says a principal owns or sponsors an app.
type OwnerLink struct {
	Where
	AppID       string `json:"app_id"`
	PrincipalID string `json:"principal_id"`
	Role        string `json:"role"` // owner or sponsor
}

// AgentIdentity is an Entra agent identity.
type AgentIdentity struct {
	Where
	ObjectID       string   `json:"object_id"`
	Name           string   `json:"name"`
	BlueprintAppID string   `json:"blueprint_app_id,omitempty"`
	Enabled        Tristate `json:"enabled"`
}

// User is one directory user.
type User struct {
	Where
	ID    string `json:"id"`
	Login string `json:"login,omitempty"`
	Mail  string `json:"mail,omitempty"`
	State string `json:"state"` // active, disabled, departed or unknown
}

// GoogleApp is one row of a configured or accessed apps list.
type GoogleApp struct {
	Where
	ClientID string   `json:"client_id"`
	Name     string   `json:"name"`
	Access   string   `json:"access,omitempty"`
	Scopes   []string `json:"scopes"`
	Users    *int     `json:"users"`
	List     string   `json:"list"` // configured or accessed
}

// Token is one user's OAuth token for an app (Google).
type Token struct {
	Where
	ClientID  string   `json:"client_id"`
	Name      string   `json:"name,omitempty"`
	UserKey   string   `json:"user"`
	Scopes    []string `json:"scopes"`
	NativeApp Tristate `json:"native_app,omitempty"`
	Anonymous Tristate `json:"anonymous,omitempty"`
}

// ConnectorOp is one operation of a Power Platform connector an agent uses.
type ConnectorOp struct {
	ConnectorID        string   `json:"connector_id"`
	OperationID        string   `json:"operation_id"`
	UsedAs             string   `json:"used_as,omitempty"`
	Enabled            Tristate `json:"enabled"`
	Consent            Tristate `json:"consent"`
	ConnectionProvider string   `json:"connection_provider"` // user, maker or unknown
}

// CopilotAgent is one Copilot Studio agent of the Power Platform inventory.
// Connectors is nil when the export has no connector data, and an empty list
// when it says the agent has none.
type CopilotAgent struct {
	Where
	EnvironmentID    string        `json:"environment_id"`
	Name             string        `json:"name"`
	DisplayName      string        `json:"display_name"`
	OwnerID          string        `json:"owner_id,omitempty"`
	CreatedBy        string        `json:"created_by,omitempty"`
	CreatedIn        string        `json:"created_in,omitempty"`
	EntraAppID       string        `json:"entra_app_id,omitempty"`
	EntraAgentID     string        `json:"entra_agent_id,omitempty"`
	BotID            string        `json:"bot_id,omitempty"`
	Authentication   string        `json:"authentication,omitempty"`
	SharedWithTenant Tristate      `json:"shared_with_tenant"`
	WebSearch        Tristate      `json:"web_search,omitempty"`
	Quarantined      Tristate      `json:"quarantined,omitempty"`
	Connectors       []ConnectorOp `json:"connectors"`
	ConnectorsTotal  *int          `json:"connectors_total,omitempty"`
}

// SlackScope is one scope of a Slack app and the kind of token it is for.
type SlackScope struct {
	Name      string `json:"name"`
	TokenType string `json:"token_type"` // bot, user or unknown
}

// SlackApp is one app of the installed or the approved list.
type SlackApp struct {
	Where
	AppID  string       `json:"app_id"`
	Name   string       `json:"name"`
	Scopes []SlackScope `json:"scopes"`
	State  string       `json:"state"` // installed or approved
	Date   string       `json:"date,omitempty"`
}

// PermissionLevel is one entry of a GitHub installation's permissions. The
// vendor keys them by name; they are kept as pairs so a secret hidden in a
// name is redacted like any other value. The member is not called key: the
// redaction pass reads a value under that name as a secret.
type PermissionLevel struct {
	Name  string `json:"name"`
	Level string `json:"level"`
}

// Installation is one GitHub App installation in the organisation.
type Installation struct {
	Where
	ID                  string            `json:"id"`
	AppID               string            `json:"app_id"`
	AppSlug             string            `json:"app_slug"`
	AccountLogin        string            `json:"account_login"`
	TargetType          string            `json:"target_type,omitempty"`
	RepositorySelection string            `json:"repository_selection"` // all, selected or unknown
	Permissions         []PermissionLevel `json:"permissions"`
	SuspendedAt         string            `json:"suspended_at,omitempty"`
	CreatedAt           string            `json:"created_at,omitempty"`
	UpdatedAt           string            `json:"updated_at,omitempty"`
}

// AuditInstall is an audit log event of an app installation.
type AuditInstall struct {
	Where
	Actor               string `json:"actor"`
	Integration         string `json:"integration,omitempty"`
	Name                string `json:"name,omitempty"`
	Action              string `json:"action"`
	CreatedAt           string `json:"created_at,omitempty"`
	RepositorySelection string `json:"repository_selection,omitempty"`
}

// OktaApp is one app integration.
type OktaApp struct {
	Where
	ID              string   `json:"id"`
	ORN             string   `json:"orn,omitempty"`
	Name            string   `json:"name,omitempty"`
	Label           string   `json:"label"`
	Status          string   `json:"status"`
	SignOnMode      string   `json:"sign_on_mode,omitempty"`
	ClientID        string   `json:"client_id,omitempty"`
	ApplicationType string   `json:"application_type,omitempty"`
	GrantTypes      []string `json:"grant_types,omitempty"`
	Created         string   `json:"created,omitempty"`
	Updated         string   `json:"updated,omitempty"`
}

// OktaGrant is one scope grant of an OAuth app. AppID holds the grant's
// clientId: the app's client ID, or its ID.
type OktaGrant struct {
	Where
	ID        string `json:"id,omitempty"`
	AppID     string `json:"app_id"`
	ScopeID   string `json:"scope_id"`
	Status    string `json:"status"`
	Source    string `json:"source,omitempty"`
	UserID    string `json:"user_id,omitempty"`
	CreatedBy string `json:"created_by,omitempty"`
	Created   string `json:"created,omitempty"`
}

// OktaOwner is one principal that owns a resource.
type OktaOwner struct {
	Where
	App           string `json:"app"` // the resource's ORN
	PrincipalID   string `json:"principal_id"`
	PrincipalType string `json:"principal_type"`
	Email         string `json:"email,omitempty"`
	Name          string `json:"name,omitempty"`
}

// OktaAIAgent is one AI agent registered in Okta.
type OktaAIAgent struct {
	Where
	ID            string `json:"id"`
	Name          string `json:"name"`
	Platform      string `json:"platform,omitempty"`
	Status        string `json:"status,omitempty"`
	Source        string `json:"source,omitempty"`
	ClientID      string `json:"client_id,omitempty"`
	AppInstanceID string `json:"app_instance_id,omitempty"`
}

// each calls fn with every row of every kind.
func (r *Rows) each(fn func(w Where, v any)) {
	each := func(n int, at func(i int) (Where, any)) {
		for i := 0; i < n; i++ {
			fn(at(i))
		}
	}
	each(len(r.Grants), func(i int) (Where, any) { return r.Grants[i].Where, r.Grants[i] })
	each(len(r.Apps), func(i int) (Where, any) { return r.Apps[i].Where, r.Apps[i] })
	each(len(r.AppRoleAssignments), func(i int) (Where, any) { return r.AppRoleAssignments[i].Where, r.AppRoleAssignments[i] })
	each(len(r.OwnerLinks), func(i int) (Where, any) { return r.OwnerLinks[i].Where, r.OwnerLinks[i] })
	each(len(r.AgentIdentities), func(i int) (Where, any) { return r.AgentIdentities[i].Where, r.AgentIdentities[i] })
	each(len(r.Users), func(i int) (Where, any) { return r.Users[i].Where, r.Users[i] })
	each(len(r.CopilotAgents), func(i int) (Where, any) { return r.CopilotAgents[i].Where, r.CopilotAgents[i] })
	each(len(r.GoogleApps), func(i int) (Where, any) { return r.GoogleApps[i].Where, r.GoogleApps[i] })
	each(len(r.Tokens), func(i int) (Where, any) { return r.Tokens[i].Where, r.Tokens[i] })
	each(len(r.SlackApps), func(i int) (Where, any) { return r.SlackApps[i].Where, r.SlackApps[i] })
	each(len(r.Installations), func(i int) (Where, any) { return r.Installations[i].Where, r.Installations[i] })
	each(len(r.AuditInstalls), func(i int) (Where, any) { return r.AuditInstalls[i].Where, r.AuditInstalls[i] })
	each(len(r.OktaApps), func(i int) (Where, any) { return r.OktaApps[i].Where, r.OktaApps[i] })
	each(len(r.OktaGrants), func(i int) (Where, any) { return r.OktaGrants[i].Where, r.OktaGrants[i] })
	each(len(r.OktaOwners), func(i int) (Where, any) { return r.OktaOwners[i].Where, r.OktaOwners[i] })
	each(len(r.OktaAIAgents), func(i int) (Where, any) { return r.OktaAIAgents[i].Where, r.OktaAIAgents[i] })
}
