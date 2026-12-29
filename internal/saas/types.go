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
)

// Vendors the importer knows.
const (
	Microsoft = "microsoft"
	Google    = "google"
)

// VendorOf returns the vendor a kind belongs to.
func VendorOf(k Kind) (string, bool) {
	switch k {
	case EntraGrants, EntraServicePrincipals, EntraAppRoles, EntraOwners, EntraAgentIdentities, EntraSponsors, EntraUsers:
		return Microsoft, true
	case GoogleAppsConfigured, GoogleAppsAccessed, GoogleTokens, GoogleUsers:
		return Google, true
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
	GoogleApps         []GoogleApp         `json:"google_apps,omitempty"`
	Tokens             []Token             `json:"tokens,omitempty"`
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
	UserKey   string   `json:"user_key"`
	Scopes    []string `json:"scopes"`
	NativeApp Tristate `json:"native_app,omitempty"`
	Anonymous Tristate `json:"anonymous,omitempty"`
}
