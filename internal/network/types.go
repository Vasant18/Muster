// Package network reads the logs a network team exports (Zeek dns and conn
// logs, proxy CSV, the VEIL audit log) and turns them into aggregates and
// observation records. It reads streams it is given and never opens a file, a
// connection or a process. Every log is hostile input, and no original is
// kept: an import holds counts per client, AI service and day.
package network

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// Schema is the stored import format this build writes.
const Schema = "muster.network-import/1.0"

// Kind names one input file. The operator gives it; it is never guessed.
type Kind string

const (
	ZeekDNS   Kind = "zeek-dns"
	ZeekConn  Kind = "zeek-conn"
	ProxyCSV  Kind = "proxy-csv"
	VeilAudit Kind = "veil-audit"
)

// Kinds lists every kind.
var Kinds = []Kind{ZeekDNS, ZeekConn, ProxyCSV, VeilAudit}

func (k Kind) valid() bool {
	for _, x := range Kinds {
		if k == x {
			return true
		}
	}
	return false
}

// SourcePrefix is the part of --source that must fit the kind.
func (k Kind) SourcePrefix() string {
	switch k {
	case ZeekDNS, ZeekConn:
		return "zeek"
	case ProxyCSV:
		return "proxy"
	case VeilAudit:
		return "veil"
	}
	return ""
}

// ValidSource reports whether s is zeek:NAME, proxy:NAME or veil:PLANE.
func ValidSource(s string) bool {
	prefix, name, ok := strings.Cut(s, ":")
	if !ok || (prefix != "zeek" && prefix != "proxy" && prefix != "veil") || len(name) < 1 || len(name) > 64 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// Limits of one import (network.md, "Reading the files").
const (
	MaxFileBytes      = 512 << 20
	MaxExpandedBytes  = 2 << 30
	MaxExpansion      = 100
	ExpansionAfter    = 16 << 20
	MaxMembers        = 16
	MaxFiles          = 32
	MaxSetBytes       = 4 << 30
	MaxLines          = 50_000_000
	MaxLine           = 64 << 10
	MaxClients        = 100_000
	MaxUsageRows      = 4_000_000
	MaxGovernedRows   = 100_000
	MaxRemembered     = 1_000_000
	MaxAnswers        = 64
	MaxUnread         = 100
	MaxUnreadLen      = 200
	MaxStoredBytes    = 1 << 30
	MaxFirstLines     = 5
	MaxUAProducts     = 16
	MaxGovernedNames  = 16
	MaxFindingKinds   = 64
	EpochFloor        = "2015-01-01T00:00:00Z"
	FutureSlack       = 24 * time.Hour
	MinConnWindow     = 300
	MaxConnWindow     = 3600
	VeilDefaultLimit  = 1000
	VeilMaxLimit      = 100_000
	partialEdgeMargin = 10 * time.Minute
)

// File is one input file. Open is called once; the reader is read to the end
// or until the set is refused.
type File struct {
	Name string // as typed on the command line; only for messages
	Kind Kind
	Open func() (io.ReadCloser, error)
}

// Window is a period.
type Window struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// Overlaps reports whether two windows share an instant. Windows that touch
// (the second starts after the first ended) do not overlap.
func (w Window) Overlaps(o Window) bool { return !o.Start.After(w.End) && !w.Start.After(o.End) }

// Refusal codes: fixed words the operator can act on.
const (
	CodeUnlistedSource  = "unlisted-source"
	CodeNoScope         = "no-scope"
	CodeWrongTenant     = "wrong-tenant"
	CodeTooLarge        = "too-large"
	CodeMalformed       = "malformed"
	CodeEncoding        = "encoding"
	CodeNotAnExport     = "not-an-export"
	CodeWrongKind       = "wrong-kind"
	CodeMissingField    = "missing-field"
	CodeAmbiguousHeader = "ambiguous-header"
	CodeTimeZoneUnknown = "time-zone-unknown"
	CodeMostlyUnread    = "mostly-unreadable"
	CodeClockFault      = "clock-fault"
	CodeBadWindow       = "bad-window"
	CodeOverlap         = "overlap"
	CodePartial         = "partial"
	CodeUsage           = "usage"
)

// ErrRefused is wrapped by every refusal; the command maps it to exit 3.
var ErrRefused = errors.New("network: refused")

// RefusedError names the code and, when a file is to blame, the file. Reason
// never holds a byte of log content that the caller has not escaped.
type RefusedError struct {
	Code   string
	File   string
	Reason string
}

func (e *RefusedError) Error() string { return "network: refused (" + e.Code + "): " + e.Reason }

func (e *RefusedError) Unwrap() error { return ErrRefused }

func refuse(code, file, format string, a ...any) error {
	return &RefusedError{Code: code, File: file, Reason: fmt.Sprintf(format, a...)}
}

// Reasons a row is dropped.
const (
	DropBadJSON       = "bad-json"
	DropBadFieldCount = "bad-field-count"
	DropLineTooLong   = "line-too-long"
	DropBadEncoding   = "bad-encoding"
	DropBadTime       = "bad-time"
	DropFutureTime    = "future-time"
	DropBadAddress    = "bad-address"
	DropBadName       = "bad-name"
	DropOutOfScope    = "out-of-scope"
	DropNoClient      = "no-client"
	DropNoName        = "no-name"
)

var dropReasons = []string{DropBadJSON, DropBadFieldCount, DropLineTooLong, DropBadEncoding, DropBadTime, DropFutureTime,
	DropBadAddress, DropBadName, DropOutOfScope, DropNoClient, DropNoName}

// Partial reasons.
const (
	PartialUnterminatedTSV = "unterminated-tsv"
	PartialTruncatedGzip   = "truncated-gzip"
	PartialIncompleteLine  = "incomplete-last-line"
	PartialEndsBefore      = "ends-before-stated-window"
	PartialStartsAfter     = "starts-after-stated-window"
	PartialVeilLimit       = "veil-limit-reached"
	PartialVeilDropped     = "veil-lines-dropped"
)

// Evidence of usage.
const (
	ViaDNS   = "dns-lookup"
	ViaConn  = "connection"
	ViaProxy = "proxy-request"
)

// Client kinds.
const (
	ClientAddress = "address"
	ClientName    = "name"
	ClientPlane   = "plane"
	ClientInvalid = "invalid"
)

// Import is the stored form of one import set: muster.network-import/1.0.
type Import struct {
	Schema            string         `json:"schema"`
	Tenant            string         `json:"tenant"`
	Source            string         `json:"source"`
	Kinds             []Kind         `json:"kinds"`
	ImportedAt        time.Time      `json:"imported_at"`
	Window            *Window        `json:"window"`
	Covers            *Window        `json:"covers,omitempty"`
	Partial           bool           `json:"partial"`
	PartialReasons    []string       `json:"partial_reasons"`
	AIDomainsVersion  string         `json:"ai_domains_version,omitempty"`
	Files             []InputFile    `json:"files"`
	Counts            Counts         `json:"counts"`
	RulesNotEvaluated []NotEvaluated `json:"rules_not_evaluated"`
	Clients           []Client       `json:"clients"`
	Usage             []Usage        `json:"usage"`
	Governed          []Governed     `json:"governed"`
}

// InputFile is the manifest line of one input file.
type InputFile struct {
	Kind         Kind           `json:"kind"`
	SHA256       string         `json:"sha256"`
	Size         int64          `json:"size"`
	ExpandedSize int64          `json:"expanded_size"`
	Lines        int64          `json:"lines"`
	Rows         int64          `json:"rows"`
	Dropped      map[string]int `json:"dropped"`
	UnreadFields []string       `json:"unread_fields,omitempty"`
	ColumnsUsed  []string       `json:"columns_used,omitempty"`
	Partial      bool           `json:"partial,omitempty"`
}

// Counts are the totals of an import.
type Counts struct {
	RowsRead           int64          `json:"rows_read"`
	RowsAI             int64          `json:"rows_ai"`
	NamesNotInList     int64          `json:"names_not_in_list"`
	UnscopedNames      int64          `json:"unscoped_names,omitempty"`
	SharedRows         int64          `json:"shared_rows,omitempty"`
	BytesUnattributed  int64          `json:"bytes_unattributed,omitempty"`
	BytesUnknown       int64          `json:"bytes_unknown,omitempty"`
	AmbiguousLocalTime int64          `json:"ambiguous_local_times,omitempty"`
	Dropped            map[string]int `json:"dropped"`
}

// NotEvaluated is a rule these files cannot decide, and why.
type NotEvaluated struct {
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
}

// Users says how many distinct users a client had.
type Users struct {
	State string `json:"state"` // none, one or many
	User  string `json:"user,omitempty"`
}

// UAProduct is a user agent's product token and how often it appeared.
type UAProduct struct {
	Product string `json:"product"`
	Count   int    `json:"count"`
}

// Client is one source of traffic.
type Client struct {
	Key         string      `json:"key"`
	Kind        string      `json:"kind"`
	Label       string      `json:"label,omitempty"`
	Shared      bool        `json:"shared"`
	Users       Users       `json:"users"`
	UAProducts  []UAProduct `json:"ua_products,omitempty"`
	UATruncated bool        `json:"ua_truncated,omitempty"`
}

// Usage is one client's traffic to one AI service on one day by one kind of
// evidence.
type Usage struct {
	Client    int       `json:"client"`
	Entry     string    `json:"entry"`
	Category  string    `json:"category,omitempty"`
	Shared    bool      `json:"shared,omitempty"`
	Day       string    `json:"day"`
	Via       string    `json:"via"`
	Events    int64     `json:"events"`
	NXDomain  int64     `json:"nxdomain,omitempty"`
	Blocked   int64     `json:"blocked,omitempty"`
	BytesOut  int64     `json:"bytes_out,omitempty"`
	BytesIn   int64     `json:"bytes_in,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// FindingKind is a kind of finding VEIL reported and how many.
type FindingKind struct {
	Kind  string `json:"kind"`
	Count int64  `json:"count"`
}

// Governed is what a VEIL plane did for one agent on one day.
type Governed struct {
	Client       int           `json:"client"`
	Agent        string        `json:"agent,omitempty"`
	Day          string        `json:"day"`
	Calls        int64         `json:"calls"`
	Refused      int64         `json:"refused"`
	Redacted     int64         `json:"redacted"`
	MonitorOnly  int64         `json:"monitor_only"`
	Formats      []string      `json:"formats,omitempty"`
	Models       []string      `json:"models,omitempty"`
	Servers      []string      `json:"servers,omitempty"`
	FindingKinds []FindingKind `json:"finding_kinds,omitempty"`
}

// limits holds the limits as variables so that a test can lower them.
type limits struct {
	fileBytes, expanded, setBytes, lines, expansion, expansionAfter int64
	clients, usage, governed, remembered, files, members            int
}

var lim = limits{fileBytes: MaxFileBytes, expanded: MaxExpandedBytes, setBytes: MaxSetBytes, lines: MaxLines, expansion: MaxExpansion,
	expansionAfter: ExpansionAfter, clients: MaxClients, usage: MaxUsageRows, governed: MaxGovernedRows, remembered: MaxRemembered,
	files: MaxFiles, members: MaxMembers}
