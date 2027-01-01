// Package census turns one run's bundles into a snapshot and compares
// snapshots. It does no file I/O: the store reads and writes the bytes.
package census

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/model"
)

// Snapshot format.
const (
	SchemaKind  = "snapshot"
	SchemaMajor = 1
	Schema      = "muster.snapshot/1.6"
)

// Snapshot is one census: every record, finding and score at one time.
type Snapshot struct {
	Schema   string          `json:"schema"`
	Tenant   string          `json:"tenant"`
	TakenAt  time.Time       `json:"taken_at"`
	Muster   string          `json:"muster"`
	Versions Versions        `json:"versions"`
	Inputs   []Input         `json:"inputs"`
	Coverage Coverage        `json:"coverage"`
	Records  []model.Record  `json:"-"`
	Findings []model.Finding `json:"findings"`
	Scores   []Score         `json:"scores"`
	Registry *RegistryState  `json:"registry,omitempty"`
	Notices  []Notice        `json:"notices,omitempty"`
}

// Versions are the versions of the data that made the snapshot.
type Versions struct {
	Catalog    string            `json:"catalog,omitempty"`
	AIDomains  string            `json:"ai_domains,omitempty"` // Added in 1.4.
	Collectors map[string]string `json:"collectors,omitempty"`
}

// Input is one bundle the snapshot holds records from: collected in this run,
// or carried forward from an earlier one. Records lists the IDs the bundle
// gave, so a later run can carry them forward without guessing which records
// belong to which host.
type Input struct {
	Bundle        string     `json:"bundle"`
	SHA256        string     `json:"sha256"`
	Host          model.ID   `json:"host"`
	Repo          string     `json:"repo,omitempty"`    // set for a repository; Host is then its scope
	SaaS          string     `json:"saas,omitempty"`    // vendor:account of a SaaS import; Host is then its scope. Added in 1.2.
	LowCode       string     `json:"lowcode,omitempty"` // platform:account of a low-code import; Host is then its scope. Added in 1.3.
	Network       string     `json:"network,omitempty"` // source of a network import; Host is then its scope. Added in 1.4.
	Cloud         *CloudRef  `json:"cloud,omitempty"`   // provider, account and locations of a cloud import; Host is then its scope. Added in 1.5.
	CollectedAt   time.Time  `json:"collected_at"`
	Carried       bool       `json:"carried,omitempty"`
	Stale         bool       `json:"stale,omitempty"`
	FilesRead     int        `json:"files_read,omitempty"`
	FilesSkipped  int        `json:"files_skipped,omitempty"`
	FilesUnparsed int        `json:"files_unparsed,omitempty"`
	Refused       int        `json:"refused,omitempty"` // records of the bundle that were not merged
	Records       []model.ID `json:"records,omitempty"`
	// Instructions are the instruction files the bundle held, by path: merged
	// records keep one path for all files of the same content. Added in 1.1.
	Instructions []analysis.InstructionFile `json:"instruction_files,omitempty"`
	Notes        []model.Note               `json:"notes,omitempty"`
	// ReadFiles are the files read by an input that left others unread. Added in 1.6.
	ReadFiles []model.Text `json:"read_files,omitempty"`
}

// Coverage says how much of the fleet the snapshot saw.
type Coverage struct {
	HostsExpected   *int       `json:"hosts_expected,omitempty"`
	HostsCollected  int        `json:"hosts_collected"`
	FilesRead       int        `json:"files_read"`
	FilesSkipped    int        `json:"files_skipped"`
	FilesUnparsed   int        `json:"files_unparsed"`
	StaleHosts      []model.ID `json:"stale_hosts"`
	ReposScanned    int        `json:"repos_scanned,omitzero"`
	StaleRepos      []string   `json:"stale_repos,omitempty"`
	SaaSAccounts    int        `json:"saas_accounts,omitzero"`
	StaleSaaS       []string   `json:"stale_saas,omitempty"`
	LowCodeAccounts int        `json:"lowcode_accounts,omitzero"`
	StaleLowCode    []string   `json:"stale_lowcode,omitempty"`
	NetworkSources  int        `json:"network_sources,omitzero"`
	StaleNetwork    []string   `json:"stale_network,omitempty"`
	CloudAccounts   int        `json:"cloud_accounts,omitzero"`
	StaleCloud      []string   `json:"stale_cloud,omitempty"`
}

// Line is the sentence every report opens with.
func (c Coverage) Line() string {
	if c.HostsExpected == nil {
		if c.HostsCollected == 1 {
			return "1 host collected; the expected number is not set"
		}
		return fmt.Sprintf("%d hosts collected; the expected number is not set", c.HostsCollected)
	}
	return fmt.Sprintf("%d of %d expected hosts collected", c.HostsCollected, *c.HostsExpected)
}

// Score is one agent's score with the parts that make it.
type Score struct {
	Subject   model.ID   `json:"subject"`
	Score     int        `json:"score"`
	Parts     []Part     `json:"parts"`
	Modifiers []Modifier `json:"modifiers,omitempty"`
}

// Part is one finding's points in a score.
type Part struct {
	Rule    string   `json:"rule"`
	Points  float64  `json:"points"`
	Finding model.ID `json:"finding,omitempty"`
	Note    string   `json:"note,omitempty"`
}

// Modifier is one multiplier applied to a score.
type Modifier struct {
	Name   string  `json:"name"`
	Factor float64 `json:"factor"`
}

// RegistryState is what the snapshot knows of the loaded registry.
// LastMatched carries, per registry name, the last time a census agent
// matched it, so staleness needs only the previous snapshot.
type RegistryState struct {
	Digest      string               `json:"digest"`
	LoadedAt    time.Time            `json:"loaded_at"`
	LastMatched map[string]time.Time `json:"last_matched,omitempty"`
}

// Notice is something the report must say that is not a finding: an
// acceptance that was refused, expired or matched nothing, a registry map
// entry that names nothing, or a registry that was not compared.
type Notice struct {
	Reason  string     `json:"reason"`
	Entry   int        `json:"entry,omitempty"` // 1-based position in the file
	Rule    string     `json:"rule,omitempty"`
	Subject model.ID   `json:"subject,omitempty"`
	Finding model.ID   `json:"finding,omitempty"`
	Name    model.Text `json:"name,omitzero"`
	Count   int        `json:"count,omitempty"`
	Message string     `json:"message"`
}

// Notice reasons.
const (
	NoticeAcceptInvalid    = "acceptance-invalid"
	NoticeAcceptExpired    = "acceptance-expired"
	NoticeAcceptStale      = "acceptance-stale"
	NoticeAcceptOutgrown   = "acceptance-outgrown"
	NoticeRegistryOff      = "registry-not-compared"
	NoticeMapMissing       = "registry-map-missing"
	NoticeMapDisabled      = "registry-map-disabled"
	NoticeMapInvalid       = "registry-map-invalid"
	NoticeRegistryInvalid  = "registry-entry-invalid"
	NoticeRecordRefused    = "bundle-record-refused"
	NoticeRecordConflict   = "bundle-record-conflict"
	NoticeRuleNotEvaluated = "saas-rule-not-evaluated"
	NoticeSaaSPartial      = "saas-import-partial"
	NoticeSaaSInfo         = "saas-info"

	NoticeLowCodeRuleNotEvaluated = "lowcode-rule-not-evaluated"
	NoticeLowCodePartial          = "lowcode-import-partial"
	NoticeLowCodeInfo             = "lowcode-info"
	NoticeCloudRuleNotEvaluated   = "cloud-rule-not-evaluated"
	NoticeCloudPartial            = "cloud-import-partial"
	NoticeCloudInfo               = "cloud-info"
	NoticeCloudLink               = "cloud-code-link"
)

type wire struct {
	Snapshot
	Records []json.RawMessage `json:"records"`
}

// Encode writes the snapshot as JSON.
func (s *Snapshot) Encode() ([]byte, error) {
	w := wire{Snapshot: *s, Records: make([]json.RawMessage, 0, len(s.Records))}
	for _, r := range s.Records {
		b, err := json.Marshal(r)
		if err != nil {
			return nil, err
		}
		w.Records = append(w.Records, b)
	}
	if w.Inputs == nil {
		w.Inputs = []Input{}
	}
	if w.Findings == nil {
		w.Findings = []model.Finding{}
	}
	if w.Scores == nil {
		w.Scores = []Score{}
	}
	if w.Coverage.StaleHosts == nil {
		w.Coverage.StaleHosts = []model.ID{}
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(w); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// ErrSnapshot is returned for a snapshot that cannot be read.
var ErrSnapshot = errors.New("census: bad snapshot")

// Decode reads a snapshot. A snapshot written by a newer major version is
// refused with an error wrapping model.ErrNewerSchema.
func Decode(b []byte) (*Snapshot, error) {
	var head struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(b, &head); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSnapshot, err)
	}
	if _, err := model.CheckSchema(head.Schema, SchemaKind, SchemaMajor); err != nil {
		return nil, err
	}
	var w wire
	if err := json.Unmarshal(b, &w); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSnapshot, err)
	}
	s := w.Snapshot
	if !model.ValidSlug(s.Tenant) {
		return nil, fmt.Errorf("%w: tenant", ErrSnapshot)
	}
	for i, raw := range w.Records {
		r, err := model.DecodeRecord(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: record %d: %v", ErrSnapshot, i, err)
		}
		if r.Rec().Tenant != s.Tenant {
			return nil, fmt.Errorf("%w: record %d belongs to another tenant", ErrSnapshot, i)
		}
		s.Records = append(s.Records, r)
	}
	for i, f := range s.Findings {
		if f.Tenant != s.Tenant {
			return nil, fmt.Errorf("%w: finding %d belongs to another tenant", ErrSnapshot, i)
		}
	}
	for i, in := range s.Inputs {
		if in.Host.Kind() != model.KindHost {
			return nil, fmt.Errorf("%w: input %d host", ErrSnapshot, i)
		}
	}
	return &s, nil
}

// index maps each record ID to its record.
func (s *Snapshot) index() map[model.ID]model.Record {
	m := make(map[model.ID]model.Record, len(s.Records))
	for _, r := range s.Records {
		m[r.RecordID()] = r
	}
	return m
}
