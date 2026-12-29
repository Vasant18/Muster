package report

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

type censusDoc struct {
	Schema   string                `json:"schema"`
	Tenant   string                `json:"tenant"`
	TakenAt  time.Time             `json:"taken_at"`
	Muster   string                `json:"muster,omitempty"`
	Versions versionsDoc           `json:"versions"`
	Inputs   []inputDoc            `json:"inputs"`
	Coverage coverageDoc           `json:"coverage"`
	Records  []model.Record        `json:"records"`
	Findings []model.Finding       `json:"findings"`
	Scores   []scoreDoc            `json:"scores"`
	Registry *registryDoc          `json:"registry,omitempty"`
	Stds     map[string][]model.ID `json:"standards"`
	Notices  []noticeDoc           `json:"notices,omitempty"`
	Limits   []string              `json:"limits"`
}

type noticeDoc struct {
	Reason  string     `json:"reason"`
	Scope   model.Text `json:"scope,omitzero"`
	Message model.Text `json:"message"`
}

type versionsDoc struct {
	Catalog    string            `json:"catalog,omitempty"`
	Collectors map[string]string `json:"collectors,omitempty"`
}

type inputDoc struct {
	Bundle      model.Text `json:"bundle"`
	SHA256      string     `json:"sha256"`
	Host        model.ID   `json:"host"`
	CollectedAt time.Time  `json:"collected_at"`
	Repo        model.Text `json:"repo,omitzero"`
	SaaS        model.Text `json:"saas,omitzero"`
	LowCode     model.Text `json:"lowcode,omitzero"`
	Network     model.Text `json:"network,omitzero"`
	Cloud       model.Text `json:"cloud,omitzero"`
}

type coverageDoc struct {
	HostsExpected   int          `json:"hosts_expected"`
	HostsCollected  int          `json:"hosts_collected"`
	FilesRead       int          `json:"files_read"`
	FilesSkipped    int          `json:"files_skipped"`
	FilesUnparsed   int          `json:"files_unparsed"`
	StaleHosts      []model.ID   `json:"stale_hosts"`
	ReposScanned    int          `json:"repos_scanned,omitzero"`
	StaleRepos      []model.Text `json:"stale_repos,omitempty"`
	SaaSAccounts    int          `json:"saas_accounts,omitzero"`
	StaleSaaS       []model.Text `json:"stale_saas,omitempty"`
	LowCodeAccounts int          `json:"lowcode_accounts,omitzero"`
	StaleLowCode    []model.Text `json:"stale_lowcode,omitempty"`
	NetworkSources  int          `json:"network_sources,omitzero"`
	StaleNetwork    []model.Text `json:"stale_network,omitempty"`
	CloudAccounts   int          `json:"cloud_accounts,omitzero"`
	StaleCloud      []model.Text `json:"stale_cloud,omitempty"`
}

type scoreDoc struct {
	Subject   model.ID      `json:"subject"`
	Score     int           `json:"score"`
	Parts     []partDoc     `json:"parts"`
	Modifiers []modifierDoc `json:"modifiers,omitempty"`
}

type partDoc struct {
	Rule    string   `json:"rule"`
	Points  float64  `json:"points"`
	Finding model.ID `json:"finding,omitempty"`
}

type modifierDoc struct {
	Name   string  `json:"name"`
	Factor float64 `json:"factor"`
}

type registryDoc struct {
	ComparedAt   time.Time    `json:"compared_at,omitzero"`
	SourceSHA256 string       `json:"source_sha256,omitempty"`
	Stale        []model.Text `json:"stale,omitempty"`
}

// CensusJSON is census.json (schema muster.census/1.0): the snapshot with
// standards labels, registry status and each finding's accepted state.
// Values are exact, not escaped: other tools read them as data. The file is
// pure ASCII (every other rune is written \uXXXX), so a terminal or editor
// shows no control, bidi or invisible character from evidence.
func CensusJSON(s Snapshot, cat *catalog.Catalog) ([]byte, error) {
	if n := s.Foreign(); n > 0 {
		return nil, fmt.Errorf("report: %d %s", n, foreignNotice)
	}
	v := newView(s, cat)
	doc := censusDoc{
		Schema: Schema, Tenant: s.Tenant, TakenAt: s.TakenAt.UTC(), Muster: s.Muster,
		Versions: versionsDoc{Catalog: s.CatalogVersion, Collectors: s.Collectors},
		Inputs:   []inputDoc{},
		Coverage: coverageDoc{HostsExpected: s.Coverage.HostsExpected, HostsCollected: s.Coverage.HostsCollected,
			FilesRead: s.Coverage.FilesRead, FilesSkipped: s.Coverage.FilesSkipped,
			FilesUnparsed: s.Coverage.FilesUnparsed, StaleHosts: slices.Sorted(slices.Values(s.Coverage.StaleHosts)),
			ReposScanned: s.Coverage.ReposScanned, StaleRepos: s.Coverage.StaleRepos,
			SaaSAccounts: s.Coverage.SaaSAccounts, StaleSaaS: s.Coverage.StaleSaaS,
			LowCodeAccounts: s.Coverage.LowCodeAccounts, StaleLowCode: s.Coverage.StaleLowCode,
			NetworkSources: s.Coverage.NetworkSources, StaleNetwork: s.Coverage.StaleNetwork,
			CloudAccounts: s.Coverage.CloudAccounts, StaleCloud: s.Coverage.StaleCloud},
		Records: sortedRecords(s.Records),
		Scores:  []scoreDoc{},
		Stds:    map[string][]model.ID{},
		Limits:  Limits,
	}
	if doc.Coverage.StaleHosts == nil {
		doc.Coverage.StaleHosts = []model.ID{}
	}
	for _, in := range s.Inputs {
		doc.Inputs = append(doc.Inputs, inputDoc{Bundle: in.Name, SHA256: in.SHA256, Host: in.Host, CollectedAt: in.CollectedAt.UTC(),
			Repo: in.Repo, SaaS: in.SaaS, LowCode: in.LowCode, Network: in.Network, Cloud: in.Cloud})
	}
	for _, n := range s.Notices {
		doc.Notices = append(doc.Notices, noticeDoc{Reason: n.Reason, Scope: n.Scope, Message: model.T(n.Message)})
	}

	slices.SortFunc(doc.Inputs, func(a, b inputDoc) int {
		return cmp.Or(cmp.Compare(a.Host, b.Host), cmp.Compare(a.SHA256, b.SHA256))
	})
	for _, f := range v.findings {
		if len(f.Labels) == 0 {
			f.Labels = v.cat.Labels(f.Rule).All()
		}
		f.Labels = slices.Clone(f.Labels)
		slices.Sort(f.Labels)
		doc.Findings = append(doc.Findings, f)
		if f.State != model.StateOpen {
			continue
		}
		for _, l := range f.Labels {
			doc.Stds[l] = append(doc.Stds[l], f.ID)
		}
	}
	if doc.Findings == nil {
		doc.Findings = []model.Finding{}
	}
	for l := range doc.Stds {
		slices.Sort(doc.Stds[l])
	}
	for _, a := range v.agents {
		sc, ok := v.scores[a.ID]
		if !ok {
			continue
		}
		sd := scoreDoc{Subject: a.ID, Score: sc.Value, Parts: []partDoc{}}
		for _, p := range sc.Parts {
			sd.Parts = append(sd.Parts, partDoc{Rule: p.Rule, Points: p.Points, Finding: p.Finding})
		}
		for _, m := range sc.Modifiers {
			sd.Modifiers = append(sd.Modifiers, modifierDoc{Name: m.Name, Factor: m.Factor})
		}
		doc.Scores = append(doc.Scores, sd)
	}
	if r := s.Registry; r != nil {
		doc.Registry = &registryDoc{ComparedAt: r.ComparedAt.UTC(), SourceSHA256: r.SourceSHA256, Stale: r.Stale}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return asciiJSON(buf.Bytes()), nil
}

// asciiJSON rewrites every non-ASCII rune of encoded JSON as \uXXXX (a
// surrogate pair above U+FFFF). Outside strings JSON has only ASCII, so this
// changes no value. encoding/json has already escaped controls and
// replaced invalid UTF-8 with U+FFFD.
func asciiJSON(b []byte) []byte {
	var o bytes.Buffer
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		switch {
		case r < utf8.RuneSelf:
			o.WriteByte(b[0])
		case r > 0xFFFF:
			r1, r2 := utf16.EncodeRune(r)
			o.WriteString(u4(r1) + u4(r2))
		default:
			o.WriteString(u4(r))
		}
		b = b[n:]
	}
	return o.Bytes()
}

func u4(r rune) string {
	h := strconv.FormatInt(int64(r), 16)
	for len(h) < 4 {
		h = "0" + h
	}
	return `\u` + h
}
