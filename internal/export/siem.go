package export

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/report"
	"github.com/Vasant18/muster/internal/safeout"
)

// SIEMSchema is the schema of one line of siem-findings.jsonl.
const SIEMSchema = "muster.siem-finding/1.0"

type jsonEvidence struct {
	Path    string `json:"path"`
	Line    int    `json:"line,omitempty"`
	Pointer string `json:"pointer,omitempty"`
}

type jsonAccepted struct {
	By      string `json:"by,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Expires string `json:"expires,omitempty"`
}

type jsonFinding struct {
	Schema        string         `json:"schema"`
	Type          string         `json:"type"`
	Timestamp     string         `json:"timestamp"`
	Tenant        string         `json:"tenant"`
	ID            string         `json:"id"`
	Rule          string         `json:"rule"`
	RuleTitle     string         `json:"rule_title"`
	Severity      string         `json:"severity"`
	SeverityScore int            `json:"severity_score"`
	Status        string         `json:"status"`
	CloseReason   string         `json:"close_reason,omitempty"`
	Subject       string         `json:"subject"`
	SubjectKind   string         `json:"subject_kind"`
	SubjectName   string         `json:"subject_name,omitempty"`
	Agent         string         `json:"agent,omitempty"`
	Tool          string         `json:"tool,omitempty"`
	Host          string         `json:"host,omitempty"`
	Owner         string         `json:"owner,omitempty"`
	Explanation   string         `json:"explanation,omitempty"`
	Fix           string         `json:"fix"`
	Labels        []string       `json:"labels"`
	Evidence      []jsonEvidence `json:"evidence"`
	EvidenceTotal int            `json:"evidence_total"`
	Opened        string         `json:"opened,omitempty"`
	Closed        string         `json:"closed,omitempty"`
	LastSeen      string         `json:"last_seen,omitempty"`
	Accepted      *jsonAccepted  `json:"accepted,omitempty"`
	Muster        string         `json:"muster,omitempty"`
	Catalog       string         `json:"catalog,omitempty"`
}

type jsonLimits struct {
	Schema    string `json:"schema"`
	Type      string `json:"type"`
	Timestamp string `json:"timestamp"`
	Tenant    string `json:"tenant"`
	Written   int    `json:"written"`
	LeftOut   int    `json:"left_out"`
	Why       string `json:"left_out_why,omitempty"`
	Foreign   int    `json:"foreign,omitempty"`
	Malformed int    `json:"malformed,omitempty"`
}

// SIEMJSONL is siem-findings.jsonl: one JSON object per line, one line per
// finding, in the order open, accepted, closed, then by severity, rule and
// ID. Every value that comes from a file is clipped and then written in the
// terminal form of safeout.Term, so a reader that decodes the JSON still
// gets no control, bidi or invisible character and no line break. When
// something was left out a last line of type "limits" says how much.
func SIEMJSONL(s report.Snapshot, d *report.Diff, cat *catalog.Catalog, o Options) Result {
	st := collect(s, d, cat, o)
	esc := func(t model.Text) string { return safeout.Term(t) }
	return st.write(nil, func(it item) ([]byte, bool) {
		c := it.cells()
		j := jsonFinding{Schema: SIEMSchema, Type: "finding", Timestamp: stamp(st.takenAt), Tenant: st.tenant,
			ID: string(it.f.ID), Rule: it.f.Rule, RuleTitle: it.title, Severity: level(it.f.Severity).Name(),
			SeverityScore: cefSeverity[level(it.f.Severity)], Status: it.status, CloseReason: it.reason,
			Subject: esc(c.subjectID), SubjectKind: it.kind, SubjectName: esc(c.name), Agent: esc(text(string(it.agent))),
			Tool: esc(c.tool), Host: esc(text(string(it.host))), Owner: esc(c.owner), Explanation: esc(c.explanation),
			Fix: it.fix, Labels: append([]string{}, it.labels...), Evidence: []jsonEvidence{}, EvidenceTotal: it.evTotal,
			Opened: stamp(it.firstSeen()), LastSeen: stamp(it.f.LastSeen), Muster: esc(text(st.muster)), Catalog: esc(text(st.catalog))}
		if it.status == statusClosed {
			j.Closed = stamp(st.takenAt)
		}
		for i, e := range it.ev {
			j.Evidence = append(j.Evidence, jsonEvidence{Path: esc(c.evidence[i].path), Line: e.Line, Pointer: esc(c.evidence[i].pointer)})
		}
		if a := it.f.Accepted; a != nil {
			j.Accepted = &jsonAccepted{By: esc(c.acceptedBy), Reason: esc(c.acceptedWhy), Expires: esc(text(a.Expires))}
		}
		return jsonLine(j), c.cut > 0
	}, func(r Result) []byte {
		return jsonLine(jsonLimits{Schema: SIEMSchema, Type: "limits", Timestamp: stamp(st.takenAt), Tenant: st.tenant,
			Written: r.Written, LeftOut: r.LeftOut, Why: r.Why, Foreign: r.Foreign, Malformed: r.Malformed})
	})
}

func jsonLine(v any) []byte {
	var b bytes.Buffer
	if err := json.NewEncoder(&b).Encode(v); err != nil {
		return []byte(`{"schema":"` + SIEMSchema + `","type":"error"}` + "\n")
	}
	return b.Bytes()
}

// CEF fields of the header, in order, after the CEF:0 marker.
const (
	cefVendor  = "Muster"
	cefProduct = "Muster"
)

// kv is one extension key and its value; an empty value leaves the key out.
type kv struct{ key, val string }

func cefExtension(pairs []kv) string {
	var parts []string
	for _, p := range pairs {
		if p.val != "" {
			parts = append(parts, p.key+"="+p.val)
		}
	}
	return strings.Join(parts, " ")
}

func cefLine(version, sig, name string, severity int, pairs []kv) []byte {
	h := func(s string) string { return safeout.CEFHeader(model.T(s)) }
	return []byte("CEF:0|" + h(cefVendor) + "|" + h(cefProduct) + "|" + h(version) + "|" + h(sig) + "|" + h(name) + "|" +
		strconv.Itoa(severity) + "|" + cefExtension(pairs) + "\n")
}

func millis(t time.Time) string { return strconv.FormatInt(t.UnixMilli(), 10) }

// SIEMCEF is siem-findings.cef: one CEF:0 line per finding, same order and
// same selection as SIEMJSONL. The header carries the Muster version, the
// rule ID as signature, the rule title as name and the severity on the CEF
// 0 to 10 scale. In the header "\" and "|" are escaped, in extension values
// "\" and "=", and every control, bidi, zero-width or invisible character and
// every line break is written in the terminal form of safeout.Term first. When
// something was left out a last event with the signature muster-limits says
// how much.
func SIEMCEF(s report.Snapshot, d *report.Diff, cat *catalog.Catalog, o Options) Result {
	st := collect(s, d, cat, o)
	v := func(t model.Text) string { return safeout.CEFValue(t) }
	return st.write(nil, func(it item) ([]byte, bool) {
		c := it.cells()
		pairs := []kv{
			{"rt", millis(st.takenAt)},
			{"start", millis(it.firstSeen())},
			{"end", millis(st.takenAt)},
			{"externalId", string(it.f.ID)},
			{"deviceExternalId", v(text(string(it.host)))},
			{"suser", v(c.owner)},
			{"msg", v(c.explanation)},
			{"cs1", v(safeout.Join("", c.subject, text(" ("), c.subjectID, text(")")))}, {"cs1Label", "subject"},
			{"cs2", v(text(it.fix))}, {"cs2Label", "fix"},
			{"cs3", v(text(strings.Join(it.labels, ";")))}, {"cs3Label", "standards"},
			{"cs4", v(text(statusText(it)))}, {"cs4Label", "status"},
			{"cs5", v(c.evidenceList(it.evTotal))}, {"cs5Label", "evidence"},
			{"cs6", v(text(st.tenant))}, {"cs6Label", "tenant"},
		}
		if it.firstSeen().IsZero() {
			pairs[1].val = ""
		}
		if it.status != statusClosed {
			pairs[2].val = ""
		}
		return cefLine(st.muster, it.f.Rule, it.title, cefSeverity[level(it.f.Severity)], pairs), c.cut > 0
	}, func(r Result) []byte {
		return cefLine(st.muster, "muster-limits", "Muster export is incomplete", 3, []kv{
			{"rt", millis(st.takenAt)}, {"cs6", v(text(st.tenant))}, {"cs6Label", "tenant"},
			{"cn1", strconv.Itoa(r.LeftOut)}, {"cn1Label", "left_out"},
			{"cn2", strconv.Itoa(r.Foreign)}, {"cn2Label", "foreign"},
			{"cn3", strconv.Itoa(r.Malformed)}, {"cn3Label", "malformed"},
			{"msg", v(text(strings.Join(r.Notes(), "; ")))},
		})
	})
}

// statusText is "open", "accepted" or "closed: fixed".
func statusText(it item) string {
	if it.reason != "" {
		return it.status + ": " + it.reason
	}
	return it.status
}
