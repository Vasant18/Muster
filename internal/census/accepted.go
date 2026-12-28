package census

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// Acceptance is one [[accept]] entry of accepted.toml as written. Whether it
// is valid is decided when a snapshot is taken, against its date and the
// tenant's accept_max_days.
type Acceptance struct {
	Entry   int // 1-based position in the file
	Rule    string
	Subject model.ID
	Match   *Match
	Reason  model.Text
	By      model.Text
	Created string // YYYY-MM-DD
	Expires string // YYYY-MM-DD
	// Severity is the highest the entry covers; see covers for "".
	Severity string
	// Findings are the findings the entry accepted; nil when it records none.
	Findings []model.ID
	Problem  string // set when the entry could not be read; the entry is never applied
}

// Match selects findings by exact, case-sensitive equality of every field
// that is set. Nothing is a pattern: "*" matches only "*".
type Match struct {
	Tool          *string
	AgentName     *string
	ServerPackage *string
	RuleText      *string
	Repo          *string
	Workflow      *string
}

// ErrAccepted is returned for an accepted.toml that cannot be read at all.
var ErrAccepted = errors.New("census: bad accepted.toml")

const maxMatchLen = 512

// ParseAccepted reads accepted.toml. A file that is not TOML or has the wrong
// schema is an error; a bad entry is kept with Problem set, so the report can
// say it was ignored.
func ParseAccepted(data []byte) ([]Acceptance, error) {
	root, err := readTOML(data, "accepted", ErrAccepted)
	if err != nil {
		return nil, err
	}
	for _, k := range root.Keys() {
		if k != "schema" && k != "accept" {
			return nil, fmt.Errorf("%w: unknown key %q", ErrAccepted, k)
		}
	}
	list := root.Get("accept")
	if list == nil {
		return nil, nil
	}
	if list.Kind != parse.List || root.Ambiguous("accept") {
		return nil, fmt.Errorf("%w: accept is not a list of tables", ErrAccepted)
	}
	out := make([]Acceptance, 0, len(list.Items))
	for i, n := range list.Items {
		a := readAcceptance(n)
		a.Entry = i + 1
		out = append(out, a)
	}
	return out, nil
}

func readAcceptance(n *parse.Node) Acceptance {
	var a Acceptance
	if n.Kind != parse.Map {
		a.Problem = "not a table"
		return a
	}
	seen := map[string]bool{}
	for _, e := range n.Entries {
		if seen[e.Key] {
			a.Problem = "key " + strconv.Quote(e.Key) + " is repeated"
			return a
		}
		seen[e.Key] = true
		if e.Key == "match" {
			m, problem := readMatch(e.Value)
			if problem != "" {
				a.Problem = problem
				return a
			}
			a.Match = m
			continue
		}
		if e.Key == "findings" {
			ids, problem := readFindings(e.Value)
			if problem != "" {
				a.Problem = problem
				return a
			}
			a.Findings = ids
			continue
		}
		switch e.Key {
		case "rule", "subject", "reason", "by", "created", "expires", "severity":
		default:
			a.Problem = "unknown key " + strconv.Quote(e.Key)
			return a
		}
		s, ok := e.Value.Str()
		if !ok || e.Value.Cut {
			a.Problem = strconv.Quote(e.Key) + " is not a string"
			return a
		}
		switch e.Key {
		case "rule":
			a.Rule = s
		case "subject":
			a.Subject = model.ID(s)
		case "reason":
			a.Reason = model.T(s)
		case "by":
			a.By = model.T(s)
		case "created":
			a.Created = s
		case "expires":
			a.Expires = s
		case "severity":
			if _, ok := model.ParseSeverity(s); !ok {
				a.Problem = "severity " + strconv.Quote(s) + " is not info, low, medium, high or critical"
				return a
			}
			a.Severity = s
		}
	}
	return a
}

func readFindings(n *parse.Node) ([]model.ID, string) {
	const problem = "findings is not a list of finding IDs"
	if n.Kind != parse.List || len(n.Items) == 0 {
		return nil, problem
	}
	var ids []model.ID
	for _, it := range n.Items {
		s, ok := it.Str()
		if id := model.ID(s); ok && !it.Cut && id.Valid() && id.Kind() == model.KindFinding {
			ids = append(ids, id)
			continue
		}
		return nil, problem
	}
	return ids, ""
}

func readMatch(n *parse.Node) (*Match, string) {
	if n.Kind != parse.Map || len(n.Entries) == 0 {
		return nil, "match is not a table with at least one key"
	}
	m := &Match{}
	for _, e := range n.Entries {
		s, ok := e.Value.Str()
		if !ok || e.Value.Cut || s == "" || len(s) > maxMatchLen {
			return nil, "match." + e.Key + " is not a short, non-empty string"
		}
		var dst **string
		switch e.Key {
		case "tool":
			dst = &m.Tool
		case "agent_name":
			dst = &m.AgentName
		case "server_package":
			dst = &m.ServerPackage
		case "rule_text":
			dst = &m.RuleText
		case "repo":
			dst = &m.Repo
		case "workflow":
			dst = &m.Workflow
		default:
			return nil, "unknown match key " + strconv.Quote(e.Key)
		}
		if *dst != nil {
			return nil, "match." + e.Key + " is repeated"
		}
		*dst = &s
	}
	return m, ""
}

// readTOML parses a tenant TOML file and checks its schema line. Problems
// with the file wrap bad; a newer schema wraps model.ErrNewerSchema.
func readTOML(data []byte, kind string, bad error) (*parse.Node, error) {
	res := parse.Parse(parse.TOML, data, parse.ConfigLimits(nil))
	if res.Refusal != nil {
		return nil, fmt.Errorf("%w: %s.toml could not be read: %s", bad, kind, res.Refusal.Reason)
	}
	root := res.Tree.Root
	if root == nil || root.Kind != parse.Map {
		return nil, fmt.Errorf("%w: %s.toml is not a table", bad, kind)
	}
	s, ok := root.Get("schema").Str()
	if !ok || root.Ambiguous("schema") {
		return nil, fmt.Errorf("%w: %s.toml has no schema line", bad, kind)
	}
	if _, err := model.CheckSchema(s, kind, 1); err != nil {
		return nil, err
	}
	return root, nil
}

const day = "2006-01-02"

// Check says why the entry would be ignored by a census of that date, or "".
func (a *Acceptance) Check(today time.Time, maxDays int) string { return a.validate(today, maxDays) }

// validate says why an acceptance cannot be applied on the snapshot's date,
// or "" when it can be. An acceptance must name a known rule, say who and
// why, and run for at most maxDays from a creation date that is not in the
// future: a future created date would otherwise stretch the window.
func (a *Acceptance) validate(today time.Time, maxDays int) string {
	if a.Problem != "" {
		return a.Problem
	}
	if !slices.ContainsFunc(analysis.Rules, func(r analysis.RuleInfo) bool { return r.ID == a.Rule }) {
		return "rule " + strconv.Quote(a.Rule) + " is not a rule this version checks"
	}
	if (a.Subject == "") == (a.Match == nil) {
		return "exactly one of subject or match must be set"
	}
	if a.Subject != "" && !a.Subject.Valid() {
		return "subject is not a record ID"
	}
	if n := utf8.RuneCountInString(a.Reason.Raw()); n < 3 || n > 1000 {
		return "reason is missing or too long"
	}
	if a.By.IsZero() || utf8.RuneCountInString(a.By.Raw()) > 200 {
		return "by is missing or too long"
	}
	if a.Expires == "" {
		return "expires is missing: every acceptance must expire"
	}
	created, err1 := time.Parse(day, a.Created)
	expires, err2 := time.Parse(day, a.Expires)
	if err1 != nil || err2 != nil {
		return "created and expires must be dates (YYYY-MM-DD)"
	}
	if created.After(today) {
		return "created is in the future"
	}
	if expires.Before(created) {
		return "expires is before created"
	}
	if expires.Sub(created) > time.Duration(maxDays)*24*time.Hour {
		return fmt.Sprintf("runs for more than accept_max_days (%d days)", maxDays)
	}
	return ""
}

// matches reports whether every set field of m equals the finding's value.
func (m *Match) matches(f *model.Finding, ix *recordIndex) bool {
	agent := ix.agentOf(f.Subject)
	eq := func(want *string, have string, ok bool) bool { return want == nil || ok && *want == have }
	var srvPkg, ruleText string
	srvOK, ruleOK := false, false
	switch r := ix.byID[f.Subject].(type) {
	case *model.McpServer:
		srvPkg, srvOK = r.Package.Raw(), true
	case *model.Permission:
		ruleText, ruleOK = r.Rule.Raw(), true
	}
	var tool, name string
	if agent != nil {
		tool, name = agent.Tool, agent.Name.Raw()
	}
	if !eq(m.Tool, tool, agent != nil) || !eq(m.AgentName, name, agent != nil) ||
		!eq(m.ServerPackage, srvPkg, srvOK) || !eq(m.RuleText, ruleText, ruleOK) {
		return false
	}
	if m.Repo != nil && !slices.ContainsFunc(ix.contextsOf(f.Subject), func(c *model.Context) bool {
		return c.Project.Raw() == *m.Repo
	}) {
		return false
	}
	if m.Workflow != nil && !slices.ContainsFunc(f.Evidence, func(e model.Evidence) bool {
		return e.Path.Raw() == *m.Workflow
	}) {
		return false
	}
	return true
}

// covers is the highest severity the entry accepts.
func (a *Acceptance) covers() model.Severity {
	if s, ok := model.ParseSeverity(a.Severity); ok {
		return s
	}
	return model.Critical
}

// outgrownBy says why the entry does not reach a finding of its rule and
// subject, or "".
func (a *Acceptance) outgrownBy(f model.Finding) string {
	switch {
	case f.Severity > a.covers():
		return "accepted up to " + a.covers().Name() + "; the finding is " + f.Severity.Name()
	case a.Findings != nil && !slices.Contains(a.Findings, f.ID):
		return "the finding differs from what was accepted"
	case a.Findings == nil && analysis.ContentChanges(f):
		return "the entry does not record which change it accepted; accept it again with muster accept"
	}
	return ""
}

// resolveAccepted turns the valid acceptances into analysis entries for the
// findings they cover, and returns notices for the rest. The first valid
// entry that covers a finding decides it: when that entry has expired the
// finding stays open and the report says so.
func resolveAccepted(entries []Acceptance, findings []model.Finding, ix *recordIndex, today time.Time, maxDays int) ([]analysis.Accepted, []Notice) {
	var notes []Notice
	valid := make([]*Acceptance, 0, len(entries))
	for i := range entries {
		a := &entries[i]
		if why := a.validate(today, maxDays); why != "" {
			notes = append(notes, Notice{Reason: NoticeAcceptInvalid, Entry: a.Entry, Rule: a.Rule,
				Message: "acceptance ignored: " + why})
			continue
		}
		valid = append(valid, a)
	}
	used := make([]bool, len(valid))
	var out []analysis.Accepted
	for i := range findings {
		f := &findings[i]
		var outgrown *Acceptance
		why := ""
		for k, a := range valid {
			if a.Rule != f.Rule || (a.Subject != "" && a.Subject != f.Subject) || (a.Match != nil && !a.Match.matches(f, ix)) {
				continue
			}
			used[k] = true
			if w := a.outgrownBy(*f); w != "" {
				outgrown, why = a, w
				continue
			}
			outgrown = nil
			expires, _ := time.Parse(day, a.Expires)
			if today.After(expires) {
				notes = append(notes, Notice{Reason: NoticeAcceptExpired, Entry: a.Entry, Rule: f.Rule, Subject: f.Subject,
					Finding: f.ID, Message: "acceptance expired " + a.Expires})
			} else {
				bound := a.covers()
				out = append(out, analysis.Accepted{Finding: f.ID, Rule: f.Rule, Subject: f.Subject,
					Reason: a.Reason, By: a.By, Expires: a.Expires, Severity: &bound})
			}
			break
		}
		if outgrown != nil {
			notes = append(notes, Notice{Reason: NoticeAcceptOutgrown, Entry: outgrown.Entry, Rule: f.Rule, Subject: f.Subject,
				Finding: f.ID, Message: why})
		}
	}
	for k, a := range valid {
		if !used[k] {
			notes = append(notes, Notice{Reason: NoticeAcceptStale, Entry: a.Entry, Rule: a.Rule, Subject: a.Subject,
				Message: "acceptance matched no finding"})
		}
	}
	return out, notes
}
