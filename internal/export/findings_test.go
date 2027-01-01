package export_test

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/export"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/report"
	"github.com/Vasant18/muster/internal/testkit/reportworld"
	"github.com/Vasant18/muster/internal/testkit/schemacheck"
)

type writer func(report.Snapshot, *report.Diff, *catalog.Catalog, export.Options) export.Result

var writers = map[string]writer{
	"siem-findings.jsonl": export.SIEMJSONL,
	"siem-findings.cef":   export.SIEMCEF,
	"tickets.csv":         export.TicketsCSV,
}

var allStates = export.Options{Accepted: true, Closed: true}

// payloads are what a planted file can carry that matters to these formats.
var payloads = []string{
	"\x1b]8;;http://evil.example.com\x07click\x1b]8;;\x07",
	"\x1b[2J\x1b[31mred",
	"\u202Egnp.exe",
	"a\u200bb\u2066c",
	"braille\u2800blank and note\U0001d159head",
	"line1\r\nline2\n# Injected heading\n",
	"head|er|pipes|a|b|c|d|e",
	"x=1 cs1=injected cs2Label=fake",
	`C:\temp\|x\=y\`,
	`"quoted", comma, 'single'`,
	"=HYPERLINK(\"http://evil.example.com\",\"x\")",
	"+cmd|' /C calc'!A0",
	"-2+3",
	"@SUM(1+1)",
	" =1+1",
	"\"=1+1",
	"'=1+1",
	"\t=1+1",
	"\r=1+1",
	"CEF:0|Evil|Evil|1|1|Evil|10|msg=y\nCEF:0|Evil|Evil|1|1|Evil|10|msg=z",
	`{"schema":"x","type":"limits"}` + "\n" + `{"type":"finding"}`,
	"x\x00y\xff\xfe",
	strings.Repeat("long ", 600),
}

func hostile(t testing.TB) (report.Snapshot, report.Diff) {
	t.Helper()
	s, d := reportworld.SmallOffice(reportworld.Hostile())
	s.Muster = "0.1|2=3\\\n\u202e" + payloads[1]
	return addPayloadFindings(s, payloads), d
}

// addPayloadFindings adds one agent per text, with the text as its name, tool,
// owner, and as the explanation, path and pointer of a finding about it.
func addPayloadFindings(s report.Snapshot, texts []string) report.Snapshot {
	const tenant = "acme"
	s.Records = slices.Clone(s.Records)
	s.Findings = slices.Clone(s.Findings)
	for i, p := range texts {
		host := model.HostID(tenant, model.HostLocator([]byte("k"), fmt.Sprintf("payload-%d", i), false))
		owner := model.OwnerID(tenant, fmt.Sprintf("owner-%d", i))
		id := model.AgentID(tenant, host, "tool", fmt.Sprintf("u%d", i), "user")
		if i%2 == 1 {
			id = model.ID(p) // a snapshot is read from disk: its IDs are hostile too
		}
		ev := []model.Evidence{{Source: model.SourceID(tenant, strings.Repeat("0", 64)), Path: model.T(p), Line: i + 1, Pointer: model.T(p)},
			{Path: model.T(p)}, {Path: model.T(p)}, {Path: model.T(p)}, {Path: model.T(p)}, {Path: model.T(p)}, {Path: model.T(p)}}
		common := func(k model.Kind, id model.ID) model.Common {
			return model.Common{ID: id, Kind: k, Tenant: tenant, Evidence: ev}
		}
		s.Records = append(s.Records,
			&model.Owner{Common: common(model.KindOwner, owner), Principal: model.T(p)},
			&model.Agent{Common: common(model.KindAgent, id), Name: model.T(p), Tool: p, Host: model.ID(p), Owner: owner})
		sev := model.Severity(i % 5)
		s.Findings = append(s.Findings, model.Finding{Common: common(model.KindFinding, model.FindingID(tenant, "MS-100", id, nil)),
			Rule: "MS-100", Subject: id, Severity: sev, Explanation: model.T(p), State: model.StateOpen, Opened: reportworld.TakenAt,
			Accepted: &model.Acceptance{Reason: model.T(p), By: model.T(p), Expires: p}})
	}
	return s
}

func TestGoldenFindingsExports(t *testing.T) {
	plain, diff := reportworld.SmallOffice(reportworld.Plain)
	hs, hd := hostile(t)
	hs.Findings[len(hs.Findings)-1].State = model.StateAccepted
	cases := map[string]func(string, writer) export.Result{
		"small-office":     func(_ string, w writer) export.Result { return w(plain, &diff, nil, export.Options{}) },
		"small-office-all": func(_ string, w writer) export.Result { return w(plain, &diff, nil, allStates) },
		"hostile":          func(_ string, w writer) export.Result { return w(hs, &hd, nil, allStates) },
	}
	for dir, run := range cases {
		for name, w := range writers {
			path := filepath.Join("testdata", "golden", dir, name)
			got := run(name, w).Data
			if *update {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				continue
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%s: %v (run with -update)", path, err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("%s differs from %s (run with -update and review the diff)", name, path)
			}
		}
	}
}

// invisible is an oracle for what must not survive in a value: it does not
// share code with safeout.
func invisible(r rune) bool {
	return r != ' ' && !unicode.IsPrint(r) || r == 0x2800 || r == 0x1d159 ||
		unicode.Is(unicode.Variation_Selector, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r)
}

func rawClean(t testing.TB, name string, data []byte) {
	t.Helper()
	for _, r := range string(data) {
		if r != '\n' && invisible(r) {
			t.Fatalf("%s: raw U+%04X in the output", name, r)
		}
	}
	if !bytes.HasSuffix(data, []byte("\n")) && len(data) > 0 {
		t.Fatalf("%s: no final newline", name)
	}
}

func leaves(v any, f func(string)) {
	switch v := v.(type) {
	case string:
		f(v)
	case []any:
		for _, x := range v {
			leaves(x, f)
		}
	case map[string]any:
		for _, x := range v {
			leaves(x, f)
		}
	}
}

func jsonLines(t testing.TB, data []byte) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatalf("a line is not JSON: %v: %q", err, line)
		}
		out = append(out, m)
	}
	return out
}

func TestJSONLNeutralisesHostileText(t *testing.T) {
	s, d := hostile(t)
	res := export.SIEMJSONL(s, &d, nil, allStates)
	rawClean(t, "jsonl", res.Data)
	lines := jsonLines(t, res.Data)
	if len(lines) != res.Written || res.Written != len(s.Findings)+len(d.FindingsClosed) {
		t.Fatalf("%d lines, %d written, %d findings", len(lines), res.Written, len(s.Findings))
	}
	for _, m := range lines {
		if m["schema"] != export.SIEMSchema || m["type"] != "finding" {
			t.Errorf("a line says %v %v", m["schema"], m["type"])
		}
		leaves(m, func(s string) {
			for _, r := range s {
				if invisible(r) {
					t.Fatalf("a decoded value holds U+%04X: %q", r, s)
				}
			}
		})
	}
}

// cefFields splits a CEF line: the eight header fields, undone, and the
// extension as keys and undone values. A key is a word followed by "=" after
// a space; an escaped "=" never starts one.
func cefFields(t testing.TB, line string) ([]string, map[string]string, []string) {
	t.Helper()
	var head []string
	var cur strings.Builder
	i := 0
	for ; i < len(line) && len(head) < 7; i++ {
		switch c := line[i]; {
		case c == '\\' && i+1 < len(line):
			i++
			cur.WriteByte(line[i])
		case c == '|':
			head = append(head, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	head = append(head, line[:0]) // placeholder for the extension
	rest := line[i:]
	ext := map[string]string{}
	var keys []string
	key := regexp.MustCompile(`(^| )([A-Za-z][A-Za-z0-9]*)=`)
	var starts [][]int
	for pos := 0; pos < len(rest); {
		loc := key.FindStringSubmatchIndex(rest[pos:])
		if loc == nil {
			break
		}
		abs := []int{loc[0] + pos, loc[1] + pos, loc[4] + pos, loc[5] + pos}
		if abs[0] > 0 && rest[abs[0]-1] == '\\' && !(abs[0] > 1 && rest[abs[0]-2] == '\\') {
			pos = abs[1]
			continue
		}
		starts = append(starts, abs)
		pos = abs[1]
	}
	for n, st := range starts {
		end := len(rest)
		if n+1 < len(starts) {
			end = starts[n+1][0]
		}
		var v strings.Builder
		raw := rest[st[1]:end]
		for j := 0; j < len(raw); j++ {
			if raw[j] == '\\' && j+1 < len(raw) {
				j++
			}
			v.WriteByte(raw[j])
		}
		k := rest[st[2]:st[3]]
		keys = append(keys, k)
		ext[k] = v.String()
	}
	return head, ext, keys
}

var cefKeys = []string{"rt", "start", "end", "externalId", "deviceExternalId", "suser", "msg", "cs1", "cs1Label", "cs2", "cs2Label",
	"cs3", "cs3Label", "cs4", "cs4Label", "cs5", "cs5Label", "cs6", "cs6Label", "cn1", "cn1Label", "cn2", "cn2Label", "cn3", "cn3Label"}

func TestCEFNeutralisesHostileText(t *testing.T) {
	s, d := hostile(t)
	res := export.SIEMCEF(s, &d, nil, allStates)
	rawClean(t, "cef", res.Data)
	lines := strings.Split(strings.TrimSuffix(string(res.Data), "\n"), "\n")
	if len(lines) != res.Written || res.Written != len(s.Findings)+len(d.FindingsClosed) {
		t.Fatalf("%d lines, %d written", len(lines), res.Written)
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "CEF:0|Muster|Muster|") {
			t.Fatalf("a line does not start as a Muster CEF event: %q", line)
		}
		head, ext, keys := cefFields(t, line)
		if len(head) != 8 {
			t.Fatalf("%d header fields in %q", len(head), line)
		}
		if !strings.HasPrefix(head[3], "0.1|2=3") || strings.ContainsAny(head[3], "\n\r") {
			t.Fatalf("the version field was not carried as text: %q", head[3])
		}
		seen := map[string]bool{}
		for _, k := range keys {
			if !slices.Contains(cefKeys, k) || seen[k] {
				t.Fatalf("key %q is unknown or repeated in %q", k, line)
			}
			seen[k] = true
		}
		for _, k := range []string{"externalId", "cs1", "cs2", "cs6"} {
			if !seen[k] {
				t.Fatalf("no %s in %q", k, line)
			}
		}
		for _, f := range append(head[:7:7], ext["msg"], ext["cs1"], ext["cs5"], ext["suser"]) {
			for _, r := range f {
				if invisible(r) {
					t.Fatalf("a decoded field holds U+%04X: %q", r, f)
				}
			}
		}
	}
}

func TestTicketsCSVNeutralisesHostileText(t *testing.T) {
	s, d := hostile(t)
	res := export.TicketsCSV(s, &d, nil, allStates)
	rawClean(t, "csv", res.Data)
	r := csv.NewReader(bytes.NewReader(res.Data))
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != res.Written+1 || res.Written != len(s.Findings)+len(d.FindingsClosed) {
		t.Fatalf("%d records, %d written", len(recs), res.Written)
	}
	if n := bytes.Count(res.Data, []byte("\n")); n != len(recs) {
		t.Fatalf("%d line breaks for %d records: a cell holds a line break", n, len(recs))
	}
	if !slices.Equal(recs[0], export.TicketColumns) {
		t.Fatalf("header %v", recs[0])
	}
	for _, rec := range recs[1:] {
		if len(rec) != len(export.TicketColumns) {
			t.Fatalf("%d cells in %q", len(rec), rec)
		}
		for _, cell := range rec {
			if cell != "" && !formulaSafe(cell) {
				t.Errorf("cell %q can run as a formula", cell)
			}
		}
	}
}

// formulaSafe reads a cell the way a spreadsheet might, after dropping spaces
// and quotes: it does not start with = + - @, a tab or CR, unless the whole
// cell starts with the text mark '.
func formulaSafe(cell string) bool {
	if cell[0] == '\'' {
		return true
	}
	t := strings.TrimLeft(cell, " \"")
	return t == "" || !strings.ContainsRune("=+-@\t\r", rune(t[0]))
}

func TestTicketCellsAreNeutralised(t *testing.T) {
	cases := map[string]string{
		"=1+1": "'=1+1", " =1+1": "' =1+1", "\"=1+1": "'\"=1+1", "'=1+1": "''=1+1", "\t=1+1": "'\\x09=1+1",
		"\r=1": "'\\x0d=1", "@A1": "'@A1", "-1": "'-1", "+1": "'+1", " \"'=1": "' \"'=1", "plain": "plain",
	}
	for in, want := range cases {
		s, d := reportworld.SmallOffice(reportworld.Plain)
		s = addPayloadFindings(s, []string{in})
		recs, err := csv.NewReader(bytes.NewReader(export.TicketsCSV(s, &d, nil, export.Options{}).Data)).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		for _, rec := range recs[1:] {
			if rec[8] == "MS-100" && rec[11] != want {
				t.Errorf("owner cell for %q is %q, want %q", in, rec[11], want)
			}
		}
	}
}

func ids(t testing.TB, data []byte) []string {
	t.Helper()
	var out []string
	for _, m := range jsonLines(t, data) {
		if m["type"] == "finding" {
			out = append(out, m["id"].(string))
		}
	}
	slices.Sort(out)
	return out
}

func TestFindingKeepsOneIDAcrossExports(t *testing.T) {
	a, _ := reportworld.SmallOffice(reportworld.Plain)
	// the next census: later, every volatile field changed
	b := a
	b.TakenAt = a.TakenAt.AddDate(0, 0, 7)
	b.Findings = slices.Clone(a.Findings)
	for i := range b.Findings {
		b.Findings[i].LastSeen = b.TakenAt
		b.Findings[i].Hash = "other"
		b.Findings[i].Points += 5
		b.Findings[i].Explanation = model.T("reworded")
		b.Findings[i].Evidence = slices.Clone(b.Findings[i].Evidence)
		for j := range b.Findings[i].Evidence {
			b.Findings[i].Evidence[j].Line += 40
		}
	}
	first := export.SIEMJSONL(a, nil, nil, allStates).Data
	second := export.SIEMJSONL(b, nil, nil, allStates).Data
	if !slices.Equal(ids(t, first), ids(t, second)) || len(ids(t, first)) < 6 {
		t.Fatalf("IDs differ between two censuses:\n%v\n%v", ids(t, first), ids(t, second))
	}
	keys := func(data []byte) []string {
		recs, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range recs[1:] {
			out = append(out, r[0])
		}
		slices.Sort(out)
		return out
	}
	if !slices.Equal(keys(export.TicketsCSV(a, nil, nil, allStates).Data), ids(t, first)) ||
		!slices.Equal(keys(export.TicketsCSV(b, nil, nil, allStates).Data), ids(t, first)) {
		t.Error("the ticket key is not the finding ID")
	}
	for _, line := range strings.Split(string(export.SIEMCEF(b, nil, nil, allStates).Data), "\n") {
		if line == "" {
			continue
		}
		_, ext, _ := cefFields(t, line)
		if !slices.Contains(ids(t, first), ext["externalId"]) {
			t.Errorf("CEF externalId %q is not a finding ID", ext["externalId"])
		}
	}
}

func TestSameFindingInAnotherTenantHasAnotherID(t *testing.T) {
	acme, _ := reportworld.SmallOfficeIn("acme", reportworld.Plain)
	other, _ := reportworld.SmallOfficeIn("other", reportworld.Plain)
	a := ids(t, export.SIEMJSONL(acme, nil, nil, allStates).Data)
	b := ids(t, export.SIEMJSONL(other, nil, nil, allStates).Data)
	if len(a) != len(b) || len(a) == 0 {
		t.Fatalf("%d and %d findings", len(a), len(b))
	}
	for _, id := range a {
		if slices.Contains(b, id) {
			t.Errorf("%s is in both tenants' exports", id)
		}
	}
	if model.FindingID("acme", "MS-001", "agt_000000000001", nil) == model.FindingID("other", "MS-001", "agt_000000000001", nil) {
		t.Error("the same locator gives one ID in two tenants")
	}
}

func TestSelection(t *testing.T) {
	s, d := reportworld.SmallOffice(reportworld.Plain)
	count := func(o export.Options) map[string]int {
		m := map[string]int{}
		for _, l := range jsonLines(t, export.SIEMJSONL(s, &d, nil, o).Data) {
			m[l["status"].(string)]++
		}
		return m
	}
	if got := count(export.Options{}); got["open"] != 5 || len(got) != 1 {
		t.Errorf("default: %v", got)
	}
	if got := count(export.Options{Accepted: true}); got["open"] != 5 || got["accepted"] != 1 || len(got) != 2 {
		t.Errorf("accepted: %v", got)
	}
	if got := count(export.Options{Closed: true}); got["open"] != 5 || got["closed"] != 1 || len(got) != 2 {
		t.Errorf("closed: %v", got)
	}
	if got := count(allStates); got["open"] != 5 || got["accepted"] != 1 || got["closed"] != 1 {
		t.Errorf("all: %v", got)
	}
	// without a previous census nothing can be closed
	if got := jsonLines(t, export.SIEMJSONL(s, nil, nil, allStates).Data); len(got) != 6 {
		t.Errorf("no diff: %d lines", len(got))
	}
	for _, l := range jsonLines(t, export.SIEMJSONL(s, &d, nil, allStates).Data) {
		if l["status"] == "closed" && (l["close_reason"] != "fixed" || l["closed"] == nil) {
			t.Errorf("closed line: %v", l)
		}
		if l["status"] != "closed" && l["close_reason"] != nil {
			t.Errorf("a close reason on %v", l["status"])
		}
	}
}

func TestAFindingThatWasNotCheckedIsNotWrittenAsClosed(t *testing.T) {
	s, d := reportworld.SmallOffice(reportworld.Plain)
	_, other := reportworld.SmallOfficeIn("beta", reportworld.Plain)
	held := d.FindingsClosed[0].Finding
	d.FindingsClosed = nil
	d.FindingsUnread = []model.Finding{held, other.FindingsClosed[0].Finding}
	for name, w := range writers {
		res := w(s, &d, nil, allStates)
		if res.Unread != 1 || res.Foreign != 1 || bytes.Contains(res.Data, []byte(held.ID)) {
			t.Errorf("%s: %d not checked, %d foreign", name, res.Unread, res.Foreign)
		}
		if notes := strings.Join(res.Notes(), "\n"); !strings.Contains(notes, "1 findings of the last census are not written, as open or as closed") {
			t.Errorf("%s: notes: %s", name, notes)
		}
	}
	d.Tenant = "beta"
	if res := export.SIEMJSONL(s, &d, nil, allStates); res.Unread != 0 || res.Foreign != 2 {
		t.Errorf("a diff of another tenant: %d not checked, %d foreign", res.Unread, res.Foreign)
	}
}

func TestAFindingIsListedOnce(t *testing.T) {
	s, d := reportworld.SmallOffice(reportworld.Plain)
	accepted := s.Findings[len(s.Findings)-1]
	d.FindingsClosed = append(d.FindingsClosed, report.Closed{Finding: accepted, Reason: "accepted"},
		report.Closed{Finding: s.Findings[0], Reason: "fixed"})
	for _, o := range []export.Options{allStates, {Closed: true}, {Accepted: true, Closed: true}} {
		seen := map[string]string{}
		for _, l := range jsonLines(t, export.SIEMJSONL(s, &d, nil, o).Data) {
			id := l["id"].(string)
			if prev, dup := seen[id]; dup {
				t.Errorf("%v: %s is listed as %s and as %v", o, id, prev, l["status"])
			}
			seen[id] = l["status"].(string)
		}
		if seen[string(s.Findings[0].ID)] != "open" {
			t.Errorf("%v: an open finding the diff calls closed is %q", o, seen[string(s.Findings[0].ID)])
		}
	}
	// accepted now, but not asked for: the diff still says it closed
	got := map[string]string{}
	for _, l := range jsonLines(t, export.SIEMJSONL(s, &d, nil, export.Options{Closed: true}).Data) {
		got[l["id"].(string)] = l["status"].(string) + "/" + fmt.Sprint(l["close_reason"])
	}
	if got[string(accepted.ID)] != "closed/accepted" {
		t.Errorf("accepted finding: %q", got[string(accepted.ID)])
	}
	d.FindingsClosed[0].Reason = "something odd\n"
	if !strings.Contains(string(export.SIEMJSONL(s, &d, nil, export.Options{Closed: true}).Data), `"close_reason":"unknown"`) {
		t.Error("an unknown close reason is not shown as unknown")
	}
}

func TestExportsHaveOneTenant(t *testing.T) {
	acme, diff := reportworld.SmallOffice(reportworld.Plain)
	beta, betaDiff := reportworld.SmallOfficeIn("beta", reportworld.Hostile())
	mixed := acme
	mixed.Findings = append(slices.Clone(acme.Findings), beta.Findings...)
	mixed.Records = append(slices.Clone(acme.Records), beta.Records...)
	mixedDiff := diff
	mixedDiff.FindingsClosed = append(slices.Clone(diff.FindingsClosed), betaDiff.FindingsClosed...)
	for name, w := range writers {
		clean := w(acme, &diff, nil, allStates)
		res := w(mixed, &mixedDiff, nil, allStates)
		if res.Foreign < len(beta.Findings)+len(betaDiff.FindingsClosed) {
			t.Errorf("%s: %d foreign counted", name, res.Foreign)
		}
		if !bytes.Equal(stripLimits(res.Data), clean.Data) {
			t.Errorf("%s: another tenant changed the file", name)
		}
		for _, f := range beta.Findings {
			if bytes.Contains(res.Data, []byte(f.ID)) || bytes.Contains(res.Data, []byte(f.Subject)) {
				t.Errorf("%s: a finding of another tenant is in the output", name)
			}
		}
		if len(res.Notes()) == 0 {
			t.Errorf("%s: no note about the foreign records", name)
		}
		switch name {
		case "siem-findings.jsonl":
			lines := jsonLines(t, res.Data)
			if l := lines[len(lines)-1]; l["type"] != "limits" || l["foreign"] != float64(res.Foreign) || l["left_out"] != 0.0 {
				t.Errorf("limits line: %v", l)
			}
		case "siem-findings.cef":
			lines := strings.Split(strings.TrimSuffix(string(res.Data), "\n"), "\n")
			if _, ext, _ := cefFields(t, lines[len(lines)-1]); !strings.Contains(lines[len(lines)-1], "|muster-limits|") || ext["cn2"] != fmt.Sprint(res.Foreign) {
				t.Errorf("limits event: %q", lines[len(lines)-1])
			}
		}
	}
	// a diff of another tenant is left out whole
	whole := export.SIEMJSONL(acme, &betaDiff, nil, allStates)
	if whole.Foreign != len(betaDiff.FindingsClosed) || bytes.Contains(whole.Data, []byte("closed")) && bytes.Contains(whole.Data, []byte(betaDiff.FindingsClosed[0].Finding.ID)) {
		t.Errorf("a diff of another tenant: foreign %d", whole.Foreign)
	}
	// no valid tenant: nothing is written
	noTenant := acme
	noTenant.Tenant = "Ac me"
	for name, w := range writers {
		if res := w(noTenant, nil, nil, allStates); res.Written != 0 || res.Malformed != len(acme.Findings) {
			t.Errorf("%s: a snapshot with no valid tenant wrote %d", name, res.Written)
		}
	}
}

// stripLimits drops the last line of a file when it says something was left out.
func stripLimits(data []byte) []byte {
	lines := bytes.SplitAfter(data, []byte("\n"))
	for len(lines) > 0 && len(lines[len(lines)-1]) == 0 {
		lines = lines[:len(lines)-1]
	}
	if n := len(lines); n > 0 && (bytes.Contains(lines[n-1], []byte(`"type":"limits"`)) || bytes.Contains(lines[n-1], []byte("|muster-limits|"))) {
		lines = lines[:n-1]
	}
	return bytes.Join(lines, nil)
}

func TestMalformedFindingsAreCountedNotHidden(t *testing.T) {
	s, _ := reportworld.SmallOffice(reportworld.Plain)
	good := len(s.Findings)
	s.Findings = slices.Clone(s.Findings)
	bad := func(f model.Finding) { s.Findings = append(s.Findings, f) }
	f := s.Findings[0]
	f.ID = "fnd_zzzz"
	bad(f)
	f = s.Findings[0]
	f.Rule = "MS-1\nx"
	f.ID = model.FindingID("acme", "MS-001", "agt_000000000002", nil)
	bad(f)
	f = s.Findings[0]
	f.ID = s.Findings[1].ID
	bad(f)
	f = s.Findings[0]
	f.ID = "agt_000000000001"
	bad(f)
	for name, w := range writers {
		res := w(s, nil, nil, export.Options{})
		if res.Malformed != 4 || res.Written != good-1 {
			t.Errorf("%s: malformed %d, written %d", name, res.Malformed, res.Written)
		}
	}
	// an unknown severity is the riskiest reading, never a hidden finding
	s, _ = reportworld.SmallOffice(reportworld.Plain)
	s.Findings = slices.Clone(s.Findings)
	s.Findings[4].Severity = 99
	var got map[string]any
	for _, l := range jsonLines(t, export.SIEMJSONL(s, nil, nil, export.Options{}).Data) {
		if l["id"] == string(s.Findings[4].ID) {
			got = l
		}
	}
	if got == nil || got["severity"] != "critical" || got["severity_score"] != 10.0 {
		t.Errorf("an out-of-range severity: %v", got)
	}
	// a state it does not know is open
	s.Findings[5].State = "weird"
	if res := export.SIEMJSONL(s, nil, nil, export.Options{}); res.Written != good {
		t.Errorf("a finding in an unknown state was left out: %d of %d", res.Written, good)
	}
}

func TestSeverityScales(t *testing.T) {
	s, _ := reportworld.SmallOffice(reportworld.Plain)
	s.Findings = slices.Clone(s.Findings)
	for i := range s.Findings {
		s.Findings[i].State = model.StateOpen
		s.Findings[i].Severity = model.Severity(i % 5)
	}
	want := map[string][3]any{"info": {0, "Lowest", "0"}, "low": {3, "Low", "3"}, "medium": {5, "Medium", "5"},
		"high": {8, "High", "8"}, "critical": {10, "Highest", "10"}}
	for _, l := range jsonLines(t, export.SIEMJSONL(s, nil, nil, export.Options{}).Data) {
		w := want[l["severity"].(string)]
		if l["severity_score"] != float64(w[0].(int)) {
			t.Errorf("%v scores %v", l["severity"], l["severity_score"])
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(string(export.SIEMCEF(s, nil, nil, export.Options{}).Data)), "\n") {
		head := strings.SplitN(line, "|", 8)
		if head[6] != fmt.Sprint(want[severityOf(t, line)][0]) {
			t.Errorf("CEF severity %q in %q", head[6], line)
		}
	}
	recs, _ := csv.NewReader(bytes.NewReader(export.TicketsCSV(s, nil, nil, export.Options{}).Data)).ReadAll()
	for _, r := range recs[1:] {
		if r[6] != want[r[5]][1] {
			t.Errorf("priority of %s is %s", r[5], r[6])
		}
	}
}

// severityOf finds the severity name of a CEF line from its finding ID.
func severityOf(t testing.TB, line string) string {
	t.Helper()
	s, _ := reportworld.SmallOffice(reportworld.Plain)
	_, ext, _ := cefFields(t, line)
	for i, f := range s.Findings {
		if string(f.ID) == ext["externalId"] {
			return model.Severity(i % 5).Name()
		}
	}
	t.Fatalf("no finding for %q", line)
	return ""
}

func manyFindings(n int) report.Snapshot {
	const tenant = "bulk"
	host := model.HostID(tenant, model.HostLocator([]byte("k"), "m", false))
	agent := model.AgentID(tenant, host, "claude-code", "u", "user")
	s := report.Snapshot{Tenant: tenant, TakenAt: reportworld.TakenAt, Muster: "0.1.0", CatalogVersion: "1"}
	s.Records = []model.Record{&model.Agent{Common: model.Common{ID: agent, Kind: model.KindAgent, Tenant: tenant}, Name: model.T("agent"), Tool: "claude-code", Host: host}}
	for i := range n {
		key := model.ID(fmt.Sprintf("cap_%012x", i))
		s.Findings = append(s.Findings, model.Finding{Common: model.Common{ID: model.FindingID(tenant, "MS-031", agent, []model.ID{key}),
			Kind: model.KindFinding, Tenant: tenant, Evidence: []model.Evidence{{Path: model.T("~/.claude/settings.json"), Line: i + 1}}},
			Rule: "MS-031", Subject: agent, Severity: model.Severity(i % 5), Explanation: model.T("allow rule Bash(*) matches every command"), State: model.StateOpen})
	}
	return s
}

func TestLimitsReportThemselves(t *testing.T) {
	s := manyFindings(100_000)
	for name, w := range writers {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		res := w(s, nil, nil, export.Options{Limit: 1000})
		runtime.ReadMemStats(&after)
		if res.Written != 1000 || res.LeftOut != 99_000 || res.Why != "limit" {
			t.Fatalf("%s: written %d, left out %d (%s)", name, res.Written, res.LeftOut, res.Why)
		}
		if grown := after.TotalAlloc - before.TotalAlloc; grown > 64<<20 {
			t.Errorf("%s: %d MiB allocated for 1000 rows of 100000 findings", name, grown>>20)
		}
		if !strings.Contains(strings.Join(res.Notes(), "\n"), "99000 findings were left out") {
			t.Errorf("%s: notes %v", name, res.Notes())
		}
		switch name {
		case "siem-findings.jsonl":
			lines := jsonLines(t, res.Data)
			l := lines[len(lines)-1]
			if l["type"] != "limits" || l["left_out"] != 99000.0 || l["written"] != 1000.0 || l["left_out_why"] != "limit" {
				t.Errorf("jsonl limits line: %v", l)
			}
		case "siem-findings.cef":
			lines := strings.Split(strings.TrimSuffix(string(res.Data), "\n"), "\n")
			_, ext, _ := cefFields(t, lines[len(lines)-1])
			if !strings.Contains(lines[len(lines)-1], "|muster-limits|") || ext["cn1"] != "99000" || ext["cn1Label"] != "left_out" {
				t.Errorf("cef limits event: %q", lines[len(lines)-1])
			}
		}
	}
	// the most severe findings stay when some are cut
	for _, l := range jsonLines(t, export.SIEMJSONL(s, nil, nil, export.Options{Limit: 10}).Data)[:10] {
		if l["severity"] != "critical" {
			t.Errorf("a %v finding kept while critical ones were cut", l["severity"])
		}
	}
}

func TestByteLimit(t *testing.T) {
	s := manyFindings(1000)
	for name, w := range writers {
		res := w(s, nil, nil, export.Options{MaxBytes: 20_000})
		if res.Why != "size" || res.Written == 0 || res.LeftOut != 1000-res.Written {
			t.Errorf("%s: %+v", name, res)
		}
		if name != "tickets.csv" && len(res.Data) > 21_000 {
			t.Errorf("%s: %d bytes written", name, len(res.Data))
		}
		if name == "tickets.csv" && len(res.Data) > 20_000 {
			t.Errorf("%s: %d bytes written", name, len(res.Data))
		}
	}
}

func TestAllFindingsOfALargeCensus(t *testing.T) {
	if testing.Short() {
		t.Skip("100000 findings in every format")
	}
	s := manyFindings(100_000)
	for name, w := range writers {
		res := w(s, nil, nil, export.Options{})
		if res.Written != 100_000 || res.LeftOut != 0 || len(res.Data) > export.DefaultMaxBytes {
			t.Errorf("%s: written %d, left out %d, %d MiB", name, res.Written, res.LeftOut, len(res.Data)>>20)
		}
	}
}

func TestEachValueHasItsOwnLimit(t *testing.T) {
	s, _ := reportworld.SmallOffice(reportworld.Plain)
	s = addPayloadFindings(s, []string{strings.Repeat("ab", 3000)})
	var got map[string]any
	for _, l := range jsonLines(t, export.SIEMJSONL(s, nil, nil, export.Options{}).Data) {
		if l["rule"] == "MS-100" {
			got = l
		}
	}
	cut := func(v any, n int) bool {
		s, _ := v.(string)
		return strings.HasSuffix(s, fmt.Sprintf(" [truncated, %d more characters]", n))
	}
	ev := got["evidence"].([]any)[0].(map[string]any)
	acc := got["accepted"].(map[string]any)
	for name, ok := range map[string]bool{
		"subject_name": cut(got["subject_name"], 5800), "tool": cut(got["tool"], 5800), "owner": cut(got["owner"], 5800),
		"explanation": cut(got["explanation"], 5000), "path": cut(ev["path"], 5700), "pointer": cut(ev["pointer"], 5800),
		"accepted.by": cut(acc["by"], 5800), "accepted.reason": cut(acc["reason"], 5700),
	} {
		if !ok {
			t.Errorf("%s is not cut at its limit", name)
		}
	}
	if got["evidence_total"] != 7.0 || len(got["evidence"].([]any)) != 5 {
		t.Errorf("evidence: %v of %v", len(got["evidence"].([]any)), got["evidence_total"])
	}
}

func TestLabelsAreTokens(t *testing.T) {
	cat := &catalog.Catalog{Standards: map[string]catalog.Labels{"MS-001": {OWASPAgentic: []string{"A B", "ok-1", "x,y", "a;b", "z\nw"}}}}
	s, _ := reportworld.SmallOffice(reportworld.Plain)
	for name, w := range writers {
		out := string(w(s, nil, cat, export.Options{}).Data)
		for _, bad := range []string{"A B", "x,y", "a;b", "z\nw"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s: label %q was written", name, bad)
			}
		}
		if !strings.Contains(out, "ok-1") {
			t.Errorf("%s: the good label is missing", name)
		}
	}
}

func TestLongValuesAreCutWithACount(t *testing.T) {
	s, _ := reportworld.SmallOffice(reportworld.Plain)
	s = addPayloadFindings(s, []string{strings.Repeat("ab", 3000)})
	for name, w := range writers {
		res := w(s, nil, nil, export.Options{})
		if res.Truncated != 1 || !strings.Contains(string(res.Data), "[truncated, 5000 more characters]") {
			t.Errorf("%s: truncated %d", name, res.Truncated)
		}
		if len(res.Data) > 40_000 {
			t.Errorf("%s: %d bytes for one long finding", name, len(res.Data))
		}
	}
	// evidence beyond five places is counted
	recs, _ := csv.NewReader(bytes.NewReader(export.TicketsCSV(s, nil, nil, export.Options{}).Data)).ReadAll()
	found := false
	for _, r := range recs[1:] {
		found = found || strings.Contains(r[4], "and 2 more")
	}
	if !found {
		t.Error("the evidence cut is not counted")
	}
}

func TestEveryRuleHasFixText(t *testing.T) {
	for _, r := range analysis.Rules {
		if fix, ok := catalog.FixText(r.ID); !ok || fix == "" {
			t.Errorf("%s has no fix text", r.ID)
		}
	}
	s, _ := reportworld.SmallOffice(reportworld.Plain)
	s.Findings = slices.Clone(s.Findings)
	s.Findings[0].Rule = "MS-999"
	if !strings.Contains(string(export.TicketsCSV(s, nil, nil, export.Options{}).Data), "No fix text is recorded for this rule. Run muster rules MS-999") {
		t.Error("a rule without fix text has no stand-in")
	}
}

func TestFixTextComesFromTheCatalogue(t *testing.T) {
	s, _ := reportworld.SmallOffice(reportworld.Hostile())
	fix, _ := catalog.FixText("MS-001")
	recs, _ := csv.NewReader(bytes.NewReader(export.TicketsCSV(s, nil, nil, export.Options{}).Data)).ReadAll()
	for _, r := range recs[1:] {
		if r[8] == "MS-001" && !strings.Contains(r[4], "Fix: "+fix) {
			t.Errorf("description of MS-001: %q", r[4])
		}
	}
}

func TestExportWritesNoSecretLooking(t *testing.T) {
	// ticket and SIEM files carry only what the report allows: no record
	// fields beyond names, paths and IDs.
	s, d := reportworld.SmallOffice(reportworld.Plain)
	s.Records = slices.Clone(s.Records)
	for _, r := range s.Records {
		if a, ok := r.(*model.Agent); ok {
			a.Modes = map[string]model.Text{"token": model.T("sk-live-ABCDEF123456")}
		}
	}
	for name, w := range writers {
		if bytes.Contains(w(s, &d, nil, allStates).Data, []byte("sk-live-ABCDEF123456")) {
			t.Errorf("%s: a mode value reached the export", name)
		}
	}
}

func TestJSONLMatchesItsSchema(t *testing.T) {
	raw, err := os.ReadFile("../../docs/architecture/formats/siem-finding.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	schema, err := schemacheck.Compile(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"small-office", "small-office-all", "hostile"} {
		data, err := os.ReadFile(filepath.Join("testdata", "golden", dir, "siem-findings.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")) {
			if err := schema.Validate(line); err != nil {
				t.Errorf("%s line %d: %v", dir, i+1, err)
			}
		}
	}
	limited := export.SIEMJSONL(manyFindings(30), nil, nil, export.Options{Limit: 10}).Data
	lines := bytes.Split(bytes.TrimSuffix(limited, []byte("\n")), []byte("\n"))
	if len(lines) != 11 || schema.Validate(lines[10]) != nil || schema.Validate([]byte(`{"schema":"muster.siem-finding/1.0","type":"finding"}`)) == nil {
		t.Error("the limits line, or a line with fields missing, is not judged by the schema")
	}
}

func TestFixedStateIsClosed(t *testing.T) {
	s, _ := reportworld.SmallOffice(reportworld.Plain)
	s.Findings = slices.Clone(s.Findings)
	s.Findings[0].State = model.StateFixed
	id := string(s.Findings[0].ID)
	if _, listed := statuses(t, export.SIEMJSONL(s, nil, nil, export.Options{Accepted: true}).Data)[id]; listed {
		t.Error("a fixed finding was listed without --include closed")
	}
	if got := statuses(t, export.SIEMJSONL(s, nil, nil, export.Options{Closed: true}).Data)[id]; got != "closed/fixed" {
		t.Errorf("a fixed finding is %q", got)
	}
}

func statuses(t testing.TB, data []byte) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, l := range jsonLines(t, data) {
		if l["type"] == "finding" {
			out[l["id"].(string)] = l["status"].(string)
			if r, ok := l["close_reason"].(string); ok {
				out[l["id"].(string)] += "/" + r
			}
		}
	}
	return out
}

var fuzzBase, _ = reportworld.SmallOffice(reportworld.Plain)

// fuzzSnapshot is the small office with s as every text a file can give.
func fuzzSnapshot(s string) (report.Snapshot, *report.Diff) {
	snap := addPayloadFindings(fuzzBase, []string{s})
	snap.Muster = s
	closed := snap.Findings[0]
	closed.ID = model.FindingID("acme", "MS-031", closed.Subject, []model.ID{"cap_000000000001"})
	return snap, &report.Diff{Tenant: "acme", FindingsClosed: []report.Closed{{Finding: closed, Reason: s}}}
}

func seedPayloads(f *testing.F) {
	for _, p := range payloads {
		f.Add(p)
	}
	f.Add("")
}

func FuzzSIEMJSONL(f *testing.F) {
	seedPayloads(f)
	f.Fuzz(func(t *testing.T, s string) {
		snap, d := fuzzSnapshot(s)
		res := export.SIEMJSONL(snap, d, nil, allStates)
		if !utf8.Valid(res.Data) {
			t.Fatal("the output is not UTF-8")
		}
		rawClean(t, "jsonl", res.Data)
		lines := jsonLines(t, res.Data)
		if len(lines) != res.Written || res.Written != len(snap.Findings)+1 {
			t.Fatalf("%d lines, %d written", len(lines), res.Written)
		}
		for _, m := range lines {
			leaves(m, func(v string) {
				for _, r := range v {
					if invisible(r) {
						t.Fatalf("U+%04X in a decoded value %q", r, v)
					}
				}
			})
		}
	})
}

func FuzzSIEMCEF(f *testing.F) {
	seedPayloads(f)
	f.Fuzz(func(t *testing.T, s string) {
		snap, d := fuzzSnapshot(s)
		res := export.SIEMCEF(snap, d, nil, allStates)
		if !utf8.Valid(res.Data) {
			t.Fatal("the output is not UTF-8")
		}
		rawClean(t, "cef", res.Data)
		lines := strings.Split(strings.TrimSuffix(string(res.Data), "\n"), "\n")
		if len(lines) != res.Written || res.Written != len(snap.Findings)+1 {
			t.Fatalf("%d lines, %d written", len(lines), res.Written)
		}
		for _, line := range lines {
			head, ext, keys := cefFields(t, line)
			if len(head) != 8 || !strings.HasPrefix(line, "CEF:0|Muster|Muster|") {
				t.Fatalf("header of %q", line)
			}
			seen := map[string]bool{}
			for _, k := range keys {
				if !slices.Contains(cefKeys, k) || seen[k] {
					t.Fatalf("key %q is unknown or repeated in %q", k, line)
				}
				seen[k] = true
			}
			for _, v := range ext {
				for _, r := range v {
					if invisible(r) {
						t.Fatalf("U+%04X in a decoded value %q", r, v)
					}
				}
			}
		}
	})
}

func FuzzTicketsCSV(f *testing.F) {
	seedPayloads(f)
	f.Fuzz(func(t *testing.T, s string) {
		snap, d := fuzzSnapshot(s)
		res := export.TicketsCSV(snap, d, nil, allStates)
		if !utf8.Valid(res.Data) {
			t.Fatal("the output is not UTF-8")
		}
		rawClean(t, "csv", res.Data)
		recs, err := csv.NewReader(bytes.NewReader(res.Data)).ReadAll()
		if err != nil || len(recs) != res.Written+1 || bytes.Count(res.Data, []byte("\n")) != len(recs) {
			t.Fatalf("%v: %d records, %d written", err, len(recs), res.Written)
		}
		for _, rec := range recs {
			if len(rec) != len(export.TicketColumns) {
				t.Fatalf("%d cells", len(rec))
			}
			for _, cell := range rec {
				if cell != "" && !formulaSafe(cell) {
					t.Fatalf("cell %q can run as a formula", cell)
				}
			}
		}
	})
}

func TestDiffOfAnotherTenantIsLeftOutWhole(t *testing.T) {
	s, d := reportworld.SmallOffice(reportworld.Plain)
	d.Tenant = "beta" // its findings say acme: the name of the diff decides
	res := export.SIEMJSONL(s, &d, nil, allStates)
	if res.Foreign != len(d.FindingsClosed) || len(statuses(t, res.Data)) != len(s.Findings) {
		t.Errorf("foreign %d, %d findings", res.Foreign, len(statuses(t, res.Data)))
	}
	for _, st := range statuses(t, res.Data) {
		if strings.HasPrefix(st, "closed") {
			t.Error("a closed finding came from a diff of another tenant")
		}
	}
	d.Tenant = ""
	if res := export.SIEMJSONL(s, &d, nil, allStates); res.Foreign != len(d.FindingsClosed) {
		t.Errorf("a diff with no tenant: foreign %d", res.Foreign)
	}
}

func TestSubjectOfAnotherTenantIsNotNamed(t *testing.T) {
	acme, _ := reportworld.SmallOffice(reportworld.Plain)
	beta, _ := reportworld.SmallOfficeIn("beta", reportworld.Hostile())
	var foreign *model.Agent
	for _, r := range beta.Records {
		if a, ok := r.(*model.Agent); ok {
			foreign = a
			break
		}
	}
	mixed := acme
	mixed.Records = append(slices.Clone(acme.Records), beta.Records...)
	f := acme.Findings[0]
	f.Subject = foreign.ID
	f.ID = model.FindingID("acme", "MS-001", foreign.ID, nil)
	mixed.Findings = append(slices.Clone(acme.Findings), f)
	for name, w := range writers {
		res := w(mixed, nil, nil, export.Options{})
		if res.Written != len(acme.Findings) || bytes.Contains(res.Data, []byte("HYPERLINK")) || bytes.Contains(res.Data, []byte("curl")) {
			t.Errorf("%s: the name of a record of another tenant is in the output", name)
		}
	}
}
