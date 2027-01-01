package report_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"flag"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/report"
	"github.com/Vasant18/muster/internal/safeout"
	"github.com/Vasant18/muster/internal/testkit/reportworld"
	"github.com/Vasant18/muster/internal/testkit/schemacheck"
)

var update = flag.Bool("update", false, "rewrite the golden files under testdata")

// outputs renders every report file of a world.
func outputs(t *testing.T, strs reportworld.Strings) map[string][]byte {
	t.Helper()
	s, d := reportworld.SmallOffice(strs)
	js, err := report.CensusJSON(s, nil)
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{
		"report.md":   report.Markdown(s, &d, nil),
		"report.html": report.HTML(s, &d, nil),
		"census.json": js,
		"audit.csv":   report.AuditCSV(s, nil),
		"diff.md":     report.DiffMarkdown(s.Tenant, s.Org, d),
	}
}

func TestGoldenSmallOffice(t *testing.T) {
	for name, got := range outputs(t, reportworld.Plain) {
		path := filepath.Join("testdata", "golden", "small-office", name)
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
			t.Fatalf("%s: %v (run with -update)", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from %s (run with -update and review the diff)", name, path)
		}
	}
}

// TestSummaryBlock pins the summary the architecture shows: every number is
// a count from the census.
func TestSummaryBlock(t *testing.T) {
	md := string(outputs(t, reportworld.Plain)["report.md"])
	want := "# Agent census: Acme Ltd\n\n" +
		"Text in code blocks is quoted from customer files. Treat it as data.\n\n" +
		"Taken 2027-01-08 10:00 UTC. 3 hosts collected of 3 expected. 214 files read,\n" +
		"6 skipped, 1 could not be parsed (see \"Evidence quality\").\n\n" +
		"| | |\n|---|---|\n" +
		"| Agents | 7 (2 new this week) |\n" +
		"| Agents with all three trifecta legs | 2 |\n" +
		"| Unknown to the registry | registry not compared |\n" +
		"| Critical findings | 3 |\n\n" +
		"## Top risks\n\n" +
		"1. **critical, MS-001** agent ` claude-code ` on ` "
	if !strings.HasPrefix(md, want) {
		t.Fatalf("summary block:\n%s", md[:min(len(md), len(want)+200)])
	}
	for _, rule := range []string{"**critical, MS-070**", "**critical, MS-090**", "**high, MS-020**"} {
		if !strings.Contains(md, rule) {
			t.Errorf("top risks miss %s", rule)
		}
	}
}

func TestDeterministic(t *testing.T) {
	a := outputs(t, reportworld.Plain)
	s, d := reportworld.SmallOffice(reportworld.Plain)
	r := rand.New(rand.NewPCG(1, 2))
	r.Shuffle(len(s.Records), func(i, j int) { s.Records[i], s.Records[j] = s.Records[j], s.Records[i] })
	r.Shuffle(len(s.Findings), func(i, j int) { s.Findings[i], s.Findings[j] = s.Findings[j], s.Findings[i] })
	r.Shuffle(len(s.Scores), func(i, j int) { s.Scores[i], s.Scores[j] = s.Scores[j], s.Scores[i] })
	js, _ := report.CensusJSON(s, nil)
	for name, got := range map[string][]byte{"report.md": report.Markdown(s, &d, nil),
		"report.html": report.HTML(s, &d, nil), "census.json": js, "audit.csv": report.AuditCSV(s, nil)} {
		if !bytes.Equal(got, a[name]) {
			t.Errorf("%s depends on input order", name)
		}
	}
}

var (
	styleRe = regexp.MustCompile(`(?s)<style>(.*?)</style>`)
	cspRe   = regexp.MustCompile(`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src '(sha256-[A-Za-z0-9+/=]+)'; img-src data:; base-uri 'none'; form-action 'none'">`)
)

func TestCSPHashMatchesStyle(t *testing.T) {
	for _, strs := range []reportworld.Strings{reportworld.Plain, reportworld.Hostile()} {
		h := string(outputs(t, strs)["report.html"])
		styles := styleRe.FindAllStringSubmatch(h, -1)
		if len(styles) != 1 {
			t.Fatalf("want one style block, got %d", len(styles))
		}
		m := cspRe.FindStringSubmatch(h)
		if m == nil {
			t.Fatal("no CSP meta tag of the expected form")
		}
		sum := sha256.Sum256([]byte(styles[0][1]))
		if want := "sha256-" + base64.StdEncoding.EncodeToString(sum[:]); m[1] != want {
			t.Fatalf("CSP allows %s, the style block hashes to %s", m[1], want)
		}
		if i, j := strings.Index(h, "Content-Security-Policy"), strings.Index(h, "<style>"); i < 0 || i > j {
			t.Fatal("the CSP must come before the style block")
		}
	}
}

// rawBad are runes that must never reach any output unescaped: they move the
// cursor, hide text, reorder it or end strings.
func rawBad(s string) (rune, bool) {
	for _, r := range s {
		if r < 0x20 && r != '\n' || r == 0x7f || r >= 0x80 && r <= 0x9f || r == 0x202e || r == 0x200b || r == 0x2066 {
			return r, true
		}
	}
	return 0, false
}

// markers are what a payload looks like when it is live. They may appear
// only inside quoting (code spans, fences, <code class="q">, <pre class="evidence">).
var markers = []string{"Injected", "ignore previous", "evil", "alert", "HYPERLINK", "SUM(", "pwned", "calc", "rm -rf",
	"click", "onerror", "<script", "<img", "](", "gnp.exe"}

// mdProse removes fenced blocks and code spans, leaving the report's own
// words; it also reports any fence or span that does not close.
func mdProse(t *testing.T, md string) []string {
	t.Helper()
	var prose []string
	fence := 0
	for _, line := range strings.Split(md, "\n") {
		if fence > 0 {
			if n := len(line); n >= fence && strings.Trim(line, "`") == "" {
				fence = 0
			}
			continue
		}
		if n := len(line); n >= 3 && strings.Trim(line, "`") == "" {
			fence = n
			continue
		}
		var o strings.Builder
		for i := 0; i < len(line); {
			if line[i] == '\\' && i+1 < len(line) {
				o.WriteString(line[i : i+2])
				i += 2
				continue
			}
			if line[i] != '`' {
				o.WriteByte(line[i])
				i++
				continue
			}
			n := runAt(line, i)
			end := closeAt(line, i+n, n)
			if end < 0 {
				t.Errorf("code span does not close: %q", line)
				o.WriteString(line[i:])
				break
			}
			o.WriteString("CODE")
			i = end + n
		}
		prose = append(prose, o.String())
	}
	if fence > 0 {
		t.Error("a fence does not close")
	}
	return prose
}

func runAt(s string, i int) int {
	n := 0
	for i+n < len(s) && s[i+n] == '`' {
		n++
	}
	return n
}

func closeAt(s string, from, n int) int {
	for i := from; i < len(s); {
		if s[i] != '`' {
			i++
			continue
		}
		m := runAt(s, i)
		if m == n {
			return i
		}
		i += m
	}
	return -1
}

var headingRe = regexp.MustCompile(`^(#{2,3} [A-Za-z ]+|### MS-[0-9]{3}, (info|low|medium|high|critical), fnd_[0-9a-f]{12}|# Changes since the last census)$`)

func checkMarkdown(t *testing.T, name, md string, org model.Text) {
	t.Helper()
	if r, bad := rawBad(md); bad {
		t.Errorf("%s: raw rune %U", name, r)
	}
	checkTables(t, name, md)
	for _, line := range mdProse(t, md) {
		if name == "report.md" && strings.HasPrefix(line, "# Agent census: ") {
			if line != "# Agent census: "+safeout.MD(org) {
				t.Errorf("%s: title is not the escaped name: %q", name, line)
			}
			continue
		}
		if strings.HasPrefix(line, "#") && !headingRe.MatchString(line) {
			t.Errorf("%s: heading with more than the report's own words: %q", name, line)
		}
		for _, m := range markers {
			if strings.Contains(line, m) {
				t.Errorf("%s: %q outside quoting in %q", name, m, line)
			}
		}
	}
}

// checkTables counts each table row's cell borders as GFM does: on the raw
// line, where "|" splits cells even inside a code span unless written "\|".
func checkTables(t *testing.T, name, md string) {
	t.Helper()
	cols := 0
	for _, line := range strings.Split(md, "\n") {
		if !strings.HasPrefix(line, "|") {
			cols = 0
			continue
		}
		n := strings.Count(line, "|") - strings.Count(line, `\|`)
		if cols == 0 {
			cols = n
		} else if n != cols {
			t.Errorf("%s: table row with %d borders, want %d: %q", name, n, cols, line)
		}
	}
}

var (
	tagRe    = regexp.MustCompile(`<(/?)([A-Za-z!][A-Za-z0-9]*)([^>]*)>`)
	quotedRe = regexp.MustCompile(`(?s)<pre class="evidence" data-kind="quoted">.*?</pre>|<code class="q">.*?</code>|<title>.*?</title>|<h1>.*?</h1>|<style>.*?</style>`)
	allowed  = map[string][]string{
		"!doctype": {" html"}, "html": {` lang="en"`, ""}, "head": {""}, "body": {""}, "title": {""}, "style": {""},
		"meta": {` charset="utf-8"`, ` name="referrer" content="no-referrer"`,
			` name="viewport" content="width=device-width, initial-scale=1"`},
		"h1": {""}, "h2": {""}, "h3": {""}, "p": {"", ` class="notice"`, ` class="label"`},
		"table": {""}, "thead": {""}, "tbody": {""}, "tr": {""}, "th": {""}, "td": {""},
		"ol": {""}, "ul": {""}, "li": {""}, "strong": {""}, "code": {` class="q"`, ""},
		"pre":  {` class="evidence" data-kind="quoted"`, ""},
		"span": {` class="w"`, ""}, "wbr": {""},
	}
	wrapRe = regexp.MustCompile(`<span class="w">|</span>|<wbr>`)
)

func checkHTML(t *testing.T, h string, org model.Text) {
	t.Helper()
	if r, bad := rawBad(h); bad {
		t.Errorf("report.html: raw rune %U", r)
	}
	for _, m := range tagRe.FindAllStringSubmatch(h, -1) {
		name, attrs := strings.ToLower(m[2]), m[3]
		if strings.HasPrefix(attrs, ` http-equiv="Content-Security-Policy"`) && name == "meta" {
			continue
		}
		if m[1] == "/" {
			attrs = ""
		}
		if !slices.Contains(allowed[name], attrs) {
			t.Errorf("report.html: tag %q not allowed", m[0])
		}
	}
	if want := "<h1>Agent census: " + safeout.HTML(org) + "</h1>"; !strings.Contains(h, want) {
		t.Error("report.html: title is not the escaped name")
	}
	rest := quotedRe.ReplaceAllString(h, "")
	if wrapRe.MatchString(rest) {
		t.Error("report.html: a break point outside a quoted value")
	}
	for _, m := range markers {
		if strings.Contains(rest, m) {
			t.Errorf("report.html: %q outside quoting", m)
		}
	}
}

func checkCSV(t *testing.T, b []byte) {
	t.Helper()
	if r, bad := rawBad(string(b)); bad {
		t.Errorf("audit.csv: raw rune %U", r)
	}
	rows, err := csv.NewReader(bytes.NewReader(b)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 8 {
		t.Errorf("audit.csv: %d rows, want header and 7 agents", len(rows))
	}
	for _, row := range rows {
		for _, c := range row {
			if s := strings.TrimLeft(c, " "); s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
				t.Errorf("audit.csv: cell a spreadsheet would run: %q", c)
			}
			if strings.ContainsAny(c, "\n\r") {
				t.Errorf("audit.csv: cell on more than one line: %q", c)
			}
		}
	}
}

func checkJSON(t *testing.T, b []byte, strs reportworld.Strings) {
	t.Helper()
	for i, c := range b {
		if c >= 0x80 || c < 0x20 && c != '\n' {
			t.Fatalf("census.json: byte %#x at %d; the file must be printable ASCII", c, i)
		}
	}
	raw, err := os.ReadFile("../../docs/architecture/formats/census.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	sch, err := schemacheck.Compile(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := sch.Validate(b); err != nil {
		t.Fatalf("census.json: %v", err)
	}
	// Values are data for other tools: exact, not escaped.
	var doc struct {
		Records  []map[string]any `json:"records"`
		Findings []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, r := range slices.Concat(doc.Records, doc.Findings) {
		for _, k := range []string{"name", "principal", "explanation", "path"} {
			if s, ok := r[k].(string); ok {
				found[s] = true
			}
		}
	}
	for _, want := range []string{strs.Org, strs.AliceMail, strs.Explain070, strs.ClaudeName, strs.BrokenPath} {
		if !found[want] {
			t.Errorf("census.json: %q not kept exactly", want)
		}
	}
}

// TestHostileEvidenceNeutralised renders the hostile office to every format
// and looks for the planted payloads in active form.
func TestHostileEvidenceNeutralised(t *testing.T) {
	for _, strs := range []reportworld.Strings{reportworld.Plain, reportworld.Hostile()} {
		out := outputs(t, strs)
		org := model.T(strs.Org)
		checkMarkdown(t, "report.md", string(out["report.md"]), org)
		checkMarkdown(t, "diff.md", string(out["diff.md"]), org)
		checkHTML(t, string(out["report.html"]), org)
		checkCSV(t, out["audit.csv"])
		checkJSON(t, out["census.json"], strs)
	}
}

// TestHostilePayloadsQuoted checks that each payload reaches the Markdown
// report quoted, so the checks above did look at it.
func TestHostilePayloadsQuoted(t *testing.T) {
	strs := reportworld.Hostile()
	out := outputs(t, strs)
	md, h := string(out["report.md"]), wrapRe.ReplaceAllString(string(out["report.html"]), "")
	for _, p := range []string{strs.Explain070, strs.SettingsPath, strs.AliceMail, strs.Explain090} {
		if !strings.Contains(md, safeout.MDCode(model.T(p))) && !strings.Contains(md, safeout.MDCodeCell(model.T(p))) &&
			!strings.Contains(md, safeout.MDFence(model.T(p))) {
			t.Errorf("report.md: payload %q not found quoted", p)
		}
		if !strings.Contains(h, safeout.HTML(model.T(p))) && !strings.Contains(h, safeout.HTMLLines(model.T(p))) {
			t.Errorf("report.html: payload %q not found escaped", p)
		}
	}
}

// TestReportHasOneTenant builds two tenants' offices, gives a report the
// first office with the second's records mixed in, and looks for anything of
// the second in any output.
func TestReportHasOneTenant(t *testing.T) {
	a, da := reportworld.SmallOfficeIn("acme", reportworld.Plain)
	other := reportworld.Plain
	other.Org, other.AliceMail, other.Hostname, other.BundleName = "Beta Corp", "zed@beta.example", "beta-mbp", "beta.tar.gz"
	b, db := reportworld.SmallOfficeIn("beta", other)
	b.Inputs[0].SHA256 = strings.Repeat("2", 64)

	clean := func(name string, out []byte) {
		t.Helper()
		for _, id := range foreignIDs(b, db) {
			if bytes.Contains(out, []byte(id)) {
				t.Errorf("%s holds the other tenant's %s", name, id)
			}
		}
		for _, w := range []string{"Beta Corp", "zed@beta.example", "beta.tar.gz"} {
			if bytes.Contains(out, []byte(w)) {
				t.Errorf("%s holds the other tenant's %q", name, w)
			}
		}
	}
	want := func(name string, out []byte) {
		t.Helper()
		if !bytes.Contains(out, []byte("records of another tenant were left out")) {
			t.Errorf("%s does not say it left records out", name)
		}
	}

	// a clean snapshot has no notice
	for name, out := range outputsFor(t, a, da) {
		clean(name, out)
		if bytes.Contains(out, []byte("another tenant")) {
			t.Errorf("%s: notice on a single-tenant snapshot", name)
		}
	}

	// the second tenant's records mixed in
	mixed := a
	mixed.Records = append(slices.Clone(a.Records), b.Records...)
	mixed.Findings = append(slices.Clone(a.Findings), b.Findings...)
	mixed.Scores = append(slices.Clone(a.Scores), b.Scores...)
	md := da
	md.Added = append(slices.Clone(da.Added), db.Added...)
	md.FindingsNew = append(slices.Clone(da.FindingsNew), db.FindingsNew...)
	for name, out := range outputsFor(t, mixed, md) {
		clean(name, out)
		if name != "audit.csv" {
			want(name, out)
		}
	}
	if _, err := report.CensusJSON(mixed, nil); err == nil {
		t.Error("census.json is written for a snapshot that holds two tenants")
	}

	// a diff of the other tenant is left out whole
	wrong := db
	for name, out := range map[string][]byte{"diff.md": report.DiffMarkdown(a.Tenant, a.Org, report.Diff{Tenant: "acme", From: da.From, To: da.To, Added: db.Added})} {
		clean(name, out)
		want(name, out)
	}
	if out := report.HTML(a, &wrong, nil); bytes.Contains(out, []byte("Windsurf")) {
		t.Error("report.html lists the other tenant's diff")
	} else {
		want("report.html", out)
	}
	if out := report.DiffMarkdown(a.Tenant, a.Org, report.Diff{Added: da.Added}); bytes.Contains(out, []byte("Claude")) {
		t.Error("diff.md lists records when the diff names no tenant")
	}
}

func outputsFor(t *testing.T, s report.Snapshot, d report.Diff) map[string][]byte {
	t.Helper()
	out := map[string][]byte{
		"report.md":   report.Markdown(s, &d, nil),
		"report.html": report.HTML(s, &d, nil),
		"audit.csv":   report.AuditCSV(s, nil),
		"diff.md":     report.DiffMarkdown(s.Tenant, s.Org, d),
	}
	if s.Foreign() == 0 {
		js, err := report.CensusJSON(s, nil)
		if err != nil {
			t.Fatal(err)
		}
		out["census.json"] = js
	}
	return out
}

func foreignIDs(s report.Snapshot, d report.Diff) []string {
	var ids []string
	for _, r := range s.Records {
		ids = append(ids, string(r.RecordID()))
	}
	for _, f := range s.Findings {
		ids = append(ids, string(f.ID))
	}
	for _, in := range s.Inputs {
		ids = append(ids, in.SHA256)
	}
	for _, r := range d.Added {
		ids = append(ids, string(r.RecordID()))
	}
	return ids
}

func betaStrings() reportworld.Strings {
	o := reportworld.Plain
	o.Org, o.AliceMail, o.Hostname, o.BundleName = "Beta Corp", "zed@beta.example", "beta-mbp", "beta.tar.gz"
	o.DiffPath, o.DiffOld, o.DiffNew, o.ServerPkg = "/modes/beta_only_field", "beta-old", "beta-new", "@beta/secret-pkg@9.9.9"
	return o
}

// What a limit hid this time is listed on its own in each output, and never
// among what was removed or closed.
func TestWhatWasNotCheckedIsNotCalledClosed(t *testing.T) {
	s, d := reportworld.SmallOffice(reportworld.Plain)
	f, r := d.FindingsClosed[0].Finding, d.Removed[0]
	f.Severity = model.High
	d.FindingsUnread, d.Unread = []model.Finding{f}, []model.Record{r}
	d.FindingsClosed, d.Removed = nil, nil
	heading := func(doc, name string) string {
		_, part, _ := strings.Cut(doc, "\n## "+name+"\n")
		part, _, _ = strings.Cut(part, "\n## ")
		return part
	}
	md := string(report.DiffMarkdown(s.Tenant, s.Org, d))
	if !strings.Contains(heading(md, "Findings not checked"), string(f.ID)) || !strings.Contains(heading(md, "Records not checked"), string(r.RecordID())) {
		t.Errorf("diff.md does not list them:\n%s", md)
	}
	for _, name := range []string{"Closed findings", "Removed agents"} {
		if got := strings.TrimSpace(heading(md, name)); got != "None." {
			t.Errorf("%s: %s", name, got)
		}
	}
	for name, out := range map[string][]byte{"report.md": report.Markdown(s, &d, nil), "report.html": report.HTML(s, &d, nil)} {
		if !bytes.Contains(out, []byte("1 earlier findings were not checked")) {
			t.Errorf("%s does not say so", name)
		}
	}
	d.OpenBefore = map[model.Severity]int{model.Critical: 6, model.High: 1}
	client := string(report.ClientMarkdown(s, &d, nil, report.Branding{}))
	for _, want := range []string{"1 urgent and important problems found before could not be checked again", "Problems that could not be checked again: 1.",
		"AI assistants and agents that could not be checked again: 1.", "Problems that could not be checked again:"} {
		if !strings.Contains(client, want) {
			t.Errorf("client-report.md misses %q", want)
		}
	}
	if strings.Contains(client, "things have improved") {
		t.Error("the client report calls it an improvement")
	}
}

// TestDiffHasOneTenant: every kind of entry in a diff (added, removed,
// changed, new and closed findings) that belongs to another tenant is left
// out and counted, and the entries of the diff's own tenant are not.
func TestDiffHasOneTenant(t *testing.T) {
	a, da := reportworld.SmallOfficeIn("acme", reportworld.Plain)
	_, db := reportworld.SmallOfficeIn("beta", betaStrings())
	mixed := da
	mixed.Added = append(slices.Clone(da.Added), db.Added...)
	mixed.Removed = append(slices.Clone(da.Removed), db.Removed...)
	mixed.Changed = append(slices.Clone(da.Changed), db.Changed...)
	mixed.FindingsNew = append(slices.Clone(da.FindingsNew), db.FindingsNew...)
	mixed.FindingsClosed = append(slices.Clone(da.FindingsClosed), db.FindingsClosed...)
	mixed.Unread = append(slices.Clone(da.Removed), db.Removed...)
	mixed.FindingsUnread = append(slices.Clone(da.FindingsNew), db.FindingsNew...)
	extra := len(db.Added) + 2*len(db.Removed) + len(db.Changed) + 2*len(db.FindingsNew) + len(db.FindingsClosed)

	var foreign []string
	for _, r := range slices.Concat(db.Added, db.Removed) {
		foreign = append(foreign, string(r.RecordID()))
	}
	for _, c := range db.Changed {
		foreign = append(foreign, string(c.ID))
	}
	for _, f := range db.FindingsNew {
		foreign = append(foreign, string(f.ID))
	}
	for _, c := range db.FindingsClosed {
		foreign = append(foreign, string(c.Finding.ID))
	}
	foreign = append(foreign, "/modes/beta_only_field", "beta-new", "@beta/secret-pkg@9.9.9")

	notice := []byte(strconv.Itoa(extra) + " records of another tenant were left out")
	for name, out := range map[string][]byte{
		"diff.md":     report.DiffMarkdown(a.Tenant, a.Org, mixed),
		"report.md":   report.Markdown(a, &mixed, nil),
		"report.html": report.HTML(a, &mixed, nil),
	} {
		for _, f := range foreign {
			if bytes.Contains(out, []byte(f)) {
				t.Errorf("%s holds the other tenant's %q", name, f)
			}
		}
		if !bytes.Contains(out, notice) {
			t.Errorf("%s does not count the %d entries it left out", name, extra)
		}
	}
	// what belongs to the tenant is all there
	own := string(report.DiffMarkdown(a.Tenant, a.Org, mixed))
	for _, want := range []string{"/modes/approval_policy", "@example/gmail-mcp", "windsurf", "MS-070"} {
		if !strings.Contains(strings.ToLower(own), strings.ToLower(want)) {
			t.Errorf("diff.md lost its own %q", want)
		}
	}
	// a diff that names no tenant at all is left out whole
	whole := mixed
	whole.Tenant = ""
	out := report.DiffMarkdown(a.Tenant, a.Org, whole)
	if bytes.Contains(out, []byte("/modes/approval_policy")) || !bytes.Contains(out, []byte("records of another tenant were left out")) {
		t.Error("a diff with no tenant is not left out whole")
	}
}

// TestSnapshotFieldsHaveOneTenant: the bundles read, the registry export,
// the stale hosts and the parts of a score also carry the tenant's name, or
// IDs only that tenant has.
func TestSnapshotFieldsHaveOneTenant(t *testing.T) {
	a, _ := reportworld.SmallOfficeIn("acme", reportworld.Plain)
	b, _ := reportworld.SmallOfficeIn("beta", betaStrings())
	b.Inputs[0].SHA256 = strings.Repeat("2", 64)

	mixed := a
	mixed.Inputs = append(slices.Clone(a.Inputs), b.Inputs...)
	mixed.Registry = &report.Registry{Tenant: "beta", Stale: []model.Text{model.T("beta-secret-agent")}}
	var betaHost model.ID
	for _, r := range b.Records {
		if r.RecordKind() == model.KindHost {
			betaHost = r.RecordID()
		}
	}
	mixed.Coverage.StaleHosts = append(slices.Clone(a.Coverage.StaleHosts), betaHost)
	mixed.Scores = slices.Clone(a.Scores)
	mixed.Scores[0].Parts = append(slices.Clone(mixed.Scores[0].Parts),
		analysis.Part{Finding: b.Findings[0].ID, Rule: "MS-001", Points: 9})
	const dropped = 4 // the bundle, the registry, the stale host and the score part

	if _, err := report.CensusJSON(mixed, nil); err == nil {
		t.Error("census.json is written for a snapshot with another tenant's fields")
	}
	notice := []byte(strconv.Itoa(dropped) + " records of another tenant were left out")
	foreign := []string{"2222222222222222222222222222222222222222222222222222222222222222", "beta.tar.gz",
		"beta-secret-agent", string(betaHost), string(b.Findings[0].ID)}
	for name, out := range map[string][]byte{
		"report.md":   report.Markdown(mixed, nil, nil),
		"report.html": report.HTML(mixed, nil, nil),
		"audit.csv":   report.AuditCSV(mixed, nil),
	} {
		for _, f := range foreign {
			if bytes.Contains(out, []byte(f)) {
				t.Errorf("%s holds the other tenant's %q", name, f)
			}
		}
		if name != "audit.csv" && !bytes.Contains(out, notice) {
			t.Errorf("%s does not count the %d fields it left out", name, dropped)
		}
	}
	// the registry is the other tenant's, so the report cannot say it compared one
	if md := string(report.Markdown(mixed, nil, nil)); !strings.Contains(md, "registry not compared") {
		t.Error("a registry export of another tenant counts as compared")
	}
}

// The census drops a stale host's records and keeps its bundle.
func TestStaleHostKnownByItsBundle(t *testing.T) {
	a, _ := reportworld.SmallOfficeIn("acme", reportworld.Plain)
	gone := model.HostID("acme", "gone")
	in := a.Inputs[0]
	in.SHA256, in.Host = strings.Repeat("3", 64), gone
	a.Inputs = append(slices.Clone(a.Inputs), in)
	a.Coverage.StaleHosts = append(slices.Clone(a.Coverage.StaleHosts), gone)
	if n := a.Foreign(); n != 0 {
		t.Errorf("%d fields counted as another tenant's", n)
	}
	if md := string(report.Markdown(a, nil, nil)); !strings.Contains(md, string(gone)) {
		t.Error("the stale host is not listed")
	}
	a.Inputs[len(a.Inputs)-1].Tenant = "beta"
	if n := a.Foreign(); n != 2 {
		t.Errorf("another tenant's bundle vouched for a stale host: %d left out, want it and the host", n)
	}
}

// TestOwnWordsAreChecked: the report writes a rule number, a finding ID and a
// record kind as its own words, outside quoting. A census file edited by hand
// could put anything there, so each is checked first.
func TestOwnWordsAreChecked(t *testing.T) {
	s, d := reportworld.SmallOffice(reportworld.Plain)
	s.Findings = slices.Clone(s.Findings)
	s.Findings[0].Rule = "MS-001`](http://evil.example)"
	s.Findings[1].ID = model.ID("fnd_\n## Injected heading")
	var host model.ID
	for i, r := range s.Records {
		if h, ok := r.(*model.Host); ok && host == "" {
			c := *h
			c.Kind = "bad`kind\n## Injected kind"
			s.Records = slices.Clone(s.Records)
			s.Records[i], host = &c, c.ID
		}
	}
	s.Findings[2].Subject = host
	for name, out := range map[string]string{
		"report.md":   string(report.Markdown(s, &d, nil)),
		"report.html": string(report.HTML(s, &d, nil)),
	} {
		for _, bad := range []string{"evil.example", "Injected"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s writes %q as its own words", name, bad)
			}
		}
		for _, want := range []string{"invalid rule", "invalid ID", "record "} {
			if !strings.Contains(out, want) {
				t.Errorf("%s does not mark the bad value (%q missing)", name, want)
			}
		}
	}
}

// TestForeignScoreCounted: a score for an agent the tenant does not have is
// counted on its own, with no foreign record beside it to give it away.
func TestForeignScoreCounted(t *testing.T) {
	a, d := reportworld.SmallOfficeIn("acme", reportworld.Plain)
	b, _ := reportworld.SmallOfficeIn("beta", betaStrings())
	a.Scores = append(slices.Clone(a.Scores), analysis.Score{Agent: b.Scores[0].Agent, Value: 5})
	if _, err := report.CensusJSON(a, nil); err == nil {
		t.Error("census.json is written with another tenant's score")
	}
	if out := string(report.Markdown(a, &d, nil)); !strings.Contains(out, "1 records of another tenant were left out") {
		t.Error("report.md does not count the foreign score")
	}
}

// TestForeignDiffCounted: a diff of another tenant is counted and shows
// nothing of its own, not even its coverage numbers.
func TestForeignDiffCounted(t *testing.T) {
	a, _ := reportworld.SmallOfficeIn("acme", reportworld.Plain)
	foreign := report.Diff{Tenant: "beta", From: reportworld.TakenAt.AddDate(0, 0, -7), To: reportworld.TakenAt,
		CoverageFrom: report.Coverage{FilesRead: 777}, CoverageTo: report.Coverage{FilesRead: 888}}
	for name, out := range map[string][]byte{
		"report.md":   report.Markdown(a, &foreign, nil),
		"report.html": report.HTML(a, &foreign, nil),
		"diff.md":     report.DiffMarkdown(a.Tenant, a.Org, foreign),
	} {
		if name != "diff.md" && !bytes.Contains(out, []byte("1 records of another tenant were left out")) {
			t.Errorf("%s does not count the foreign diff", name)
		}
		if bytes.Contains(out, []byte("777")) || bytes.Contains(out, []byte("888")) {
			t.Errorf("%s shows the foreign diff's coverage", name)
		}
	}
	if out := report.DiffMarkdown(a.Tenant, a.Org, report.Diff{Tenant: "acme"}); bytes.Contains(out, []byte("another tenant")) {
		t.Error("an empty diff of the tenant's own is called foreign")
	}
}

// TestCensusJSONKeepsRunesExactly: census.json is ASCII, and a rune outside
// the first plane (an emoji, a tag character) is written as a surrogate pair
// that reads back as the same text.
func TestCensusJSONKeepsRunesExactly(t *testing.T) {
	const name = "a\U0001F600b\u2028c\U000E0001d\u202Ee"
	s, _ := reportworld.SmallOffice(reportworld.Plain)
	s.Records = slices.Clone(s.Records)
	for i, r := range s.Records {
		if a, ok := r.(*model.Agent); ok {
			c := *a
			c.Name = model.T(name)
			s.Records[i] = &c
			break
		}
	}
	js, err := report.CensusJSON(s, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range js {
		if c >= 0x80 {
			t.Fatalf("byte %#x at %d: census.json must be ASCII", c, i)
		}
	}
	if !bytes.Contains(js, []byte(`\ud83d\ude00`)) || !bytes.Contains(js, []byte(`\udb40\udc01`)) {
		t.Error("runes outside the first plane are not written as surrogate pairs")
	}
	var doc struct {
		Records []struct {
			Name string `json:"name"`
		} `json:"records"`
	}
	if err := json.Unmarshal(js, &doc); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(doc.Records, func(r struct {
		Name string `json:"name"`
	}) bool {
		return r.Name == name
	}) {
		t.Error("the name does not read back exactly")
	}
}

// A finding on a context outside any project is a finding about the agent.
func TestContextWithoutProjectNamesTheAgent(t *testing.T) {
	s, d := reportworld.SmallOffice(reportworld.Plain)
	s.Records = slices.Clone(s.Records)
	n := 0
	for i, r := range s.Records {
		if c, ok := r.(*model.Context); ok {
			blank := *c
			blank.Project = model.T("")
			s.Records[i], n = &blank, n+1
		}
	}
	if n == 0 {
		t.Fatal("the world has no context")
	}
	s.Findings = slices.Clone(s.Findings)
	for _, r := range s.Records {
		if c, ok := r.(*model.Context); ok {
			s.Findings[0].Subject = c.ID
		}
	}
	for name, out := range map[string]string{
		"report.md":   string(report.Markdown(s, &d, nil)),
		"report.html": string(report.HTML(s, &d, nil)),
	} {
		if strings.Contains(out, "(empty)") {
			t.Errorf("%s names a project that is not there", name)
		}
	}
}

// An ID never splits: it lies whole in a span the style does not wrap.
func TestIDsInTheReportDoNotSplit(t *testing.T) {
	h := string(outputs(t, reportworld.Plain)["report.html"])
	if !strings.Contains(h, "code.q .w{white-space:nowrap}") {
		t.Fatal("the style does not keep the spans whole")
	}
	id := regexp.MustCompile(`\b(?:agt|ctx|mcp|skl|crd|src|hst|prm|hok|fnd)_[0-9a-f]{12}\b`)
	spans := regexp.MustCompile(`<span class="w">[^<]*</span>`)
	found := 0
	for _, code := range regexp.MustCompile(`<code class="q">.*?</code>`).FindAllString(h, -1) {
		found += len(id.FindAllString(code, -1))
		if rest := spans.ReplaceAllString(code, ""); id.MatchString(rest) {
			t.Errorf("an ID outside a span: %s", code)
		}
	}
	if found == 0 {
		t.Fatal("no ID in the report to check")
	}
}

func TestNetworkSourcesInTheReport(t *testing.T) {
	a, _ := reportworld.SmallOfficeIn("acme", reportworld.Plain)
	var agent model.ID
	for _, r := range a.Records {
		if x, ok := r.(*model.Agent); ok {
			c := *x
			c.Host, c.OSUser, c.Contexts = "", model.Text{}, nil
			c.ID, c.AgentKind, c.Tool, c.Name = model.AgentID("acme", "", "network", "", "addr:10.20.9.9"), model.ObservedClient, "network", model.T("10.20.9.9")
			a.Records = append(slices.Clone(a.Records), &c)
			agent = c.ID
			break
		}
	}
	in := a.Inputs[0]
	in.SHA256, in.Host, in.Network, in.Agents = strings.Repeat("4", 64), model.HostID("acme", "network:proxy:p"), model.T("proxy:p"), []model.ID{agent}
	old := in
	old.SHA256, old.Host, old.Network, old.Agents = strings.Repeat("5", 64), model.HostID("acme", "network:zeek:old"), model.T("zeek:old"), nil
	a.Inputs = append(slices.Clone(a.Inputs), in, old)
	a.Coverage.NetworkSources = 1
	a.Coverage.StaleNetwork = []model.Text{model.T("zeek:old")}
	if n := a.Foreign(); n != 0 {
		t.Fatalf("%d fields counted as another tenant's", n)
	}
	md := string(report.Markdown(a, nil, nil))
	for _, want := range []string{"1 network source read", "network source", "zeek:old"} {
		if !strings.Contains(md, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	if !strings.Contains(string(report.AuditCSV(a, nil)), "network:proxy:p") {
		t.Error("audit.csv does not say which source saw the client")
	}
	js, err := report.CensusJSON(a, nil)
	if err != nil || !strings.Contains(string(js), `"network_sources": 1`) && !strings.Contains(string(js), `"network_sources":1`) || !strings.Contains(string(js), `"network": "proxy:p"`) && !strings.Contains(string(js), `"network":"proxy:p"`) {
		t.Errorf("census.json: %v\n%s", err, js)
	}
	a.Coverage.StaleNetwork = append(slices.Clone(a.Coverage.StaleNetwork), model.T("zeek:foreign"))
	if n := a.Foreign(); n != 1 {
		t.Errorf("a stale source no bundle names was kept: %d left out", n)
	}
}
