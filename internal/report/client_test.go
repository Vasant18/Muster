package report_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/brand"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/report"
	"github.com/Vasant18/muster/internal/safeout"
	"github.com/Vasant18/muster/internal/testkit/reportworld"
)

func testLogo(t *testing.T) brand.Logo {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 48, 16))
	for x := range 48 {
		for y := range 16 {
			img.Set(x, y, color.NRGBA{30, uint8(80 + x), 140, 255})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	l, err := brand.Check(b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func branded(t *testing.T) report.Branding {
	return report.Branding{Name: model.T("Northwind IT"), Logo: testLogo(t)}
}

// clientOutputs renders both client files for a world.
func clientOutputs(t *testing.T, strs reportworld.Strings, b report.Branding, withDiff bool) map[string][]byte {
	t.Helper()
	s, d := reportworld.SmallOffice(strs)
	dp := &d
	if !withDiff {
		dp = nil
	}
	return map[string][]byte{
		"client-report.html": report.ClientHTML(s, dp, nil, b),
		"client-report.md":   report.ClientMarkdown(s, dp, nil, b),
	}
}

var dataURI = regexp.MustCompile(`src="data:image/(png|jpeg);base64,[A-Za-z0-9+/=]+"`)

// normalised hides the embedded image, whose bytes depend on the Go
// version's compressor, so a golden file does not.
func normalised(b []byte) []byte {
	return dataURI.ReplaceAll(b, []byte(`src="data:image/png;base64,LOGO"`))
}

func TestGoldenClientReport(t *testing.T) {
	cases := map[string]map[string][]byte{
		"with-previous": clientOutputs(t, reportworld.Plain, branded(t), true),
		"first-check":   clientOutputs(t, reportworld.Plain, report.Branding{}, false),
	}
	for dir, files := range cases {
		for name, got := range files {
			path := filepath.Join("testdata", "golden", "client-"+dir, name)
			got = normalised(got)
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

func TestClientReportDeterministic(t *testing.T) {
	a := clientOutputs(t, reportworld.Plain, report.Branding{Name: model.T("Northwind IT")}, true)
	s, d := reportworld.SmallOffice(reportworld.Plain)
	slices.Reverse(s.Records)
	slices.Reverse(s.Findings)
	slices.Reverse(s.Scores)
	slices.Reverse(d.Added)
	slices.Reverse(d.FindingsNew)
	b := report.Branding{Name: model.T("Northwind IT")}
	for name, got := range map[string][]byte{"client-report.html": report.ClientHTML(s, &d, nil, b),
		"client-report.md": report.ClientMarkdown(s, &d, nil, b)} {
		if !bytes.Equal(got, a[name]) {
			t.Errorf("%s depends on input order", name)
		}
	}
}

var (
	clientCSP = regexp.MustCompile(`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src '(sha256-[A-Za-z0-9+/=]+)'; img-src data:; base-uri 'none'; form-action 'none'">`)
	onAttr    = regexp.MustCompile(`(?i)<[a-z][^>]*[\s"'/]on[a-z]+\s*=`)
	clientTag = regexp.MustCompile(`<(/?)([A-Za-z!][A-Za-z0-9]*)([^>]*)>`)
	imgAttrs  = regexp.MustCompile(`^ class="logo" src="data:image/(png|jpeg);base64,[A-Za-z0-9+/=]+" alt="Logo" width="[0-9]+" height="[0-9]+"$`)
)

var clientAllowed = map[string][]string{
	"!doctype": {" html"}, "html": {` lang="en"`, ""}, "head": {""}, "body": {""}, "title": {""}, "style": {""},
	"meta":   {` charset="utf-8"`, ` name="referrer" content="no-referrer"`, ` name="viewport" content="width=device-width, initial-scale=1"`},
	"header": {` class="brand"`, ""}, "p": {"", ` class="by"`, ` class="notice"`}, "span": {"", ` class="w"`},
	"h1": {""}, "h2": {""}, "table": {""}, "tbody": {""}, "tr": {""}, "td": {""}, "ol": {""}, "ul": {""}, "li": {""},
	"strong": {""}, "code": {` class="q"`}, "wbr": {""},
}

// checkInert looks at the HTML the way a browser's security rules do: no
// script, no handler, no URL that is not a data: image, no tag outside the
// short list, and the CSP before the style block.
func checkInert(t *testing.T, h string) {
	t.Helper()
	low := strings.ToLower(h)
	// Text from evidence may say "http://" inside quoting; that is inert and
	// is covered by the tag and attribute checks below.
	plain := !strings.Contains(h, "evil.example.com")
	for _, bad := range []string{"<script", "<iframe", "<object", "<embed", "<form", "<link", "<base", "<a ", "<svg", "javascript:", "http://", "https://", "url(", "@import", "srcset"} {
		if strings.Contains(low, bad) && (plain || !strings.Contains(bad, "http")) {
			t.Errorf("client report holds %q", bad)
		}
	}
	if onAttr.MatchString(h) {
		t.Error("an on* attribute")
	}
	for _, m := range clientTag.FindAllStringSubmatch(h, -1) {
		name, attrs := strings.ToLower(m[2]), m[3]
		if name == "meta" && strings.HasPrefix(attrs, ` http-equiv="Content-Security-Policy"`) || name == "img" && imgAttrs.MatchString(attrs) {
			continue
		}
		if m[1] == "/" {
			attrs = ""
			if _, ok := clientAllowed[name]; ok {
				continue
			}
		}
		if !slices.Contains(clientAllowed[name], attrs) {
			t.Errorf("tag %q not allowed", m[0])
		}
	}
	styles := styleRe.FindAllStringSubmatch(h, -1)
	m := clientCSP.FindStringSubmatch(h)
	if len(styles) != 1 || m == nil {
		t.Fatalf("%d style blocks, CSP meta found: %v", len(styles), m != nil)
	}
	sum := sha256.Sum256([]byte(styles[0][1]))
	if want := "sha256-" + base64.StdEncoding.EncodeToString(sum[:]); m[1] != want {
		t.Errorf("CSP allows %s, the style block hashes to %s", m[1], want)
	}
	if strings.Index(h, "Content-Security-Policy") > strings.Index(h, "<style>") {
		t.Error("the CSP must come before the style block")
	}
	if r, bad := rawBad(h); bad {
		t.Errorf("raw rune %U", r)
	}
}

func TestClientHTMLHasNoScriptAndKeepsItsCSP(t *testing.T) {
	for name, strs := range map[string]reportworld.Strings{"plain": reportworld.Plain, "hostile": reportworld.Hostile()} {
		h := string(clientOutputs(t, strs, branded(t), true)["client-report.html"])
		if !strings.Contains(h, `<img class="logo" src="data:image/png;base64,`) {
			t.Errorf("%s: no logo", name)
		}
		checkInert(t, h)
		h = string(clientOutputs(t, strs, report.Branding{}, false)["client-report.html"])
		checkInert(t, h)
	}
}

func TestClientHTMLWithEveryHostileMSPName(t *testing.T) {
	for i, p := range reportworld.Payloads {
		b := report.Branding{Name: model.T(p), Logo: testLogo(t)}
		h := string(clientOutputs(t, reportworld.Plain, b, true)["client-report.html"])
		checkInert(t, h)
		if !strings.Contains(h, `<span>`+safeout.HTML(model.T(p))+`</span>`) {
			t.Errorf("payload %d: the MSP name is not the escaped text", i)
		}
		md := string(clientOutputs(t, reportworld.Plain, b, true)["client-report.md"])
		checkClientMarkdown(t, md)
		if !strings.Contains(md, "Prepared by "+safeout.MD(model.T(p))+".") {
			t.Errorf("payload %d: the Markdown MSP name is not the escaped text", i)
		}
	}
}

var clientHeadingRe = regexp.MustCompile(`^(# Security summary: .*|## [A-Za-z ]+)$`)

func checkClientMarkdown(t *testing.T, md string) {
	t.Helper()
	if r, bad := rawBad(md); bad {
		t.Errorf("raw rune %U", r)
	}
	checkTables(t, "client-report.md", md)
	for _, line := range mdProse(t, md) {
		if strings.HasPrefix(line, "#") && !clientHeadingRe.MatchString(line) {
			t.Errorf("heading with more than the report's own words: %q", line)
		}
		if strings.HasPrefix(line, "# Security summary: ") || strings.HasPrefix(line, "Prepared by ") {
			continue // the escaped names; the tests above compare them exactly
		}
		for _, m := range markers {
			if strings.Contains(line, m) {
				t.Errorf("%q outside quoting in %q", m, line)
			}
		}
	}
}

func TestClientHostileEvidenceNeutralised(t *testing.T) {
	strs := reportworld.Hostile()
	out := clientOutputs(t, strs, report.Branding{Name: model.T(reportworld.Payloads[8])}, true)
	checkClientMarkdown(t, string(out["client-report.md"]))
	h := string(out["client-report.html"])
	title := "<h1>Security summary: " + safeout.HTML(model.T(strs.Org)) + "</h1>"
	if !strings.Contains(h, title) {
		t.Error("the title is not the escaped name")
	}
	rest := quotedRe.ReplaceAllString(h, "")
	rest = regexp.MustCompile(`(?s)<span>.*?</span>`).ReplaceAllString(rest, "")
	for _, m := range markers {
		if strings.Contains(rest, m) {
			t.Errorf("%q outside quoting", m)
		}
	}
	// the evidence's own words never reach a client report
	for _, s := range []string{strs.Explain001, strs.Explain090, strs.SettingsPath, strs.Pointer} {
		if strings.Contains(h, safeout.HTML(model.T(s))) || strings.Contains(string(out["client-report.md"]), safeout.MDCode(model.T(s))) {
			t.Errorf("evidence %q is in the client report", s)
		}
	}
}

var fixSentence = regexp.MustCompile(`(?s)What to do: .*?(</li>|\n)`)

func TestClientReportSpeaksPlainly(t *testing.T) {
	for name, out := range clientOutputs(t, reportworld.Plain, branded(t), true) {
		// the fix sentences come from the technical catalogue and may use its words
		s := string(fixSentence.ReplaceAll(out, nil))
		for _, jargon := range []string{"MS-0", "MS-1", "MS-9", "agt_", "hst_", "fnd_", "trifecta", "MCP", "CEL", "registry", "JSON", "sha256 of", "bypassPermissions"} {
			if name == "client-report.html" && strings.Contains(s, "sha256-") && jargon == "sha256 of" {
				continue
			}
			if strings.Contains(s, jargon) {
				t.Errorf("%s uses %q", name, jargon)
			}
		}
	}
}

func section(md, name string) string {
	_, after, ok := strings.Cut(md, "## "+name+"\n")
	if !ok {
		return ""
	}
	body, _, _ := strings.Cut(after, "\n## ")
	return body
}

func TestClientFixFirst(t *testing.T) {
	md := string(clientOutputs(t, reportworld.Plain, report.Branding{}, true)["client-report.md"])
	fix := section(md, "Fix these first")
	var items []string
	for _, l := range strings.Split(fix, "\n") {
		if regexp.MustCompile(`^[0-9]+\. `).MatchString(l) {
			items = append(items, l)
		}
	}
	// the office has five kinds of open problem: three urgent, one important, one worth fixing
	if len(items) != 5 {
		t.Fatalf("%d items:\n%s", len(items), fix)
	}
	for i, want := range []string{"**Urgent**", "**Urgent**", "**Urgent**", "**Important**", "**Worth fixing**"} {
		if !strings.HasPrefix(items[i][3:], want) {
			t.Errorf("item %d: %q, want it to start with %s", i+1, items[i], want)
		}
	}
	// the fix is the catalogue's own sentence, one source for every export
	for _, rule := range []string{"MS-001", "MS-070", "MS-090", "MS-020", "MS-031"} {
		want, ok := catalog.FixText(rule)
		if !ok || !strings.Contains(fix, "What to do: "+want) {
			t.Errorf("the fix text of %s is missing: %q", rule, want)
		}
	}
	for _, l := range items {
		if !strings.Contains(l, "What to do: ") || !strings.Contains(l, "Affects: ") {
			t.Errorf("an item without its fix or what it affects: %q", l)
		}
	}
	if strings.Contains(fix, "Windsurf") || strings.Contains(fix, "pin was a range") {
		t.Error("a closed problem is listed to fix")
	}
}

func TestClientFixFirstHasAtMostFive(t *testing.T) {
	s, d := reportworld.SmallOffice(reportworld.Plain)
	rules := []string{"MS-010", "MS-011", "MS-012", "MS-021", "MS-022", "MS-023", "MS-032"}
	for i, r := range rules {
		f := s.Findings[0]
		f.Rule, f.Severity, f.State = r, model.Medium, model.StateOpen
		f.ID = model.FindingID("acme", r, f.Subject, nil)
		f.Subject = s.Findings[i%3].Subject
		s.Findings = append(s.Findings, f)
	}
	md := string(report.ClientMarkdown(s, &d, nil, report.Branding{}))
	fix := section(md, "Fix these first")
	n := 0
	for _, l := range strings.Split(fix, "\n") {
		if regexp.MustCompile(`^[0-9]+\. `).MatchString(l) {
			n++
		}
	}
	if n != 5 || !strings.Contains(fix, "more kinds of problem are in the technical report") {
		t.Errorf("%d items, limit not reported:\n%s", n, fix)
	}
}

func TestClientNothingToFix(t *testing.T) {
	s, _ := reportworld.SmallOffice(reportworld.Plain)
	s.Findings, s.Scores = nil, nil
	md := string(report.ClientMarkdown(s, nil, nil, report.Branding{}))
	if !strings.Contains(section(md, "Fix these first"), "Nothing needs fixing right now.") {
		t.Error("an empty list says nothing")
	}
	if !strings.Contains(section(md, "Where you stand"), "**Needs attention now.**") && strings.Contains(md, "Needs attention") {
		t.Error("a rating of problems on a world without any")
	}
	if !strings.Contains(md, "**No problems found in what we could see.**") ||
		!strings.Contains(md, "This does not prove that everything is safe.") {
		t.Errorf("no findings must not read as safe:\n%s", section(md, "Where you stand"))
	}
	// and the office still has an unread file and a stale machine
	if !strings.Contains(md, "so there may be problems we did not see") {
		t.Error("an incomplete check is not marked incomplete")
	}
}

func TestClientTrend(t *testing.T) {
	out := clientOutputs(t, reportworld.Plain, report.Branding{}, true)
	md := string(out["client-report.md"])
	trend := section(md, "Since the last check")
	for _, want := range []string{
		"Compared with the check of 1 January 2027.",
		"Overall, things have got worse: urgent and important problems went from 2 to 4.",
		"Urgent problems: 2 before, 3 now.",
		"Important problems: 0 before, 1 now.",
		"AI assistants and agents: 2 new, 1 no longer found.",
		"Problems: 2 new, 1 closed.",
		"This check covered 3 computers and the previous one 2.",
	} {
		if !strings.Contains(trend, want) {
			t.Errorf("trend misses %q:\n%s", want, trend)
		}
	}
	changed := section(md, "What changed")
	for _, want := range []string{"New AI assistants and agents:", "AI assistants and agents no longer found:", "New problems:", "Problems closed:", "(fixed)"} {
		if !strings.Contains(changed, want) {
			t.Errorf("what changed misses %q", want)
		}
	}
	// the same words describe the same two censuses as better when the counts fall
	s, d := reportworld.SmallOffice(reportworld.Plain)
	d.OpenBefore = map[model.Severity]int{model.Critical: 6, model.High: 1}
	if got := string(report.ClientMarkdown(s, &d, nil, report.Branding{})); !strings.Contains(got, "things have improved: urgent and important problems went from 7 to 4") {
		t.Error("an improvement is not said")
	}
	d.OpenBefore = map[model.Severity]int{model.Critical: 3, model.High: 1}
	if got := string(report.ClientMarkdown(s, &d, nil, report.Branding{})); !strings.Contains(got, "nothing has changed in the number of urgent and important problems (4)") {
		t.Error("no change is not said")
	}
	d.OpenBefore = nil
	got := string(report.ClientMarkdown(s, &d, nil, report.Branding{}))
	if !strings.Contains(got, "The earlier problem counts are not available") || strings.Contains(got, "Overall, things") {
		t.Error("unknown earlier counts are presented as numbers")
	}
}

func TestClientFirstCheckHasNoInventedTrend(t *testing.T) {
	md := string(clientOutputs(t, reportworld.Plain, report.Branding{}, false)["client-report.md"])
	trend := section(md, "Since the last check")
	if !strings.Contains(trend, "This is the first check for your company, so there is nothing to compare with yet.") {
		t.Errorf("first check:\n%s", trend)
	}
	if strings.Contains(md, "## What changed") || strings.Contains(md, "Compared with") || strings.Contains(md, " new)") {
		t.Error("a first check shows a comparison")
	}
}

func TestClientUnusableEarlierCheck(t *testing.T) {
	s, d := reportworld.SmallOffice(reportworld.Plain)
	d.Tenant = "beta"
	md := string(report.ClientMarkdown(s, &d, nil, report.Branding{}))
	if !strings.Contains(section(md, "Since the last check"), "could not be used for a comparison") {
		t.Error("an earlier check of another tenant is not reported as unusable")
	}
	if strings.Contains(md, "Windsurf") || strings.Contains(md, "## What changed") {
		t.Error("another tenant's diff is shown")
	}
	if !strings.Contains(md, "records of another tenant were left out") {
		t.Error("the foreign diff is not counted")
	}
}

func TestClientLongListsSayHowManyAreLeftOut(t *testing.T) {
	s, d := reportworld.SmallOffice(reportworld.Plain)
	src := d.Added[0].(*model.Agent)
	for i := range 7 {
		a := *src
		a.ID = model.AgentID("acme", "", "tool"+strconv.Itoa(i), "x", "user")
		a.Name = model.T("Extra " + strconv.Itoa(i))
		d.Added = append(d.Added, &a)
	}
	md := string(report.ClientMarkdown(s, &d, nil, report.Branding{}))
	if !strings.Contains(section(md, "What changed"), "- and 4 more\n") {
		t.Errorf("9 new agents, 5 listed:\n%s", section(md, "What changed"))
	}
}

func TestClientLogoNotes(t *testing.T) {
	for reason, want := range map[string]string{
		brand.ReasonSVG:          "SVG logos are not accepted",
		brand.ReasonTooLarge:     "larger than 256 KiB",
		brand.ReasonTooBig:       "wider or taller than 1024 pixels",
		brand.ReasonOutside:      "outside the tenant folder",
		brand.ReasonTrailingData: "extra data after the image",
		brand.ReasonMissing:      "file was not found",
		"anything else":          "could not be used",
	} {
		out := clientOutputs(t, reportworld.Plain, report.Branding{Name: model.T("Northwind IT"), LogoRefusal: reason}, true)
		for name, b := range out {
			s := string(b)
			if !strings.Contains(s, "The logo was not used: ") || !strings.Contains(s, want) {
				t.Errorf("%s, %s: no note", name, reason)
			}
		}
		if h := string(out["client-report.html"]); strings.Contains(h, "<img") {
			t.Errorf("%s: an image with a refused logo", reason)
		}
	}
	// no logo set: no note and no image
	out := clientOutputs(t, reportworld.Plain, report.Branding{Name: model.T("Northwind IT")}, true)
	if s := string(out["client-report.html"]); strings.Contains(s, "logo was not used") || strings.Contains(s, "<img") {
		t.Error("a note or an image without a logo")
	}
	// the Markdown never embeds an image
	if md := string(clientOutputs(t, reportworld.Plain, branded(t), true)["client-report.md"]); strings.Contains(md, "![") || strings.Contains(md, "data:") {
		t.Error("the Markdown embeds the logo")
	}
}

func TestClientHTMLEmbedsOnlyTheCheckedLogo(t *testing.T) {
	l := testLogo(t)
	h := string(clientOutputs(t, reportworld.Plain, report.Branding{Name: model.T("Northwind IT"), Logo: l}, true)["client-report.html"])
	if !strings.Contains(h, `src="`+l.DataURI()+`"`) {
		t.Error("the report does not embed the checked image")
	}
	w, hh := l.Size()
	if !strings.Contains(h, `width="`+strconv.Itoa(w)+`" height="`+strconv.Itoa(hh)+`"`) {
		t.Error("the size is not the image's")
	}
	if strings.Count(h, "<img") != 1 {
		t.Error("more than one image")
	}
}

// TestClientReportHasOneTenant gives the report the other tenant's records
// and finds nothing of them in either file.
func TestClientReportHasOneTenant(t *testing.T) {
	a, da := reportworld.SmallOfficeIn("acme", reportworld.Plain)
	other := reportworld.Plain
	other.Org, other.AliceMail, other.Hostname, other.BundleName = "Beta Corp", "zed@beta.example", "beta-mbp", "beta.tar.gz"
	other.ClaudeName, other.ServerName, other.SkillName = "Beta Agent", "beta-server", "beta-skill"
	b, db := reportworld.SmallOfficeIn("beta", other)

	mixed := a
	mixed.Records = append(slices.Clone(a.Records), b.Records...)
	mixed.Findings = append(slices.Clone(a.Findings), b.Findings...)
	mixed.Scores = append(slices.Clone(a.Scores), b.Scores...)
	md := da
	md.Added = append(slices.Clone(da.Added), db.Added...)
	md.Removed = append(slices.Clone(da.Removed), db.Removed...)
	md.FindingsNew = append(slices.Clone(da.FindingsNew), db.FindingsNew...)
	md.FindingsClosed = append(slices.Clone(da.FindingsClosed), db.FindingsClosed...)
	md.Unread = append(slices.Clone(da.Removed), db.Removed...)
	md.FindingsUnread = append(slices.Clone(da.FindingsNew), db.FindingsNew...)

	for name, out := range map[string][]byte{
		"html": report.ClientHTML(mixed, &md, nil, branded(t)),
		"md":   report.ClientMarkdown(mixed, &md, nil, branded(t)),
	} {
		for _, id := range foreignIDs(b, db) {
			if bytes.Contains(out, []byte(id)) {
				t.Errorf("%s holds the other tenant's %s", name, id)
			}
		}
		for _, w := range []string{"Beta Corp", "zed@beta.example", "beta.tar.gz", "Beta Agent", "beta-server", "beta-skill", "beta-mbp"} {
			if bytes.Contains(out, []byte(w)) {
				t.Errorf("%s holds the other tenant's %q", name, w)
			}
		}
		if !bytes.Contains(out, []byte("records of another tenant were left out")) {
			t.Errorf("%s does not say it left records out", name)
		}
	}
	// the counts are the tenant's own: the other tenant's seven agents are not added
	if got := string(report.ClientMarkdown(mixed, &md, nil, report.Branding{})); !strings.Contains(got, "| AI assistants and agents found | 7 (2 new) |") {
		t.Errorf("counts include the other tenant:\n%s", section(got, "Where you stand"))
	}
}

func TestClientReportWithOneTenantHasNoNotice(t *testing.T) {
	for name, out := range clientOutputs(t, reportworld.Plain, branded(t), true) {
		if bytes.Contains(out, []byte("another tenant")) {
			t.Errorf("%s: a notice on a single-tenant snapshot", name)
		}
	}
}

func TestClientReportNamesTheMSPOnlyWhenSet(t *testing.T) {
	out := clientOutputs(t, reportworld.Plain, report.Branding{}, true)
	for name, b := range out {
		if bytes.Contains(b, []byte("Prepared")) || bytes.Contains(b, []byte("<header")) {
			t.Errorf("%s: an MSP line without an MSP", name)
		}
	}
	out = clientOutputs(t, reportworld.Plain, report.Branding{Name: model.T("Northwind IT")}, true)
	if !bytes.Contains(out["client-report.md"], []byte("Prepared by Northwind IT.")) ||
		!bytes.Contains(out["client-report.html"], []byte(`<p class="by">Prepared by <span>Northwind IT</span></p>`)) {
		t.Error("the MSP name is not shown")
	}
}

// TestClientForeignDiffRecordsAreCounted: a clean snapshot with a diff that
// carries another tenant's records still says it left them out.
func TestClientForeignDiffRecordsAreCounted(t *testing.T) {
	a, da := reportworld.SmallOfficeIn("acme", reportworld.Plain)
	_, db := reportworld.SmallOfficeIn("beta", reportworld.Plain)
	da.Added = append(slices.Clone(da.Added), db.Added...)
	da.FindingsNew = append(slices.Clone(da.FindingsNew), db.FindingsNew...)
	if a.Foreign() != 0 {
		t.Fatal("the snapshot is not clean")
	}
	for name, out := range map[string][]byte{"html": report.ClientHTML(a, &da, nil, report.Branding{}),
		"md": report.ClientMarkdown(a, &da, nil, report.Branding{})} {
		if !bytes.Contains(out, []byte("5 records of another tenant were left out")) {
			t.Errorf("%s: the foreign records of the diff are not counted:\n%s", name, out[max(0, len(out)-900):])
		}
	}
}

func TestClientCountsLowCodeNetworkAndCloudEvidence(t *testing.T) {
	s, _ := reportworld.SmallOffice(reportworld.Plain)
	for _, rule := range []string{"MS-086", "MS-040", "MS-083"} {
		f := s.Findings[0]
		f.Rule, f.Severity = rule, model.Critical
		s.Findings = append(s.Findings, f)
	}
	s.Coverage.LowCodeAccounts, s.Coverage.StaleLowCode = 2, []model.Text{model.T("n8n:automation.acme.example")}
	s.Coverage.NetworkSources, s.Coverage.StaleNetwork = 3, []model.Text{model.T("zeek:hq-sensor")}
	s.Coverage.CloudAccounts, s.Coverage.StaleCloud = 4, []model.Text{model.T("aws:123456789012")}
	s.Inputs = append(s.Inputs,
		report.Bundle{Tenant: s.Tenant, Name: model.T("lowcode-import"), LowCode: s.Coverage.StaleLowCode[0]},
		report.Bundle{Tenant: s.Tenant, Name: model.T("network-import"), Network: s.Coverage.StaleNetwork[0]},
		report.Bundle{Tenant: s.Tenant, Name: model.T("cloud-import"), Cloud: s.Coverage.StaleCloud[0]})
	md := string(report.ClientMarkdown(s, nil, nil, report.Branding{}))
	fix := section(md, "Fix these first")
	for _, rule := range []string{"MS-086", "MS-040", "MS-083"} {
		meaning, _ := catalog.PlainMeaning(rule)
		text, _ := catalog.FixText(rule)
		if !strings.Contains(fix, meaning) || !strings.Contains(fix, "What to do: "+text) {
			t.Errorf("%s is not in the fix list:\n%s", rule, fix)
		}
	}
	done := section(md, "How complete this check is")
	for _, want := range []string{
		"2 automation-tool accounts were checked.", "1 automation-tool account was not checked recently and left out.",
		"3 network log sources were read.", "1 network log source was not seen recently, so its traffic is left out.",
		"4 cloud platform accounts were checked.", "1 cloud platform account was not checked recently and left out."} {
		if !strings.Contains(done, want) {
			t.Errorf("completeness lacks %q:\n%s", want, done)
		}
	}
	if strings.Contains(md, "automation.acme.example") || strings.Contains(md, "hq-sensor") || strings.Contains(md, "123456789012") {
		t.Error("an account or sensor name is in the client report")
	}
	s.Coverage.StaleHosts, s.Coverage.HostsCollected = nil, s.Coverage.HostsExpected
	s.Coverage.FilesUnparsed, s.Coverage.StaleLowCode, s.Coverage.StaleNetwork, s.Coverage.StaleCloud = 0, nil, nil, nil
	if strings.Contains(string(report.ClientMarkdown(s, nil, nil, report.Branding{})), "was not complete") {
		t.Error("a complete check says it was not")
	}
	s.Coverage.StaleLowCode = []model.Text{model.T("n8n:automation.acme.example")}
	if !strings.Contains(string(report.ClientMarkdown(s, nil, nil, report.Branding{})), "was not complete") {
		t.Error("a stale low-code account does not make the check incomplete")
	}
	s.Coverage.StaleLowCode, s.Coverage.StaleCloud = nil, []model.Text{model.T("aws:123456789012")}
	if !strings.Contains(string(report.ClientMarkdown(s, nil, nil, report.Branding{})), "was not complete") {
		t.Error("a stale cloud account does not make the check incomplete")
	}
}
