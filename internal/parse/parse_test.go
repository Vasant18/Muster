package parse

import (
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/clock"
)

func mustParse(t *testing.T, f Format, src string, lim Limits) *Tree {
	t.Helper()
	res := Parse(f, []byte(src), lim)
	if res.Refusal != nil {
		t.Fatalf("%s: refused %s/%s line %d: %s", f, res.Refusal.Rule, res.Refusal.Reason, res.Refusal.Line, res.Refusal.Message.Raw())
	}
	return res.Tree
}

func mustRefuse(t *testing.T, f Format, src string, lim Limits, rule, reason string) {
	t.Helper()
	res := Parse(f, []byte(src), lim)
	if res.Refusal == nil {
		t.Fatalf("%s: parsed, want refusal %s", f, reason)
	}
	if res.Refusal.Rule != rule || res.Refusal.Reason != reason {
		t.Fatalf("%s: refusal %s/%s, want %s/%s", f, res.Refusal.Rule, res.Refusal.Reason, rule, reason)
	}
}

func hasNote(tr *Tree, reason string) *Note {
	for i := range tr.Notes {
		if tr.Notes[i].Reason == reason {
			return &tr.Notes[i]
		}
	}
	return nil
}

func TestEquivalentInputSameTree(t *testing.T) {
	docs := map[Format]string{
		JSON: `{"name": "demo-agent", "port": 8080, "ratio": 0.5, "on": true, "off": false,
			"tags": ["alpha", "beta"], "server": {"command": "npx", "args": ["-y", "made-up-server"], "env": {"MODE": "x"}}}`,
		JSON5: `// a comment
			{name: 'demo-agent', port: 8080, ratio: .5, on: true, off: false,
			tags: ['alpha', "beta",], server: {command: "npx", args: ["-y", "made-up-server"], env: {MODE: 'x'},},}`,
		JSONC: `{
			"name": "demo-agent", /* block */ "port": 8080, "ratio": 0.5, "on": true, "off": false,
			"tags": ["alpha", "beta"], "server": {"command": "npx", "args": ["-y", "made-up-server"], "env": {"MODE": "x"}}
		}`,
		YAML: "name: demo-agent\nport: 8080\nratio: 0.5\n\"on\": true\n\"off\": false\ntags: [alpha, beta]\n" +
			"server:\n  command: npx\n  args:\n    - -y\n    - made-up-server\n  env: {MODE: x}\n",
		TOML: "name = \"demo-agent\"\nport = 8080\nratio = 0.5\non = true\noff = false\ntags = [\"alpha\", \"beta\"]\n" +
			"[server]\ncommand = \"npx\"\nargs = [\"-y\", \"made-up-server\"]\nenv = { MODE = \"x\" }\n",
	}
	want := mustParse(t, JSON, docs[JSON], Limits{})
	for f, src := range docs {
		got := mustParse(t, f, src, Limits{})
		if !Equal(want.Root, got.Root) {
			t.Errorf("%s gives a different tree from JSON", f)
		}
	}
	// null is not in TOML; the others agree on it
	for f, src := range map[Format]string{JSON: `{"a": null, "b": [1e3]}`, JSON5: `{a: null, b: [1000]}`, YAML: "a: ~\nb: [1000]\n"} {
		if !Equal(mustParse(t, JSON, `{"a": null, "b": [1000]}`, Limits{}).Root, mustParse(t, f, src, Limits{}).Root) {
			t.Errorf("%s null and number tree differs", f)
		}
	}
	// a YAML anchor and merge key give the same tree as writing it out
	merged := mustParse(t, YAML, "base: &b {x: 1, y: 2}\nuse:\n  <<: *b\n  y: 3\n", Limits{})
	plain := mustParse(t, JSON, `{"base": {"x": 1, "y": 2}, "use": {"y": 3, "x": 1}}`, Limits{})
	if !Equal(merged.Root, plain.Root) {
		t.Error("merge key tree differs")
	}
	if hasNote(merged, NoteAlias) == nil || hasNote(merged, NoteMergeKey) == nil {
		t.Error("alias and merge use not noted")
	}
	// front matter equals the same YAML
	fm := mustParse(t, FrontMatter, "---\nname: demo-skill\nallowed-tools: [Read]\n---\n# Body\n", Limits{})
	if !Equal(fm.Root, mustParse(t, YAML, "name: demo-skill\nallowed-tools: [Read]\n", Limits{}).Root) {
		t.Error("front matter tree differs from YAML")
	}
	// .env equals a flat JSON map of strings
	env := mustParse(t, Env, "export A=1\nB=\"two words\"\nC='lit $x'\n# c\nD=v # comment\n", Limits{})
	if !Equal(env.Root, mustParse(t, JSON, `{"A":"1","B":"two words","C":"lit $x","D":"v"}`, Limits{}).Root) {
		t.Error(".env tree differs")
	}
	// CSV is a list of maps keyed by the header
	csvT := mustParse(t, CSV, "account,team\nada,ops\nbo,\"dev, qa\"\n", Limits{})
	if !Equal(csvT.Root, mustParse(t, JSON, `[{"account":"ada","team":"ops"},{"account":"bo","team":"dev, qa"}]`, Limits{}).Root) {
		t.Error("CSV tree differs")
	}
}

func TestPositions(t *testing.T) {
	src := "{\r\n  \"a\": 1,\r\n  \"b\": [true]\r\n}"
	for _, f := range []Format{JSON, JSON5} {
		tr := mustParse(t, f, src, Limits{})
		if n := tr.Root.At("/b/0"); n == nil || n.Line != 3 || n.Col != 9 {
			t.Errorf("%s CRLF position: %+v", f, n)
		}
	}
	y := mustParse(t, YAML, "a: 1\r\nb:\r\n  - true\r\n", Limits{})
	if n := y.Root.At("/b/0"); n == nil || n.Line != 3 || n.Col != 5 {
		t.Errorf("YAML CRLF position: %+v", n)
	}
	fm := mustParse(t, FrontMatter, "---\r\nname: x\r\nmodel: y\r\n---\r\nbody", Limits{})
	if n := fm.Root.Get("model"); n == nil || n.Line != 3 {
		t.Errorf("front matter line: %+v", n)
	}
	e := mustParse(t, Env, "A=1\r\nB=\"x\ny\"\r\nC=3\r\n", Limits{})
	if n := e.Root.Get("C"); n == nil || n.Line != 4 {
		t.Errorf(".env line after a two-line value: %+v", n)
	}
	if v, _ := e.Root.Get("B").Str(); v != "x\ny" {
		t.Errorf(".env multi-line value %q", v)
	}
}

func TestBOMAndInvalidUTF8(t *testing.T) {
	for _, f := range []Format{JSON, JSON5, YAML, TOML, Env, CSV} {
		src := map[Format]string{JSON: `{"a":"x"}`, JSON5: `{a:'x'}`, YAML: "a: x\n", TOML: "a = 'x'\n", Env: "a=x\n", CSV: "a\nx\n"}[f]
		tr := mustParse(t, f, "\xEF\xBB\xBF"+src, Limits{})
		if hasNote(tr, NoteBOM) == nil {
			t.Errorf("%s: BOM not noted", f)
		}
		bad := strings.Replace(src, "x", "x\xff\xfe", 1)
		tr = mustParse(t, f, bad, Limits{})
		n := hasNote(tr, NoteInvalidUTF8)
		if n == nil || n.Line == 0 {
			t.Errorf("%s: invalid UTF-8 not noted with a position", f)
		}
		found := false
		tr.Root.Walk(func(_ string, n *Node) bool {
			found = found || strings.Contains(n.Value, "x\uFFFD\uFFFD")
			return true
		})
		if !found {
			t.Errorf("%s: bad bytes not replaced", f)
		}
	}
}

func TestDuplicateKeysAmbiguous(t *testing.T) {
	cases := map[Format]string{
		JSON:  `{"cmd": "safe", "x": {"cmd": "a"}, "cmd": "risky"}`,
		JSON5: `{cmd: 'safe', x: {cmd: 'a'}, cmd: 'risky'}`,
		JSONC: "{\"cmd\": \"safe\", // c\n \"x\": {\"cmd\": \"a\"}, \"cmd\": \"risky\"}",
		YAML:  "cmd: safe\nx: {cmd: a}\ncmd: risky\n",
		Env:   "cmd=safe\nx=1\ncmd=risky\n",
	}
	for f, src := range cases {
		tr := mustParse(t, f, src, Limits{})
		all := tr.Root.All("cmd")
		if len(all) != 2 || !tr.Root.Ambiguous("cmd") || tr.Root.Ambiguous("x") {
			t.Fatalf("%s: All = %d", f, len(all))
		}
		if v, _ := tr.Root.Get("cmd").Str(); v != "risky" {
			t.Errorf("%s: Get = %q, want the last", f, v)
		}
		if v, _ := all[0].Str(); v != "safe" {
			t.Errorf("%s: first = %q", f, v)
		}
		n := hasNote(tr, NoteDuplicateKey)
		if n == nil || n.Pointer != "/cmd" || n.Line == 0 {
			t.Errorf("%s: duplicate note %+v", f, n)
		}
		if got := tr.Root.Keys(); len(got) != 2 {
			t.Errorf("%s: Keys = %v", f, got)
		}
	}
	mustRefuse(t, TOML, "cmd = 'safe'\ncmd = 'risky'\n", Limits{}, "MS-900", RefuseSyntax)
	mustRefuse(t, TOML, "[a]\nx=1\n[a]\ny=2\n", Limits{}, "MS-900", RefuseSyntax)

	var many strings.Builder
	many.WriteString("{")
	for i := 0; i < 500; i++ {
		many.WriteString(`"k":1,`)
	}
	many.WriteString(`"k":2}`)
	tr := mustParse(t, JSON, many.String(), Limits{})
	if len(tr.Notes) != maxDuplicateNotes+1 || hasNote(tr, NoteMoreNotes) == nil {
		t.Errorf("duplicate notes not capped: %d", len(tr.Notes))
	}
}

func nest(open, close string, n int) string {
	return strings.Repeat(open, n) + strings.Repeat(close, n)
}

func TestDepthBounded(t *testing.T) {
	const n = 10_000
	mustRefuse(t, JSON, nest("[", "]", n), Limits{}, "MS-900", RefuseDepth)
	mustRefuse(t, JSON, strings.Repeat(`{"a":`, n)+"1"+strings.Repeat("}", n), Limits{}, "MS-900", RefuseDepth)
	mustRefuse(t, JSON5, nest("[", "]", n), Limits{}, "MS-900", RefuseDepth)
	mustRefuse(t, JSON5, strings.Repeat(`{a:`, n)+"1"+strings.Repeat("}", n), Limits{}, "MS-900", RefuseDepth)
	mustRefuse(t, TOML, "a = "+nest("[", "]", n)+"\n", Limits{}, "MS-900", RefuseDepth)
	mustRefuse(t, TOML, "a = "+strings.Repeat("{b = ", n)+"1"+strings.Repeat("}", n)+"\n", Limits{}, "MS-900", RefuseDepth)
	mustRefuse(t, TOML, "["+strings.Repeat("a.", n)+"a]\nx = 1\n", Limits{}, "MS-900", RefuseDepth)
	mustRefuse(t, TOML, strings.Repeat("a.", n)+"a = 1\n", Limits{}, "MS-900", RefuseDepth)
	// the library stops flow nesting itself past 10,000; ours stops at 64
	for _, k := range []int{100, n, n + 1} {
		res := Parse(YAML, []byte(nest("[", "]", k)), Limits{})
		if res.Refusal == nil || res.Refusal.Rule != "MS-900" ||
			(res.Refusal.Reason != RefuseDepth && res.Refusal.Reason != RefuseSyntax) {
			t.Errorf("YAML flow depth %d: %+v", k, res.Refusal)
		}
	}
	var block strings.Builder
	for i := 0; i < 100; i++ {
		block.WriteString(strings.Repeat(" ", i) + "- \n")
	}
	mustRefuse(t, YAML, block.String(), Limits{}, "MS-900", RefuseDepth)

	// 64 levels pass; 65 do not
	for _, f := range []Format{JSON, JSON5, YAML, TOML} {
		ok, over := nest("[", "]", DefaultDepth), nest("[", "]", DefaultDepth+1)
		if f == TOML {
			// the root table is the first level
			ok, over = "a = "+nest("[", "]", DefaultDepth-1)+"\n", "a = "+nest("[", "]", DefaultDepth)+"\n"
		}
		tr := mustParse(t, f, ok, Limits{})
		if tr.Stats.Depth != DefaultDepth {
			t.Errorf("%s: depth stat %d", f, tr.Stats.Depth)
		}
		mustRefuse(t, f, over, Limits{}, "MS-900", RefuseDepth)
	}
	// TOML depth is refused by the pre-scan, before the library runs: the
	// pre-scan knows the line, the converter after the library does not
	for _, src := range []string{
		"x = 1\na = " + nest("[", "]", DefaultDepth) + "\n",
		"x = 1\na = " + nest("[", "]", n) + "\n",
		"x = 1\n[" + strings.Repeat("a.", DefaultDepth) + "a]\n",
	} {
		res := Parse(TOML, []byte(src), Limits{})
		if res.Refusal == nil || res.Refusal.Reason != RefuseDepth || res.Refusal.Line != 2 {
			t.Errorf("TOML depth not refused by the pre-scan: %+v", res.Refusal)
		}
	}
	// nested YAML maps, block and flow
	var maps strings.Builder
	for i := 0; i < 100; i++ {
		maps.WriteString(strings.Repeat(" ", i) + "k:\n")
	}
	mustRefuse(t, YAML, maps.String(), Limits{}, "MS-900", RefuseDepth)
	mustRefuse(t, YAML, strings.Repeat("{k: ", 100)+"v"+strings.Repeat("}", 100), Limits{}, "MS-900", RefuseDepth)
	// a dotted key in a table counts as nesting
	mustParse(t, TOML, "[a.b.c]\nd.e = 1\n", Limits{MaxDepth: 5})
	mustRefuse(t, TOML, "[a.b.c]\nd.e.f = 1\n", Limits{MaxDepth: 5}, "MS-900", RefuseDepth)
	// dots in values are not keys
	mustParse(t, TOML, "v = [1.5, 2.5, 3.5]\nw = {x = 1.5, y = \"a.b.c.d.e\"}\n", Limits{MaxDepth: 2})
}

func billionLaughs(levels int) string {
	var b strings.Builder
	b.WriteString("a0: &a0 [lol, lol, lol, lol, lol, lol, lol, lol, lol]\n")
	for i := 1; i <= levels; i++ {
		ref := "*a" + strconv.Itoa(i-1)
		b.WriteString("a" + strconv.Itoa(i) + ": &a" + strconv.Itoa(i) + " [" + strings.Repeat(ref+", ", 8) + ref + "]\n")
	}
	return b.String()
}

func TestBillionLaughsBounded(t *testing.T) {
	start := time.Now()
	// every expansion counts, so the alias limit stops it first; with no
	// alias limit to speak of, the node budget stops it
	mustRefuse(t, YAML, billionLaughs(9), Limits{}, "MS-900", RefuseAliases)
	mustRefuse(t, YAML, billionLaughs(9), Limits{MaxAliases: 1 << 30}, "MS-900", RefuseBudget)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("billion laughs took %s", d)
	}
	// a small expansion is fine and counted
	tr := mustParse(t, YAML, billionLaughs(2), Limits{})
	if tr.Stats.Aliases != 9+9+81 || tr.Stats.Nodes < 9*9*9 {
		t.Errorf("stats %+v", tr.Stats)
	}
	// many aliases of a scalar hit the alias limit before the node limit
	var b strings.Builder
	b.WriteString("x: &x v\nl:\n")
	for i := 0; i < DefaultAliases+1; i++ {
		b.WriteString("  - *x\n")
	}
	mustRefuse(t, YAML, b.String(), Limits{}, "MS-900", RefuseAliases)
	// an alias used as a key counts too
	mustRefuse(t, YAML, "k: &k key\nm:\n  *k : 1\nn:\n  *k : 2\n", Limits{MaxAliases: 1}, "MS-900", RefuseAliases)
}

func TestYAMLCycleBounded(t *testing.T) {
	for _, src := range []string{
		"a: &x [*x]\n",
		"a: &x {b: *x}\n",
		"a: &x\n  b:\n    c: *x\n",
		"a: &x {<<: *x}\n",
	} {
		mustRefuse(t, YAML, src, Limits{}, "MS-900", RefuseCycle)
	}
	// a repeated alias that is not a cycle is fine
	mustParse(t, YAML, "a: &x [1]\nb: [*x, *x]\n", Limits{})
}

func TestStringsCut(t *testing.T) {
	long := strings.Repeat("é", 20) // 40 bytes
	lim := Limits{MaxString: 15}
	for f, src := range map[Format]string{
		JSON: `{"k":"` + long + `"}`, JSON5: `{k:'` + long + `'}`, YAML: "k: " + long + "\n",
		TOML: "k = '" + long + "'\n", Env: "k=" + long + "\n", CSV: "k\n" + long + "\n",
	} {
		tr := mustParse(t, f, src, lim)
		var n *Node
		tr.Root.Walk(func(_ string, x *Node) bool {
			if x.Kind == String {
				n = x
			}
			return true
		})
		if n == nil || !n.Cut || n.Value != strings.Repeat("é", 7) {
			t.Errorf("%s: cut value %+v", f, n)
		}
		if hasNote(tr, NoteCut) == nil {
			t.Errorf("%s: cut not noted", f)
		}
	}
	// a long number text is cut too
	for f, src := range map[Format]string{JSON: strings.Repeat("9", 40), JSON5: strings.Repeat("9", 40), YAML: strings.Repeat("9", 40)} {
		if n := mustParse(t, f, src, lim).Root; n.Kind != Number || !n.Cut || len(n.Value) != 15 {
			t.Errorf("%s: number not cut: %+v", f, n)
		}
	}
	// a long key is cut too
	tr := mustParse(t, JSON, `{"`+strings.Repeat("k", 40)+`":1}`, lim)
	if len(tr.Root.Entries[0].Key) != 15 {
		t.Errorf("key not cut: %d", len(tr.Root.Entries[0].Key))
	}
	// default limit: 1 MiB passes whole, one byte more is cut
	exact := strings.Repeat("a", DefaultString)
	if n := mustParse(t, JSON, `"`+exact+`"`, Limits{}).Root; n.Cut || len(n.Value) != DefaultString {
		t.Error("a string at the limit was cut")
	}
	if n := mustParse(t, JSON, `"`+exact+`a"`, Limits{}).Root; !n.Cut || len(n.Value) != DefaultString {
		t.Error("a string over the limit was not cut")
	}
}

func TestNodeBudget(t *testing.T) {
	list := "[" + strings.Repeat("1,", 99) + "1]"
	for _, f := range []Format{JSON, JSON5, YAML} {
		tr := mustParse(t, f, list, Limits{MaxNodes: 101})
		if tr.Stats.Nodes != 101 {
			t.Errorf("%s: nodes %d", f, tr.Stats.Nodes)
		}
		mustRefuse(t, f, list, Limits{MaxNodes: 100}, "MS-900", RefuseBudget)
	}
	mustRefuse(t, TOML, "a = "+list+"\n", Limits{MaxNodes: 101}, "MS-900", RefuseBudget)
	mustRefuse(t, CSV, "a\n"+strings.Repeat("x\n", 60), Limits{MaxNodes: 100}, "MS-900", RefuseBudget)
	mustRefuse(t, Env, strings.Repeat("A=x\n", 100), Limits{MaxNodes: 100}, "MS-900", RefuseBudget)
}

func TestTimeLimit(t *testing.T) {
	big := "[" + strings.Repeat("1,", 5000) + "1]"
	for _, f := range []Format{JSON, JSON5, YAML, TOML, Env} {
		src := big
		switch f {
		case TOML:
			src = "a = " + big + "\n"
		case Env:
			src = strings.Repeat("A=1\n", 5000)
		}
		c := &clock.Stepped{Start: time.Unix(0, 0), Step: 100 * time.Millisecond}
		mustRefuse(t, f, src, Limits{Clock: c, MaxTime: 2 * time.Second}, "MS-900", RefuseTime)
		// a clock that does not move never stops the reader
		mustParse(t, f, src, Limits{Clock: clock.FromEpoch(0), MaxTime: time.Nanosecond})
	}
}

func TestTooLarge(t *testing.T) {
	data := `{"a":"` + strings.Repeat("x", 100) + `"}`
	for _, f := range []Format{JSON, YAML, TOML, Env, CSV, JSON5, FrontMatter} {
		mustRefuse(t, f, data, Limits{MaxBytes: 50}, "MS-902", RefuseTooLarge)
	}
	if ConfigLimits(nil).MaxBytes != 2<<20 || WorkflowLimits(nil).MaxBytes != 8<<20 || InstructionLimits(nil).MaxBytes != 64<<10 {
		t.Error("named limits changed")
	}
}

func TestSyntaxRefusals(t *testing.T) {
	for f, srcs := range map[Format][]string{
		JSON:  {"", "{", `{"a" 1}`, "[1,]", "{} {}", "nul", `"\x"`, "01"},
		JSON5: {"", "{", "{a:1", "[1 2]", "'open", "/* open", "{} {}", "0x", "1a", `'\1'`, "{-a:1}", "007"},
		YAML:  {"a: [1", "a: *missing\n", "a:\n\tb: 1\n"},
		TOML:  {"a = ", "[a", "a = 'x", "a = [1,", "= 1"},
		CSV:   {"a,b\n\"x", "a,b\n\"x\"y,1\n", "a,b\nx\"y,1\n"},
	} {
		for _, src := range srcs {
			res := Parse(f, []byte(src), Limits{})
			if res.Refusal == nil || res.Refusal.Rule != "MS-900" || res.Refusal.Reason != RefuseSyntax {
				t.Errorf("%s %q: %+v", f, src, res.Refusal)
			}
		}
	}
	mustRefuse(t, Format("ini"), "a=1", Limits{}, "MS-900", RefuseSyntax)
}

func TestJSON5Grammar(t *testing.T) {
	tr := mustParse(t, JSON5, `{
		// line
		unquoted: 'single \'q\'', "dq": "a\
b", hex: 0xFF, inf: -Infinity, nan: NaN, lead: .5, trail: 5., plus: +1,
		esc: '\x41\u0042\uD83D\uDE00\0', $id_1: null, \u0061b: 1,
	}`, Limits{})
	for ptr, want := range map[string]string{
		"/unquoted": "single 'q'", "/dq": "ab", "/hex": "0xFF", "/inf": "-Infinity", "/nan": "NaN",
		"/lead": ".5", "/trail": "5.", "/plus": "+1", "/esc": "AB\U0001F600\x00",
	} {
		if n := tr.Root.At(ptr); n == nil || n.Value != want {
			t.Errorf("%s = %+v, want %q", ptr, n, want)
		}
	}
	if !tr.Root.Has("$id_1") || !tr.Root.Has("ab") {
		t.Errorf("identifier keys: %v", tr.Root.Keys())
	}
	if n := hasNote(tr, NoteComments); n == nil || n.Line != 2 {
		t.Errorf("comment note %+v", n)
	}
	// a lone surrogate becomes U+FFFD, it does not stop the read
	if v := mustParse(t, JSON5, `'\uD800x'`, Limits{}).Root.Value; v != "\uFFFDx" {
		t.Errorf("lone surrogate %q", v)
	}
}

func TestYAMLScalarsAndNotes(t *testing.T) {
	tr := mustParse(t, YAML, "a: yes\nb: True\nc: 0x1F\nd: '1'\ne:\nf: .inf\n? [x, y]\n: z\n---\nsecond: 1\n", Limits{})
	if n := tr.Root.Get("a"); n.Kind != String {
		t.Errorf("yes is %s; YAML 1.2 reads it as a string", n.Kind)
	}
	if v, ok := tr.Root.Get("b").Truth(); !ok || !v {
		t.Error("True is not a bool")
	}
	if n := tr.Root.Get("c"); n.Kind != Number || n.Value != "0x1F" {
		t.Errorf("c = %+v", n)
	}
	if n := tr.Root.Get("d"); n.Kind != String {
		t.Error("a quoted number is a string")
	}
	if n := tr.Root.Get("e"); n.Kind != Null {
		t.Error("empty value is null")
	}
	if tr.Root.Get("f").Kind != Number {
		t.Error(".inf is a number")
	}
	if hasNote(tr, NoteComplexKey) == nil || hasNote(tr, NoteMoreDocuments) == nil {
		t.Errorf("notes %+v", tr.Notes)
	}
	if mustParse(t, YAML, "", Limits{}).Root.Kind != Null {
		t.Error("an empty YAML file is null")
	}
}

func TestFrontMatter(t *testing.T) {
	src := "---\nname: demo-skill\ndescription: made up\n...\n# Title\nbody text\n"
	res, body := ReadFrontMatter([]byte(src), InstructionLimits(nil))
	if res.Refusal != nil || string(body) != "# Title\nbody text\n" {
		t.Fatalf("%+v body %q", res.Refusal, body)
	}
	if v, _ := res.Tree.Root.Get("name").Str(); v != "demo-skill" {
		t.Errorf("name %q", v)
	}
	res, body = ReadFrontMatter([]byte("# No front matter\n"), Limits{})
	if res.Tree == nil || hasNote(res.Tree, NoteNoFrontMatter) == nil || len(res.Tree.Root.Entries) != 0 || string(body) != "# No front matter\n" {
		t.Errorf("no front matter: %+v", res)
	}
	res, _ = ReadFrontMatter([]byte("---\nname: x\n"), Limits{})
	if res.Refusal == nil || res.Refusal.Reason != RefuseSyntax {
		t.Errorf("unclosed: %+v", res.Refusal)
	}
	if tr := mustParse(t, FrontMatter, "---\n---\nbody", Limits{}); tr.Root.Kind != Map {
		t.Error("empty front matter is an empty map")
	}
	// a long instruction file is cut, not refused
	long := "---\nname: x\n---\n" + strings.Repeat("y", 200)
	res, body = ReadFrontMatter([]byte(long), Limits{MaxBytes: 100})
	if res.Refusal != nil || hasNote(res.Tree, NoteCut) == nil || len(body) != 100-len("---\nname: x\n---\n") {
		t.Errorf("long file: %+v %d", res.Refusal, len(body))
	}
	// the fence must be the first line
	if tr := mustParse(t, FrontMatter, "\n---\na: 1\n---\n", Limits{}); hasNote(tr, NoteNoFrontMatter) == nil {
		t.Error("a late fence was read as front matter")
	}
}

func TestEnvAndCSVNotes(t *testing.T) {
	tr := mustParse(t, Env, "GOOD=1\nnot a line\n1BAD=2\nOPEN=\"x\n", Limits{})
	bad := 0
	for _, n := range tr.Notes {
		if n.Reason == NoteBadLine {
			bad++
		}
	}
	if bad != 3 || len(tr.Root.Entries) != 1 {
		t.Errorf("bad lines %d entries %d", bad, len(tr.Root.Entries))
	}
	c := mustParse(t, CSV, "a,b\n1,2,3\n4\n", Limits{})
	if n := c.Root.Items[0].Get("3"); n == nil || hasNote(c, NoteRaggedRow) == nil {
		t.Errorf("ragged row: %+v", c.Root.Items[0])
	}
	if mustParse(t, CSV, "", Limits{}).Root.Kind != List {
		t.Error("empty CSV is an empty list")
	}
	d := mustParse(t, CSV, "a,a\n1,2\n", Limits{})
	if !d.Root.Items[0].Ambiguous("a") || hasNote(d, NoteDuplicateKey) == nil {
		t.Error("repeated CSV header not ambiguous")
	}
}

func TestTreeAPI(t *testing.T) {
	tr := mustParse(t, JSON, `{"a/b": {"~t": [10, {"x": true}]}, "s": "v"}`, Limits{})
	if n := tr.Root.At("/a~1b/~0t/1/x"); n == nil || n.Kind != Bool {
		t.Errorf("At escaped: %+v", n)
	}
	for _, p := range []string{"a", "/missing", "/a~1b/~0t/2", "/a~1b/~0t/01", "/a~1b/~0t/-1", "/s/x"} {
		if tr.Root.At(p) != nil {
			t.Errorf("At(%q) found something", p)
		}
	}
	if tr.Root.At("") != tr.Root {
		t.Error("At(\"\") is the root")
	}
	var ptrs []string
	tr.Root.Walk(func(p string, _ *Node) bool { ptrs = append(ptrs, p); return p != "/a~1b/~0t" })
	if strings.Join(ptrs, " ") != " /a~1b /a~1b/~0t /s" {
		t.Errorf("Walk %q", ptrs)
	}
	if _, ok := tr.Root.Get("s").Truth(); ok {
		t.Error("a string is not a bool")
	}
	if _, ok := tr.Root.Str(); ok || tr.Root.Get("s").Get("x") != nil || tr.Root.Get("s").Keys() != nil {
		t.Error("map/scalar confusion")
	}
	if Equal(mustParse(t, JSON, `{"a":1,"a":2}`, Limits{}).Root, mustParse(t, JSON, `{"a":2,"a":1}`, Limits{}).Root) {
		t.Error("repeated keys in a different order are not equal")
	}
	if Equal(mustParse(t, JSON, `{"a":1,"a":1}`, Limits{}).Root, mustParse(t, JSON, `{"a":1}`, Limits{}).Root) ||
		Equal(mustParse(t, JSON, `{"a":1}`, Limits{}).Root, mustParse(t, JSON, `{"a":1,"a":1}`, Limits{}).Root) {
		t.Error("a repeated key is not the same as one key")
	}
	if !Equal(mustParse(t, JSON, `1.0`, Limits{}).Root, mustParse(t, JSON, `1`, Limits{}).Root) {
		t.Error("1.0 and 1 are the same number")
	}
	if Equal(mustParse(t, JSON, `"1"`, Limits{}).Root, mustParse(t, JSON, `1`, Limits{}).Root) {
		t.Error("a string is not a number")
	}
	for k := Null; k <= Map; k++ {
		if k.String() == "" {
			t.Error("kind without a name")
		}
	}
}

// TestLibraryMemoryBounded: yaml.v3 and go-toml build their whole tree before
// ours can count it, so a file of many tiny values must be refused before
// either library runs (about 1 GiB in yaml.v3 for this input otherwise).
func TestLibraryMemoryBounded(t *testing.T) {
	items := (8 << 20) / 2
	for f, src := range map[Format]string{
		YAML: "[" + strings.Repeat("a,", items-2) + "a]",
		TOML: "a = [" + strings.Repeat("1,", items-8) + "1]",
	} {
		data := []byte(src)
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		res := Parse(f, data, WorkflowLimits(nil))
		runtime.ReadMemStats(&after)
		if res.Refusal == nil || res.Refusal.Reason != RefuseBudget {
			t.Fatalf("%s: %+v", f, res.Refusal)
		}
		if used := after.TotalAlloc - before.TotalAlloc; used > 64<<20 {
			t.Errorf("%s: %d MiB allocated before the refusal", f, used>>20)
		}
	}
}

func TestLineCursorMatchesPosition(t *testing.T) {
	data := []byte("a\nbb\n\nccc\nd")
	var c lineCursor
	for _, off := range []int{0, 1, 2, 3, 5, 6, 9, 10, 11, 4, 0, 11, 99, -1} {
		wl, wc := position(data, off)
		if gl, gc := c.at(data, off); gl != wl || gc != wc {
			t.Errorf("offset %d: %d:%d, want %d:%d", off, gl, gc, wl, wc)
		}
	}
}
