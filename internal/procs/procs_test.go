package procs

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

var update = flag.Bool("update", false, "rewrite the golden files")

type shown struct {
	Entries []shownEntry
	Counts  Counts
}

type shownEntry struct {
	Line      int
	PID       uint32
	User, Exe string
	Args      []string
}

func show(l List) shown {
	s := shown{Counts: l.Counts}
	for _, e := range l.Entries {
		se := shownEntry{Line: e.Line, PID: e.PID, User: e.User.Raw(), Exe: e.Exe.Raw()}
		for _, a := range e.Args {
			se.Args = append(se.Args, a.Raw())
		}
		s.Entries = append(s.Entries, se)
	}
	return s
}

func TestGoldenLists(t *testing.T) {
	files, _ := filepath.Glob("testdata/*.txt")
	more, _ := filepath.Glob("testdata/*.jsonl")
	for _, f := range append(files, more...) {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := json.MarshalIndent(show(Parse(raw)), "", " ")
		got = append(got, '\n')
		golden := strings.TrimSuffix(f, filepath.Ext(f)) + ".golden.json"
		if *update {
			if err := os.WriteFile(golden, got, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(golden)
		if err != nil || !bytes.Equal(want, got) {
			t.Errorf("%s differs from %s (go test -update rewrites it):\n%s", f, golden, got)
		}
	}
}

func rec(pid int, user, cmd string) string { return strconv.Itoa(pid) + " " + user + " " + cmd }

func TestTextFormat(t *testing.T) {
	l := Parse([]byte("  12  alice  /usr/bin/x  -a  b\t c \n\n34 bob y\r\n"))
	s := show(l)
	if len(s.Entries) != 2 || s.Entries[0].Line != 1 || s.Entries[0].PID != 12 || s.Entries[0].User != "alice" ||
		strings.Join(s.Entries[0].Args, "|") != "/usr/bin/x|-a|b|c" || s.Entries[1].Line != 3 || s.Entries[1].User != "bob" {
		t.Fatalf("%+v", s)
	}
	if l.Counts != (Counts{}) {
		t.Fatalf("counts %+v", l.Counts)
	}
}

func TestTextRefusals(t *testing.T) {
	for name, line := range map[string]string{
		"header":        "PID USER COMMAND",
		"no user":       "12",
		"no command":    "12 alice",
		"pid zero":      "0 alice x",
		"leading zero":  "012 alice x",
		"pid too big":   "4294967296 alice x",
		"pid negative":  "-1 alice x",
		"pid letters":   "1a alice x",
		"user too long": rec(1, strings.Repeat("u", MaxUserBytes+1), "x"),
		"comment":       "# a comment",
		"brace":         "{",
	} {
		l := Parse([]byte(line + "\n"))
		if len(l.Entries) != 0 || l.Counts.Unreadable != 1 {
			t.Errorf("%s: %+v", name, l)
		}
	}
	if l := Parse([]byte(rec(4294967295, "u", "x"))); len(l.Entries) != 1 {
		t.Errorf("largest pid: %+v", l)
	}
}

func TestJSONFormat(t *testing.T) {
	l := Parse([]byte(`{"pid":5,"user":"alice","exe":"/bin/x","args":["x","-y"]}
{"pid":6,"user":"CORP\\bob","cmdline":"\"C:\\Program Files\\n.exe\" a  \"b c\" \"\""}
{"pid":7,"user":null,"exe":"/bin/z","cmdline":null,"args":null}
{"pid":8,"exe":"/bin/w","extra":1,"more":2}
`))
	s := show(l)
	if len(s.Entries) != 4 {
		t.Fatalf("%+v", s)
	}
	if got := strings.Join(s.Entries[1].Args, "|"); got != `C:\Program Files\n.exe|a|b c|` || s.Entries[1].User != `CORP\bob` {
		t.Errorf("cmdline: %q", got)
	}
	if s.Entries[2].User != "" || s.Entries[3].Exe != "/bin/w" || l.Counts.UnknownKeys != 1 {
		t.Errorf("%+v %+v", s.Entries[2:], l.Counts)
	}
}

func TestJSONRefusals(t *testing.T) {
	for name, line := range map[string]string{
		"not an object":      `[1]`,
		"broken":             `{"pid":1,`,
		"two values":         `{"pid":1,"exe":"x"} {"pid":2,"exe":"y"}`,
		"no pid":             `{"exe":"x"}`,
		"null pid":           `{"pid":null,"exe":"x"}`,
		"string pid":         `{"pid":"1","exe":"x"}`,
		"float pid":          `{"pid":1.5,"exe":"x"}`,
		"exponent pid":       `{"pid":1e2,"exe":"x"}`,
		"negative pid":       `{"pid":-3,"exe":"x"}`,
		"repeated key":       `{"pid":1,"pid":2,"exe":"x"}`,
		"repeated exe":       `{"pid":1,"exe":"x","exe":"y"}`,
		"args and cmdline":   `{"pid":1,"args":["x"],"cmdline":"x"}`,
		"neither":            `{"pid":1,"user":"u"}`,
		"args not a list":    `{"pid":1,"args":"x"}`,
		"arg not a string":   `{"pid":1,"args":["x",2]}`,
		"user not a string":  `{"pid":1,"user":4,"exe":"x"}`,
		"empty user":         `{"pid":1,"user":"","exe":"x"}`,
		"empty exe":          `{"pid":1,"exe":""}`,
		"NUL in a string":    `{"pid":1,"exe":"x\u0000y"}`,
		"bidi in a string":   `{"pid":1,"exe":"x\u202ey"}`,
		"braille blank":      `{"pid":1,"args":["x\u2800"]}`,
		"CR in a string":     `{"pid":1,"args":["x\ry"]}`,
		"newline in a user":  `{"pid":1,"user":"a\nb","exe":"x"}`,
		"lone surrogate":     `{"pid":1,"exe":"x\ud800"}`,
		"deep":               `{"pid":1,"exe":"x","k":[[[[[[[[1]]]]]]]]}`,
		"user too long":      `{"pid":1,"exe":"x","user":"` + strings.Repeat("u", MaxUserBytes+1) + `"}`,
		"cmdline with a NUL": `{"pid":1,"cmdline":"a\u0000b"}`,
	} {
		l := Parse([]byte(line + "\n"))
		if len(l.Entries) != 0 || l.Counts.Unreadable != 1 {
			t.Errorf("%s: %+v", name, l)
		}
	}
}

// hostile is text that no record may carry: the line is refused whole.
var hostile = map[string]string{
	"NUL":              "1 alice /bin/a\x00b",
	"invalid UTF-8":    "1 alice /bin/a\xffb",
	"CR inside":        "1 alice /bin/a\rb",
	"bidi override":    "1 alice /bin/a\u202eb",
	"bidi isolate":     "1 alice /bin/a\u2066b",
	"zero width space": "1 alice /bin/a\u200bb",
	"BOM inside":       "1 alice /bin/a\ufeffb",
	"braille blank":    "1 alice /bin/a\u2800b",
	"null notehead":    "1 alice /bin/a\U0001d159b",
	"tag character":    "1 alice /bin/a\U000e0041b",
	"variation select": "1 alice /bin/a\ufe0fb",
	"no-break space":   "1 alice /bin/a\u00a0b",
	"ideographic sp":   "1 alice /bin/a\u3000b",
	"escape":           "1 alice /bin/a\x1b[31mb",
	"DEL":              "1 alice /bin/a\x7fb",
	"C1 control":       "1 alice /bin/a\u0085b",
	"form feed":        "1 alice /bin/a\x0cb",
	"vertical tab":     "1 alice /bin/a\x0bb",
}

func TestHostileTextIsRefused(t *testing.T) {
	for name, line := range hostile {
		l := Parse([]byte(line + "\n" + rec(2, "alice", "/bin/ok") + "\n"))
		if len(l.Entries) != 1 || l.Entries[0].PID != 2 || l.Entries[0].Line != 2 || l.Counts.Unreadable != 1 {
			t.Errorf("%s: %+v", name, show(l))
		}
	}
}

func TestAByteOrderMarkAtTheStartIsDropped(t *testing.T) {
	l := Parse([]byte("\xef\xbb\xbf1 a /x\n2 b /y\n"))
	if len(l.Entries) != 2 || l.Entries[0].Line != 1 || l.Counts.Unreadable != 0 {
		t.Fatalf("%+v", show(l))
	}
	if p := Prepare([]byte("\xef\xbb\xbf1 a /x\n")); string(p.Text) != "1 a /x\n" {
		t.Fatalf("%q", p.Text)
	}
	if l := Parse([]byte("1 a /x\n\xef\xbb\xbf2 b /y\n")); len(l.Entries) != 1 || l.Counts.Unreadable != 1 {
		t.Fatalf("a mark inside the list: %+v", show(l))
	}
}

func TestACRAtTheEndOfALineIsALineEnding(t *testing.T) {
	l := Parse([]byte("1 a /x\r\n2 b /y\r\n"))
	if len(l.Entries) != 2 || l.Counts.Unreadable != 0 || l.Entries[0].Args[0].Raw() != "/x" {
		t.Fatalf("%+v", show(l))
	}
}

func TestLimits(t *testing.T) {
	t.Run("line length", func(t *testing.T) {
		long := rec(1, "a", "/x "+strings.Repeat("y", MaxLineBytes))
		l := Parse([]byte(long + "\n" + rec(2, "a", "/x") + "\n"))
		if len(l.Entries) != 1 || l.Counts.LongLines != 1 || l.Entries[0].Line != 2 {
			t.Fatalf("%+v", show(l))
		}
		exact := rec(3, "a", "/"+strings.Repeat("y", MaxLineBytes-len("3 a /")))
		if len(exact) != MaxLineBytes {
			t.Fatalf("test line is %d bytes", len(exact))
		}
		if l := Parse([]byte(exact + "\n")); len(l.Entries) != 1 {
			t.Fatalf("a line at the limit was refused: %+v", l.Counts)
		}
		if l := Parse([]byte(exact + "y\n")); len(l.Entries) != 0 || l.Counts.LongLines != 1 {
			t.Fatalf("a line over the limit was read: %+v", l.Counts)
		}
	})
	t.Run("lines", func(t *testing.T) {
		var b strings.Builder
		for i := range MaxLines + 30 {
			b.WriteString(rec(i+1, "a", "/x") + "\n")
		}
		l := Parse([]byte(b.String()))
		if l.Counts.CutLines != 30 || l.Counts.CutBytes == 0 || len(l.Entries) != MaxEntries || l.Counts.OverEntries != MaxLines-MaxEntries {
			t.Fatalf("%+v", l.Counts)
		}
	})
	t.Run("bytes", func(t *testing.T) {
		line := rec(1, "a", "/x "+strings.Repeat("y", 4000)) + "\n"
		raw := []byte(strings.Repeat(line, MaxBytes/len(line)+5))
		kept, left, lines := Cut(raw)
		if len(kept) > MaxBytes || left != len(raw)-len(kept) || lines < 5 || kept[len(kept)-1] != '\n' {
			t.Fatalf("kept %d left %d lines %d", len(kept), left, lines)
		}
	})
	t.Run("entries", func(t *testing.T) {
		var b strings.Builder
		for i := range MaxEntries + 7 {
			b.WriteString(rec(i+1, "a", "/x") + "\n")
		}
		l := Parse([]byte(b.String()))
		if len(l.Entries) != MaxEntries || l.Counts.OverEntries != 7 {
			t.Fatalf("%d entries, %+v", len(l.Entries), l.Counts)
		}
	})
	t.Run("args", func(t *testing.T) {
		text := rec(1, "a", "/x"+strings.Repeat(" a", MaxArgs+10))
		js := `{"pid":2,"exe":"/x","args":["x"` + strings.Repeat(`,"a"`, MaxArgs+10) + `]}`
		l := Parse([]byte(text + "\n" + js + "\n"))
		if len(l.Entries) != 2 || l.Counts.ArgsCut != 2 || len(l.Entries[0].Args) != MaxArgs || len(l.Entries[1].Args) != MaxArgs {
			t.Fatalf("%+v", l.Counts)
		}
	})
	t.Run("a million blank lines", func(t *testing.T) {
		l := Parse([]byte(strings.Repeat("\n", 1<<20)))
		if len(l.Entries) != 0 || l.Counts.CutLines == 0 {
			t.Fatalf("%+v", l.Counts)
		}
	})
	t.Run("one line of 4 MiB without a line feed", func(t *testing.T) {
		l := Parse([]byte(strings.Repeat("a", MaxBytes)))
		if len(l.Entries) != 0 || l.Counts.LongLines != 1 {
			t.Fatalf("%+v", l.Counts)
		}
	})
	t.Run("deep nesting in a line", func(t *testing.T) {
		l := Parse([]byte(`{"pid":1,"exe":"/x","k":` + strings.Repeat("[", 4000) + strings.Repeat("]", 4000) + "}\n"))
		if len(l.Entries) != 0 || l.Counts.Unreadable != 1 {
			t.Fatalf("%+v", l.Counts)
		}
	})
}

func TestDuplicatePIDs(t *testing.T) {
	same := Parse([]byte(rec(5, "a", "/x") + "\n" + rec(5, "a", "/x") + "\n" + rec(6, "a", "/y") + "\n"))
	if len(same.Entries) != 2 || same.Entries[0].Line != 1 || same.Counts.DuplicatePID != 1 {
		t.Fatalf("identical repeat: %+v %+v", show(same), same.Counts)
	}
	diff := Parse([]byte(rec(5, "a", "/x") + "\n" + rec(6, "a", "/y") + "\n" + rec(5, "a", "/z") + "\n" + rec(5, "b", "/x") + "\n"))
	if len(diff.Entries) != 1 || diff.Entries[0].PID != 6 || diff.Counts.DuplicatePID != 3 {
		t.Fatalf("conflicting repeat: %+v %+v", show(diff), diff.Counts)
	}
	// the same list in the other order gives the same answer
	rev := Parse([]byte(rec(5, "b", "/x") + "\n" + rec(5, "a", "/z") + "\n" + rec(6, "a", "/y") + "\n" + rec(5, "a", "/x") + "\n"))
	if len(rev.Entries) != 1 || rev.Entries[0].PID != 6 {
		t.Fatalf("order decided: %+v", show(rev))
	}
}

func TestThousandsOfEntries(t *testing.T) {
	var b strings.Builder
	for i := range 5000 {
		b.WriteString(rec(i+1, "u"+strconv.Itoa(i%7), "/opt/p"+strconv.Itoa(i)+"/bin/run --id "+strconv.Itoa(i)) + "\n")
	}
	l := Parse([]byte(b.String()))
	if len(l.Entries) != 5000 || l.Counts != (Counts{}) {
		t.Fatalf("%d entries, %+v", len(l.Entries), l.Counts)
	}
}

func TestPlaceholdersCountAsTheirReason(t *testing.T) {
	l := Parse([]byte("#long\n#text\n#other\n" + rec(1, "a", "/x") + "\n"))
	if len(l.Entries) != 1 || l.Entries[0].Line != 4 || l.Counts.LongLines != 1 || l.Counts.Unreadable != 2 {
		t.Fatalf("%+v %+v", show(l), l.Counts)
	}
}

func TestPrepare(t *testing.T) {
	raw := rec(1, "a", "/x") + "\r\n\r\n" + rec(2, "a", "/x\x00") + "\n" + rec(3, "a", "/x "+strings.Repeat("y", MaxLineBytes)) + "\n" + rec(4, "a", "/y")
	p := Prepare([]byte(raw))
	want := rec(1, "a", "/x") + "\n\n#text\n#long\n" + rec(4, "a", "/y") + "\n"
	if string(p.Text) != want || p.Seen.LongLines != 1 || p.Seen.Unreadable != 1 || p.Left != 0 {
		t.Fatalf("%q\n%+v", p.Text, p)
	}
	got, from := Parse(p.Text), Parse([]byte(raw))
	if string(show(got).Entries[1].Args[0]) != "/y" || len(got.Entries) != len(from.Entries) {
		t.Fatalf("%+v %+v", show(got), show(from))
	}
	if from.Counts != got.Counts {
		t.Fatalf("counts differ: %+v %+v", from.Counts, got.Counts)
	}
}

func TestNotesCarryCountsAndNothingFromTheList(t *testing.T) {
	const marker = "ZZMARKER"
	c := Counts{CutBytes: 5, CutLines: 2, LongLines: 3, Unreadable: 4, OverEntries: 6, DuplicatePID: 7, ArgsCut: 8, UnknownKeys: 9}
	notes := Notes("src_x", c, MatchCounts{NoPath: 10, Ambiguous: 11})
	if len(notes) != 9 {
		t.Fatalf("%d notes", len(notes))
	}
	reasons := map[string]bool{}
	for _, n := range notes {
		reasons[n.Reason] = true
		if n.Rule != "MS-900" || n.Source != "src_x" || n.Path.Raw() != Path || strings.Contains(n.Message.Raw(), marker) {
			t.Errorf("%+v", n)
		}
	}
	if len(reasons) != 9 {
		t.Errorf("reasons repeat: %v", reasons)
	}
	if len(Notes("src_x", Counts{}, MatchCounts{})) != 0 {
		t.Error("a clean list raised notes")
	}
	for _, n := range Notes("s", Counts{Unreadable: 4}, MatchCounts{}) {
		if !strings.Contains(n.Message.Raw(), "4 lines") {
			t.Errorf("count missing: %q", n.Message.Raw())
		}
	}
	var _ model.Text // the message is a model.Text, never a bare string
}

func FuzzParse(f *testing.F) {
	seeds, _ := filepath.Glob("testdata/*")
	for _, s := range seeds {
		if b, err := os.ReadFile(s); err == nil && !strings.HasSuffix(s, ".json") {
			f.Add(b)
		}
	}
	for _, s := range hostile {
		f.Add([]byte(s))
	}
	f.Add([]byte(`{"pid":1,"args":["a"],"k":{"pid":2}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		l := Parse(data)
		if len(l.Entries) > MaxEntries {
			t.Fatalf("%d entries", len(l.Entries))
		}
		last, pids := 0, map[uint32]bool{}
		for _, e := range l.Entries {
			if e.Line <= last || e.PID == 0 || pids[e.PID] || len(e.Args) > MaxArgs || (e.Exe.IsZero() && len(e.Args) == 0) {
				t.Fatalf("bad entry %+v", show(l))
			}
			last, pids[e.PID] = e.Line, true
			for _, s := range append([]model.Text{e.User, e.Exe}, e.Args...) {
				if unsafeText([]byte(s.Raw())) {
					t.Fatalf("unsafe text kept: %q", s.Raw())
				}
			}
		}
		p := Prepare(data)
		if len(p.Text) > MaxBytes+MaxLines {
			t.Fatalf("prepared text is %d bytes", len(p.Text))
		}
		again := Parse(p.Text)
		if string(Prepare(p.Text).Text) != string(p.Text) {
			t.Fatal("Prepare is not stable")
		}
		a, b := show(l), show(again)
		a.Counts.CutBytes, b.Counts.CutBytes, a.Counts.CutLines, b.Counts.CutLines = 0, 0, 0, 0
		ja, _ := json.Marshal(a)
		jb, _ := json.Marshal(b)
		if string(ja) != string(jb) {
			t.Fatalf("Prepare changed the reading:\n%s\n%s", ja, jb)
		}
	})
}
