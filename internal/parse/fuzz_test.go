package parse

import (
	"encoding/json"
	"testing"
	"unicode/utf8"
)

// Small limits so the fuzzer reaches every bound quickly.
var fuzzLim = Limits{MaxBytes: 64 << 10, MaxDepth: 16, MaxNodes: 4000, MaxAliases: 40, MaxString: 200}

// check holds for every reader: a tree or a refusal, never both, never a
// recovered panic, every count within its limit, every string valid UTF-8
// and no longer than the limit, and the same answer twice.
func check(t *testing.T, f Format, data []byte) *Tree {
	t.Helper()
	res := Parse(f, data, fuzzLim)
	if (res.Tree == nil) == (res.Refusal == nil) {
		t.Fatalf("tree %v refusal %v", res.Tree, res.Refusal)
	}
	if r := res.Refusal; r != nil {
		if r.Reason == RefuseInternal {
			t.Fatalf("reader panicked on %q", data)
		}
		if r.Rule != "MS-900" && !(r.Rule == "MS-902" && len(data) > fuzzLim.MaxBytes) {
			t.Fatalf("refusal %s/%s", r.Rule, r.Reason)
		}
		again := Parse(f, data, fuzzLim)
		if again.Refusal == nil || again.Refusal.Reason != r.Reason {
			t.Fatalf("not deterministic: %v then %v", r, again.Refusal)
		}
		return nil
	}
	tr := res.Tree
	s := tr.Stats
	if s.Depth > fuzzLim.MaxDepth || s.Nodes > fuzzLim.MaxNodes || s.Aliases > fuzzLim.MaxAliases {
		t.Fatalf("stats over the limits: %+v", s)
	}
	walked := 0
	tr.Root.Walk(func(_ string, n *Node) bool {
		walked++
		if !utf8.ValidString(n.Value) || len(n.Value) > fuzzLim.MaxString {
			t.Fatalf("value %q", n.Value)
		}
		for _, e := range n.Entries {
			if !utf8.ValidString(e.Key) || len(e.Key) > fuzzLim.MaxString {
				t.Fatalf("key %q", e.Key)
			}
		}
		return true
	})
	if walked > s.Nodes {
		t.Fatalf("walked %d nodes, counted %d", walked, s.Nodes)
	}
	if again := Parse(f, data, fuzzLim); again.Tree == nil || !Equal(tr.Root, again.Tree.Root) {
		t.Fatal("not deterministic")
	}
	return tr
}

func seeds(f *testing.F, fm Format) {
	for _, s := range seedCorpus[fm] {
		f.Add([]byte(s))
	}
}

func FuzzParseJSON(f *testing.F) {
	seeds(f, JSON)
	f.Fuzz(func(t *testing.T, data []byte) {
		tr := check(t, JSON, data)
		// what the standard library calls valid JSON is not refused for syntax
		if tr == nil && json.Valid(data) {
			if r := Parse(JSON, data, fuzzLim).Refusal; r.Reason == RefuseSyntax {
				t.Fatalf("valid JSON refused: %q", data)
			}
		}
	})
}

func FuzzParseJSON5(f *testing.F) {
	seeds(f, JSON5)
	seeds(f, JSON)
	f.Fuzz(func(t *testing.T, data []byte) {
		check(t, JSON5, data)
		// JSON5 is a superset of JSON: the same file gives the same tree
		if j := Parse(JSON, data, fuzzLim); j.Tree != nil {
			j5 := Parse(JSON5, data, fuzzLim)
			if j5.Tree == nil || !Equal(j.Tree.Root, j5.Tree.Root) {
				t.Fatalf("JSON and JSON5 differ on %q: %v", data, j5.Refusal)
			}
		}
	})
}

func FuzzParseYAML(f *testing.F) {
	seeds(f, YAML)
	f.Fuzz(func(t *testing.T, data []byte) {
		check(t, YAML, data)
		check(t, FrontMatter, append([]byte("---\n"), append(data, "\n---\n"...)...))
	})
}

func FuzzParseTOML(f *testing.F) {
	seeds(f, TOML)
	f.Fuzz(func(t *testing.T, data []byte) {
		check(t, TOML, data)
		check(t, Env, data)
		check(t, CSV, data)
	})
}

// seedCorpus seeds the fuzzers; testdata/fuzz holds the committed corpus,
// which go test replays on every run.
var seedCorpus = map[Format][]string{
	JSON: {
		`{"mcpServers": {"demo": {"command": "npx", "args": ["-y", "made-up-server"]}}}`,
		`{"a": 1, "a": 2}`,
		"\xEF\xBB\xBF{\"bom\": true}",
		"{\r\n  \"crlf\": [1, 2]\r\n}",
		"{\"bad\": \"\xff\xfe\"}",
		`"\uD800\uDC00\uD800"`,
		`[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]`,
		`{"n": -0.0e+10, "big": 123456789012345678901234567890}`,
		`[1,]`, `{} {}`, ``, `nul`,
	},
	JSON5: {
		"// c\n{unquoted: 'single', trailing: [1, 2,], hex: 0xFF, inf: -Infinity, nan: NaN,}",
		"/* open",
		`{a: 1, a: 2}`,
		`'\x41\u0042\0\
'`,
		`{\u0061b: .5, $_: +5.}`,
		"[\u2028\u00a0\ufeff1]",
		`{-a: 1}`, `'\1'`, `0x`, `1a`,
	},
	YAML: {
		"on:\n  push:\n    branches: [main]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
		"a0: &a0 [x, x, x, x, x, x, x, x, x]\na1: &a1 [*a0, *a0, *a0, *a0, *a0, *a0, *a0, *a0, *a0]\na2: [*a1, *a1, *a1, *a1, *a1, *a1, *a1, *a1, *a1]\n",
		"a: &x [*x]\n",
		"a: &x {<<: *x}\n",
		"base: &b {x: 1}\nuse:\n  <<: [*b, {y: 2}]\n  x: 3\n",
		"a: 1\na: 2\n",
		"? [complex]\n: key\n",
		"a: yes\nb: 0o17\nc: .inf\nd: ~\n---\nsecond: doc\n",
		"\xEF\xBB\xBFa: \"\xff\"\r\nb: |\r\n  block\r\n",
		"- - - - - - - - - - - - - - - - - - x\n",
		"a: [1\n",
	},
	TOML: {
		"[mcp_servers.demo]\ncommand = \"npx\"\nargs = [\"-y\", \"made-up-server\"]\nenv = { MODE = \"x\" }\n",
		"a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.q = 1\n",
		"[[t]]\nx = 1\n[[t]]\nx = 2\n",
		"s = \"\"\"multi\n[not.a.header]\n\"\"\"\nl = '''lit'''\n",
		"a = [[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]\n",
		"d = 1979-05-27T07:32:00Z\nld = 1979-05-27\nlt = 07:32:00\nf = inf\nn = nan\n",
		"a = 1\na = 2\n",
		"KEY=value\nexport OTHER=\"two\nlines\"\n# comment\nBAD LINE\n",
		"account,team\nada,ops\nbo,\"dev, qa\",extra\n",
	},
}
