package scripts

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

// world is a fixture home with one project. secrets must never reach anything
// a collector writes or prints.
type world struct {
	root, home, project, key string
	secrets                  []string
}

func put(t testing.TB, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func symlink(t testing.TB, target, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

func newWorld(t testing.TB) *world {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("these tests run as an ordinary user")
	}
	root := t.TempDir()
	w := &world{root: root, home: filepath.Join(root, "home", "alice"), project: filepath.Join(root, "src", "my app")}
	secret := func(s string) string { w.secrets = append(w.secrets, s); return s }
	tok := func(shape string, n int) string { return secret(tokens.Shapes[shape].Good(n)) }
	home, project := w.home, w.project

	w.key = filepath.Join(root, "kit-acme-20270101T000000Z", "collect.key")
	put(t, w.key, strings.Repeat("k", 32))

	put(t, filepath.Join(home, ".claude", "settings.json"),
		`{"env": {"ANTHROPIC_API_KEY": "`+tok("anthropic", 1)+`", "EDITOR": "vim"}, "permissions": {"allow": ["Bash(ls)"]}}`+"\n")
	// A state file holds paths with forward slashes, on Windows too.
	at, pr := filepath.ToSlash(root), filepath.ToSlash(project)
	put(t, filepath.Join(home, ".claude.json"),
		`{"projects": {"/nowhere/first": {}}, "note": "a \"quoted\" {brace", "projects": {"`+pr+`": {"mcpServers": {}, "projects": {"/nested/no": 1}}, `+
			`"`+strings.ReplaceAll(pr, "/", `\\`)+`": {}, "`+at+`/src/a|b": {}, "`+at+`/src/ctl\u0001": {}, "`+at+`/src/q?": {}, "`+at+`/src/gone/under": {}, `+
			`"relative/nope": {}, "`+strings.Repeat("../", 32)+strings.TrimPrefix(at, "/")+`/src/relative": {}, "/not/clean/../x": {}, "`+at+`/src/gone": {}, "`+at+`/src/caf\\u00e9": {}, "`+at+`/src/./unclean": {}}, "mcpServers": {}}`+"\n")
	// A relative project is not read, nor on Unix an unclean one, though it leads to a file.
	put(t, filepath.Join(root, "src", "relative", "AGENTS.md"), "Not collected.\n")
	put(t, filepath.Join(root, "src", "unclean", "AGENTS.md"), "Not collected.\n")
	put(t, filepath.Join(root, "src", "café", "AGENTS.md"), "Speak French.\n")
	put(t, filepath.Join(project, ".mcp.json"),
		`{"mcpServers": {"x": {"url": "https://example.com/mcp", "headers": {"Authorization": "Bearer `+tok("openai-project", 3)+`"}}}}`+"\n")
	put(t, filepath.Join(project, "CLAUDE.md"), "Be careful.\r\nNo final newline: "+tok("gitlab", 4))
	put(t, filepath.Join(project, ".cursorrules"), "binary \x00 rules\n")
	put(t, filepath.Join(project, "AGENTS.md"), "")
	put(t, filepath.Join(home, ".codex", "config.toml"), "model = \"o4\"\n[mcp_servers.lab]\ncommand = \"lab\"\nenv = { GITLAB_TOKEN = \""+tok("gitlab", 5)+"\" }\n")
	put(t, filepath.Join(home, ".codex", "auth.json"),
		`{"OPENAI_API_KEY": "`+tok("openai-legacy", 6)+`", "tokens": {"id_token": "x", "list": [{"deep": 1}]}, "a\tb": null, "`+tok("github-classic", 7)+`": true, "`+strings.Repeat("n", 129)+`": 1, "caf\u00e9": -1.5e3, "q\"uo\\te": 1, 's"q': 2}`+"\n")
	pem1, pem2 := secret(tokens.Fill(40, tokens.Alpha, 11)), secret(tokens.Fill(40, tokens.Alpha, 12))
	put(t, filepath.Join(home, ".gemini", ".env"), "# comment\n\n  export GEMINI_API_KEY="+tok("google-api", 8)+"\nPEM=\""+
		tokens.Begin("")+"\n"+pem1+"=\n"+pem2+"=abc\n\\\" still=inside\n"+tokens.End("")+"\"\nSINGLE='x=y'\nbad line\n1BAD=x\nAFTER = yes\nOPEN=\"never closed\nLAST=1\n")
	put(t, filepath.Join(project, ".gemini", ".env"), "A.B-c=1\r\nexport   D=2\r\n")
	editorFiles(t, home, project, tok)
	zedAndJetBrainsFiles(t, home, project, tok)
	put(t, filepath.Join(home, ".claude", ".credentials.json"), "not json {")
	put(t, filepath.Join(home, ".claude", "skills", "deploy", "SKILL.md"), "---\nname: deploy\ndescription: ships it\n---\nRun the deploy.\n")
	skills := []string{"a b", "é", "[x]", "-dash", ".dot", "Upper"}
	dangling := "dangling-target"
	if runtime.GOOS != "windows" { // Windows has no file of these names
		skills = append(skills, `q"uote`, `back\slash`, "tab\there", "ctl\x01")
		dangling = "dangling\ttarget"
	}
	for _, name := range skills {
		dir := filepath.Join(home, ".claude", "skills", name)
		put(t, filepath.Join(dir, "SKILL.md"), "---\nname: s\n---\n")
	}
	put(t, filepath.Join(home, ".claude", "skills", "empty-dir", "other.md"), "x\n")
	put(t, filepath.Join(home, ".claude", "skills", "a-file"), "x\n")
	put(t, filepath.Join(home, ".claude", "agents", ".hidden.md"), "---\nname: h\n---\n")
	put(t, filepath.Join(home, ".claude", "agents", "one.md"), "---\nname: o\n---\n")
	symlink(t, "one.md", filepath.Join(home, ".claude", "agents", "two.md"))
	put(t, filepath.Join(home, ".claude", "plugins", "p", ".claude-plugin", "plugin.json"), "{\"name\": \"p\"}\n")
	put(t, filepath.Join(home, ".claude", "plugins", "a", "b", "c", ".claude-plugin", "plugin.json"), "{\"name\": \"c\"}\n")
	put(t, filepath.Join(home, ".claude", "CLAUDE.md"), strings.Repeat("a line of instructions\n", 4000))
	put(t, filepath.Join(home, ".codex", "AGENTS.md"), strings.Repeat("y", 70000))
	put(t, filepath.Join(project, "compose.prod.yml"), "\ufeffservices:\r\n  a:\r\n    environment:\r\n      DB_PASSWORD: "+secret("pw-"+tokens.Fill(14, tokens.Alpha, 13))+"\r\n")

	skillFolders(t, w, tok)

	// Things a collector must record or refuse, never follow or open.
	put(t, filepath.Join(home, "elsewhere.json"), "{}\n")
	symlink(t, filepath.Join(home, "elsewhere.json"), filepath.Join(home, ".cursor", "mcp.json"))
	symlink(t, dangling, filepath.Join(home, ".copilot", "config.json"))
	put(t, filepath.Join(root, "outside", "mcp.json"), "{\"outside\": true}\n")
	symlink(t, filepath.Join(root, "outside"), filepath.Join(project, ".vscode"))
	symlink(t, filepath.Join(root, "outside"), filepath.Join(home, ".codex", "skills"))
	if err := os.MkdirAll(filepath.Join(project, "GEMINI.md"), 0o700); err != nil {
		t.Fatal(err)
	}
	mkfifo(t, filepath.Join(project, "AGENTS.override.md"))
	put(t, filepath.Join(home, ".gemini", "GEMINI.md"), "locked\n")
	os.Chmod(filepath.Join(home, ".gemini", "GEMINI.md"), 0)
	put(t, filepath.Join(home, ".ssh", "id_ed25519"), "not on the allowlist "+secret(tokens.Fill(30, tokens.Alpha, 9))+"\n")
	return w
}

// editorFiles are the files of Continue and Goose. secrets.yaml is written to
// try the reading of its names: values that run over lines, look like names or
// are secrets written as names.
func editorFiles(t testing.TB, home, project string, tok func(string, int) string) {
	t.Helper()
	put(t, filepath.Join(home, ".continue", "config.yaml"), "models:\n  - name: a\n    apiKey: "+tok("gitlab", 30)+"\n")
	put(t, filepath.Join(home, ".continue", "config.ts"), "export const key = \""+tok("gitlab", 31)+"\"\n")
	put(t, filepath.Join(home, ".continue", ".env"), "TRACKER_TOKEN="+tok("gitlab", 32)+"\n")
	put(t, filepath.Join(project, ".env"), "A=1\nB="+tok("gitlab", 33)+"\n")
	put(t, filepath.Join(project, ".continue", "mcpServers", "a.yaml"), "mcpServers: [{name: a, command: a}]\n")
	goose := filepath.Join(home, ".config", "goose")
	put(t, filepath.Join(goose, "config.yaml"), "GOOSE_MODE: approve\nextensions: {a: {cmd: a, envs: {API_KEY: "+tok("gitlab", 34)+"}}}\n")
	put(t, filepath.Join(goose, "permission.yaml"), "user: {always_allow: [developer__shell]}\n")
	put(t, filepath.Join(goose, "secrets.yaml"), "\ufeff# a comment: here\r\nOPENAI_API_KEY: "+tok("openai-legacy", 35)+"\r\n"+
		"ANTHROPIC_API_KEY: \""+tok("gitlab", 36)+"\"\n\"QUOTED_KEY\": 'it''s: no key'\n'SINGLE': 1\nAFTER : yes\n"+
		"MULTI: \"first \\\" still\n  second: line\"\nPLAIN: a\n  continued\nBLOCK: |\n  inside: block\n  "+tok("gitlab", 37)+"\n"+
		"LIST:\n- a\n- b: 2\nNESTED:\n  deeper: 1\nFLOW: {a: 1,\n  b: [2,\n  3]} # c: {\nTAGGED: !!str 'one\n  two: three'\n"+
		"EMPTY:\n"+tok("github-classic", 38)+": 1\nOVER: \"first\nleak_a: x\"\nOVER2: 'first\nleak_b: x'\nOVER3: {a: 1,\nleak_c: 2}\nOVER4: [1,\nleak_d]\nLAST: 1\n")
	put(t, filepath.Join(goose, ".goosehints"), "Be brief.\n")
	put(t, filepath.Join(project, ".goosehints"), "Be brief.\n")
	put(t, filepath.Join(home, ".agents", "skills", "lint", "SKILL.md"), "---\nname: lint\n---\n")
	put(t, filepath.Join(home, ".agents", "plugins", "c", "plugin.json"), `{"name":"c"}`)
	put(t, filepath.Join(project, ".agents", "plugins", "c", "hooks", "hooks.json"), `{"hooks":{"Stop":[{"hooks":[{"command":"x"}]}]}}`)
}

// zedAndJetBrainsFiles are the files of Zed and the JetBrains AI Assistant.
// The assistant's plugin jar and XML settings are collected by name only.
func zedAndJetBrainsFiles(t testing.TB, home, project string, tok func(string, int) string) {
	t.Helper()
	put(t, filepath.Join(home, ".config", "zed", "settings.json"), "// mine\n{\"context_servers\": {\"a\": {\"command\": \"a\", \"env\": {\"API_KEY\": \""+tok("gitlab", 40)+"\"}}},}\n")
	put(t, filepath.Join(home, ".config", "zed", "AGENTS.md"), "Be brief.\n")
	put(t, filepath.Join(project, ".rules"), "Be brief.\n")
	put(t, filepath.Join(project, ".zed", "settings.json"), `{"agent_servers":{"a":{"command":"a","args":["--token","`+tok("gitlab", 41)+`"]}}}`)
	put(t, filepath.Join(home, ".jetbrains", "acp.json"), `{"agent_servers":{"a":{"command":"a","env":{"API_KEY":"`+tok("gitlab", 42)+`"}}}}`)
	put(t, filepath.Join(project, ".aiassistant", "rules", "a.md"), "Be brief.\n")
	put(t, filepath.Join(project, ".aiassistant", "rules", "go", "b.md"), "Be brief.\n")
	put(t, filepath.Join(project, ".junie", "guidelines.md"), "Be brief.\n")
	for _, base := range [][]string{{"Library", "Application Support"}, {".config"}, {".local", "share"}} {
		dir := filepath.Join(append(append([]string{home}, base...), "JetBrains", "IntelliJIdea2025.3")...)
		put(t, filepath.Join(dir, "options", "llm.mcpServers.xml"), "<x key=\""+tok("gitlab", 43)+"\"/>\n")
		// A jar is larger than any config file the bundle would read.
		put(t, filepath.Join(dir, "plugins", "ml-llm", "lib", "ml-llm.jar"), "PK"+strings.Repeat("\x00j", 3<<20))
		put(t, filepath.Join(dir, "ml-llm", "lib", "ml-llm.jar"), "PK\x00")
	}
}

// skillFolders gives skills the folder contents whose names a bundle lists.
func skillFolders(t testing.TB, w *world, tok func(string, int) string) {
	t.Helper()
	skill := func(base, name string, files ...string) string {
		dir := filepath.Join(base, ".claude", "skills", name)
		put(t, filepath.Join(dir, "SKILL.md"), "---\nname: "+name+"\n---\n")
		for _, f := range files {
			put(t, filepath.Join(dir, filepath.FromSlash(f)), "x\n")
		}
		return dir
	}
	odd := []string{"run.sh", "SKILL.md.bak", "refs/a.md", "refs/SKILL.md", "refs/deep/b.py", "refs/deep/er/c.py", "a b.txt", ".env",
		"é.sh", "x&<y>.js", "SKILL.md\u200b", "key-" + tok("github-classic", 20) + ".sh", "refs/key-" + tok("gitlab", 21)}
	if runtime.GOOS != "windows" {
		odd = append(odd, `q"uote.sh`, `back\slash`, "tab\there.sh", "ctl\x01", "two\nlines.sh")
	}
	dir := skill(w.home, "contents", odd...)
	symlink(t, filepath.Join(w.home, "elsewhere.json"), filepath.Join(dir, "linked.md"))
	symlink(t, "refs", filepath.Join(dir, "more"))
	mkfifo(t, filepath.Join(dir, "pipe"))
	skill(w.home, "markdown-only", "notes.md", "more/OTHER.MD")
	skill(w.home, "long-names", strings.Repeat("d", 120)+"/"+strings.Repeat("f", 140), "short.sh")
	var many []string
	for i := range 130 {
		many = append(many, fmt.Sprintf("f%03d.md", i))
	}
	skill(w.home, "crowded", many...)
	skill(w.home, "just-full", many[:100]...)
	skill(w.project, "in-project", "tool.py")
	locked := skill(w.home, "half-locked", "closed/hidden.sh", "open.md")
	if runtime.GOOS != "windows" {
		chmod := func(p string, m os.FileMode) {
			if err := os.Chmod(p, m); err != nil {
				t.Fatal(err)
			}
		}
		chmod(filepath.Join(locked, "closed"), 0)
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(locked, "closed"), 0o700) })
	}
	put(t, filepath.Join(w.home, ".codex", "skills-real", "SKILL.md"), "x\n")
}

// windowsSystem is what a program on Windows needs to start at all.
var windowsSystem = []string{"SystemRoot", "SystemDrive", "windir", "TEMP", "TMP", "PATHEXT", "COMSPEC", "PROCESSOR_ARCHITECTURE",
	"NUMBER_OF_PROCESSORS", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "ALLUSERSPROFILE", "PUBLIC", "COMPUTERNAME", "LOCALAPPDATA", "APPDATA"}

// env is the whole environment of a collector run.
func (w *world) env(extra ...string) []string {
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + w.home, "TMPDIR=" + os.TempDir()}
	if runtime.GOOS == "windows" {
		env = append(env, "USERPROFILE="+w.home)
		for _, name := range windowsSystem {
			if v, ok := os.LookupEnv(name); ok {
				env = append(env, name+"="+v)
			}
		}
	}
	return append(env, extra...)
}

type result struct {
	stdout, stderr string
	code           int
}

func runIn(t testing.TB, env []string, argv ...string) result {
	t.Helper()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Dir = t.TempDir()
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		return result{out.String(), errb.String(), ee.ExitCode()}
	case err != nil:
		t.Fatal(err)
	}
	return result{out.String(), errb.String(), 0}
}

// absolute makes the script path of a twin usable from any directory.
func absolute(t testing.TB, tw twin) twin {
	argv := slices.Clone(tw.argv)
	p, err := filepath.Abs(argv[len(argv)-1])
	if err != nil {
		t.Fatal(err)
	}
	argv[len(argv)-1] = p
	return twin{tw.name, argv}
}

func bundleTwins(t testing.TB) []twin {
	tws := shellTwins(t)
	// A bundle takes seconds under each shell; the full run covers the others.
	if testing.Short() {
		tws = tws[:min(1, len(tws))]
	}
	if ps, ok := powershellTwin(t); ok {
		tws = append(tws, ps)
	}
	if len(tws) == 0 {
		t.Skip("nothing here can run a script")
	}
	for i := range tws {
		tws[i] = absolute(t, tws[i])
	}
	return tws
}

func onlyBundle(t testing.TB, dir string) string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if len(names) != 2 || names[1] != names[0]+".sha256" || !bundle.ValidName(names[0]) {
		t.Fatalf("the output folder holds %q, not one bundle and its digest", names)
	}
	return filepath.Join(dir, names[0])
}

func readBundle(t testing.TB, dir string) *bundle.Bundle {
	t.Helper()
	path := onlyBundle(t, dir)
	for _, p := range []string{path, path + ".sha256"} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v", filepath.Base(p), fi.Mode().Perm())
		}
	}
	b, checked, err := bundle.ReadFile(path, bundle.DefaultLimits())
	if err != nil || !checked {
		t.Fatalf("verify %s: %v checked=%v", filepath.Base(path), err, checked)
	}
	return b
}

// collect runs a twin in bundle mode and returns the verified bundle.
func (w *world) collect(t testing.TB, tw twin, args ...string) (*bundle.Bundle, string, result) {
	t.Helper()
	made := filepath.Join(t.TempDir(), "made")
	out := filepath.Join(made, "out")
	argv := append(slices.Clone(tw.argv), "--out", out)
	r := runIn(t, w.env("MUSTER_COLLECT_KEY="+w.key), append(argv, args...)...)
	if r.code != 0 {
		t.Fatalf("%s: exit %d: %s", tw.name, r.code, r.stderr)
	}
	for _, dir := range []string{made, out} {
		if fi, err := os.Stat(dir); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v %v", dir, fi.Mode().Perm(), err)
		}
	}
	return readBundle(t, out), out, r
}

func musterBinary(t testing.TB) string {
	t.Helper()
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go tool to build the binary with")
	}
	bin := filepath.Join(t.TempDir(), "muster")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command(gobin, "build", "-o", bin, "../cmd/muster").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

// comparable drops the fields that may differ between the binary's bundle and
// a script's: who collected, when, and the replacement counts.
func comparable(m bundle.Manifest) string {
	m.Collector = bundle.Collector{}
	m.CollectedAt = ""
	m.Files = slices.Clone(m.Files)
	for i := range m.Files {
		m.Files[i].Redactions = nil
	}
	b, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		panic(err)
	}
	return string(b)
}

func firstDifference(a, b string) string {
	al, bl := strings.Split(a, "\n"), strings.Split(b, "\n")
	for i := range min(len(al), len(bl)) {
		if al[i] != bl[i] {
			return fmt.Sprintf("line %d: %q, not %q", i+1, al[i], bl[i])
		}
	}
	return fmt.Sprintf("%d lines, not %d", len(al), len(bl))
}

// sameBundle requires the script's bundle to hold what the binary's holds.
func sameBundle(t testing.TB, who string, got, want *bundle.Bundle) {
	t.Helper()
	if g, w := comparable(got.Manifest), comparable(want.Manifest); g != w {
		t.Errorf("%s: manifest differs at %s", who, firstDifference(g, w))
	}
	for i := range min(len(got.Files), len(want.Files)) {
		if !bytes.Equal(got.Files[i], want.Files[i]) {
			t.Errorf("%s: %s differs at %s", who, want.Manifest.Files[i].Path.Raw(), firstDifference(string(got.Files[i]), string(want.Files[i])))
		}
	}
	// The first line names the collector.
	_, gotNotes, _ := strings.Cut(got.Notes.Raw(), "\n")
	_, wantNotes, _ := strings.Cut(want.Notes.Raw(), "\n")
	if gotNotes != wantNotes {
		t.Errorf("%s: notes differ at %s\n%s", who, firstDifference(gotNotes, wantNotes), gotNotes)
	}
}

func kindOf(tw twin) string {
	if isPowerShell(tw) {
		return "script-ps1"
	}
	return "script-sh"
}

// TestTwinBundlesAgree collects one fixture home with the binary and with each
// script and requires the same bundle.
func TestTwinBundlesAgree(t *testing.T) {
	w := newWorld(t)
	bin := musterBinary(t)
	args := []string{"--home", w.home + "/", "--projects", w.project + "/"}
	out := filepath.Join(t.TempDir(), "out")
	r := runIn(t, w.env("MUSTER_COLLECT_KEY="+w.key), append([]string{bin, "collect", "--out", out}, args...)...)
	if r.code != 0 {
		t.Fatalf("binary: exit %d: %s", r.code, r.stderr)
	}
	want := readBundle(t, out)
	if len(want.Files) < 20 || len(want.Manifest.CredentialFiles) < 4 || len(want.Manifest.Links) < 3 {
		t.Fatalf("the fixture is too thin: %s", comparable(want.Manifest))
	}
	if runtime.GOOS == "windows" {
		for _, name := range []string{"a|b", "ctl\x01", "q?"} {
			if !strings.Contains(want.Notes.Raw(), "/src/"+name+": project-unreadable\n") {
				t.Errorf("the binary says nothing of the project %q:\n%s", name, want.Notes.Raw())
			}
		}
	}
	for _, tw := range bundleTwins(t) {
		t.Run(tw.name, func(t *testing.T) {
			got, gotOut, res := w.collect(t, tw, args...)
			sameBundle(t, tw.name, got, want)
			c := got.Manifest.Collector
			if c.Kind != kindOf(tw) || c.Catalog != want.Manifest.Collector.Catalog || c.Version != c.Catalog ||
				"textual+structural/"+strings.TrimPrefix(c.Redaction.Raw(), "textual/") != want.Manifest.Collector.Redaction.Raw() {
				t.Errorf("collector %+v", c)
			}
			if filepath.Base(onlyBundle(t, gotOut))[:5] != "acme-" {
				t.Errorf("name %s", filepath.Base(onlyBundle(t, gotOut)))
			}
			lines := strings.Split(res.stdout, "\n")
			if len(lines) != 3 || filepath.ToSlash(lines[0]) != filepath.ToSlash(onlyBundle(t, gotOut)) || lines[1] != "sha256 "+got.SHA256 {
				t.Errorf("stdout %q", res.stdout)
			}
			for _, msg := range []string{"reading ~alice/.claude/settings.json\n", "skipped ~alice/.cursor/mcp.json: link: not followed\n", "collection key id ", "files, "} {
				if msg == "collection key id " {
					msg = "collection key " + want.Manifest.CollectionKeyID + "\n"
				}
				if !strings.Contains(res.stderr, msg) {
					t.Errorf("stderr lacks %q:\n%s", msg, res.stderr)
				}
			}
			if strings.Count(res.stderr, "\n") != strings.Count(r.stderr, "\n") {
				t.Errorf("the binary says\n%s\nthe script says\n%s", r.stderr, res.stderr)
			}
			noSecrets(t, w, got, onlyBundle(t, gotOut), res)
		})
	}
}

// A full bundle leaves out project files, not the next user's own.
func TestScriptBundleReadsEveryHomeBeforeAnyProject(t *testing.T) {
	w := newWorld(t)
	root := t.TempDir()
	alice, bob, project := filepath.Join(root, "alice"), filepath.Join(root, "bob"), filepath.Join(root, "src")
	put(t, filepath.Join(alice, ".claude.json"), fmt.Sprintf(`{"projects": {%q: {}}}`, filepath.ToSlash(project)))
	put(t, filepath.Join(project, "CLAUDE.md"), "x\n")
	put(t, filepath.Join(project, "AGENTS.md"), "x\n")
	put(t, filepath.Join(bob, ".claude", "CLAUDE.md"), "x\n")
	for i, tw := range bundleTwins(t) {
		if i != 0 && !isPowerShell(tw) {
			continue
		}
		b, _, _ := w.collect(t, lowered(t, tw, "mu_max_files", 2), "--home", alice, "--home", bob)
		var got []string
		for _, f := range b.Manifest.Files {
			got = append(got, f.Path.Raw())
		}
		if want := []string{"~alice/.claude.json", "~bob/.claude/CLAUDE.md"}; !slices.Equal(got, want) {
			t.Errorf("%s: %v", tw.name, got)
		}
	}
}

// Past the rule file limit a script keeps the files that can declare
// something and names what it leaves out.
func TestScriptBundleNamesTheRuleFilesLeftOut(t *testing.T) {
	w := newWorld(t)
	root := t.TempDir()
	home, project := filepath.Join(root, "alice"), filepath.Join(root, "src")
	put(t, filepath.Join(home, ".claude", "CLAUDE.md"), "x\n")
	for _, f := range []string{".github/instructions/a.instructions.md", ".github/instructions/b.instructions.md",
		".github/agents/c.md", ".github/agents/d.md", ".continue/rules/e.yaml", ".continue/rules/f.yaml",
		".continue/rules/g.md", ".continue/rules/h.md", ".cursor/rules/i.mdc", ".cursor/rules/j.mdc", ".cursor/rules/k.mdc"} {
		put(t, filepath.Join(project, filepath.FromSlash(f)), "x\n")
	}
	base := filepath.ToSlash(project) + "/"
	for i, tw := range bundleTwins(t) {
		if i != 0 && !isPowerShell(tw) {
			continue
		}
		b, _, _ := w.collect(t, lowered(t, lowered(t, tw, "mu_max_rule_files", 1), "mu_max_named", 3), "--home", home, "--projects", project)
		var kept, named []string
		for _, f := range b.Manifest.Files {
			if rest, ok := strings.CutPrefix(f.Path.Raw(), base); ok {
				kept = append(kept, rest)
			}
		}
		for _, s := range b.Manifest.Skipped {
			if s.Reason.Raw() == "rule-file-limit" {
				named = append(named, strings.TrimPrefix(s.Path.Raw(), base))
			}
		}
		slices.Sort(kept)
		slices.Sort(named)
		want := []string{".continue/rules/e.yaml", ".continue/rules/f.yaml", ".continue/rules/g.md", ".cursor/rules/i.mdc",
			".github/agents/c.md", ".github/agents/d.md", ".github/instructions/a.instructions.md"}
		if !slices.Equal(kept, want) {
			t.Errorf("%s: kept %v", tw.name, kept)
		}
		// Four are left out and three of them named.
		if len(named) != 3 || !strings.Contains(b.Notes.Raw(), "note too-many rule or instruction files were left out to name: only 3 of them are named\n") {
			t.Errorf("%s: named %v\n%s", tw.name, named, b.Notes.Raw())
		}
	}
}

// The names of the files left out are bounded in bytes, and notes.txt in the
// size a bundle may hold, so that the bundle can still be imported.
func TestScriptBundleBoundsWhatItWritesAboutACut(t *testing.T) {
	w := newWorld(t)
	root := t.TempDir()
	home, project := filepath.Join(root, "alice"), filepath.Join(root, "src")
	put(t, filepath.Join(home, ".claude", "CLAUDE.md"), "x\n")
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		put(t, filepath.Join(project, ".cursor", "rules", name+".mdc"), "x\n")
	}
	// Room for one quoted path, not for two.
	room := len(filepath.ToSlash(project)) + len("/.cursor/rules/b.mdc") + 10
	for i, tw := range bundleTwins(t) {
		if i != 0 && !isPowerShell(tw) {
			continue
		}
		one := lowered(t, tw, "mu_max_rule_files", 1)
		for _, c := range []struct {
			limit string
			value int
			named int
		}{{"mu_max_named_bytes", room, 1}, {"mu_max_named_path", 10, 0}} {
			b, _, _ := w.collect(t, lowered(t, one, c.limit, c.value), "--home", home, "--projects", project)
			named := 0
			for _, s := range b.Manifest.Skipped {
				if s.Reason.Raw() == "rule-file-limit" {
					named++
				}
			}
			want := fmt.Sprintf("note too-many rule or instruction files were left out to name: only %d of them are named\n", c.named)
			if named != c.named || !strings.Contains(b.Notes.Raw(), want) {
				t.Errorf("%s %s: %d named\n%s", tw.name, c.limit, named, b.Notes.Raw())
			}
		}
		b, _, _ := w.collect(t, lowered(t, one, "mu_max_notes", 600), "--home", home, "--projects", project)
		notes := b.Notes.Raw()
		if len(notes) > 600 || !strings.HasSuffix(notes, " are not listed\n") || !strings.Contains(notes, "\nnote too-many lines for notes.txt: ") ||
			!strings.Contains(notes, "\nnote too-many rule or instruction files of cursor under ") {
			t.Errorf("%s: %d bytes\n%s", tw.name, len(notes), notes)
		}
	}
}

// A name with a line break forges no line of notes.txt, and both collectors
// refuse the project that has one.
func TestTwinsForgeNoNoteFromALineBreak(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no file of such a name")
	}
	w := newWorld(t)
	bin := musterBinary(t)
	root := t.TempDir()
	home, project := filepath.Join(root, "alice"), filepath.Join(root, "src", "p")
	listed := []string{filepath.Join(root, "src", "a\nnote forged"), filepath.Join(root, "src", "b\rnote forged"), project}
	for i, dir := range listed {
		put(t, filepath.Join(dir, "CLAUDE.md"), "x\n")
		listed[i] = fmt.Sprintf("%q: {}", dir)
	}
	put(t, filepath.Join(home, ".claude.json"), `{"projects": {`+strings.Join(listed, ", ")+"}}\n")
	if err := os.MkdirAll(filepath.Join(project, ".cursor", "rules"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("nowhere", filepath.Join(project, ".cursor", "rules", "l\rnote forged")); err != nil {
		t.Fatal(err)
	}
	args := []string{"--home", home, "--projects", filepath.Join(root, "src", "b\rnote forged")}
	out := filepath.Join(t.TempDir(), "out")
	r := runIn(t, w.env("MUSTER_COLLECT_KEY="+w.key), append([]string{bin, "collect", "--out", out}, args...)...)
	if r.code != 0 {
		t.Fatalf("binary: exit %d: %s", r.code, r.stderr)
	}
	want := readBundle(t, out)
	for _, tw := range bundleTwins(t) {
		t.Run(tw.name, func(t *testing.T) {
			got, _, _ := w.collect(t, tw, args...)
			sameBundle(t, tw.name, got, want)
			for _, b := range []*bundle.Bundle{got, want} {
				notes := b.Notes.Raw()
				if strings.Contains(notes, "\r") || strings.Contains(notes, "\nnote forged") ||
					!strings.Contains(notes, "note bad-path: a project name with a line break in ~alice/.claude.json\n") ||
					!strings.Contains(notes, "note bad-path: a project name with a line break in --projects\n") {
					t.Errorf("%s: %q", b.Manifest.Collector.Kind, notes)
				}
			}
		})
	}
}

// Past the limits on rule files and projects, the script leaves out what the
// binary leaves out and says it in the same words.
func TestTwinBundlesAgreePastTheLimits(t *testing.T) {
	if testing.Short() {
		t.Skip("a script takes minutes over this many files")
	}
	w := newWorld(t)
	bin := musterBinary(t)
	args := []string{"--home", w.home}
	for i := range 203 {
		put(t, filepath.Join(w.project, ".cursor", "rules", fmt.Sprintf("r%03d.mdc", i)), "rule\n")
		// Nothing is there: a named folder counts all the same, and costs no time.
		args = append(args, "--projects", filepath.Join(w.root, "none", fmt.Sprintf("p%03d", i)))
	}
	put(t, filepath.Join(w.project, "sub", ".cursor", "rules", "nested.mdc"), "rule\n")
	listed := []string{fmt.Sprintf("%q: {}", filepath.ToSlash(w.project))}
	for i := range 203 {
		listed = append(listed, fmt.Sprintf(`"%s/nowhere/p%03d": {}`, filepath.ToSlash(w.root), i))
	}
	last := len(listed) - 1
	listed[last] = strings.TrimSuffix(listed[last], "{}") + `{"allowedTools": ["Bash(ls)"]}`
	// A name given twice is one project.
	listed = append(listed, listed[1], listed[203])
	put(t, filepath.Join(w.home, ".claude.json"), `{"projects": {`+strings.Join(listed, ", ")+"}}\n")

	out := filepath.Join(t.TempDir(), "out")
	r := runIn(t, w.env("MUSTER_COLLECT_KEY="+w.key), append([]string{bin, "collect", "--out", out}, args...)...)
	if r.code != 0 {
		t.Fatalf("binary: exit %d: %s", r.code, r.stderr)
	}
	want := readBundle(t, out)
	for _, note := range []string{
		"note too-many rule or instruction files of cursor under " + filepath.ToSlash(w.project) + ": only the first 200 were read; left out: 4\n",
		"note too-many projects in ~alice/.claude.json: only the first 200 were read; left out: 4\n",
		"note too-many projects in --projects: only the first 200 were read; left out: 3\n",
	} {
		if !strings.Contains(want.Notes.Raw(), note) {
			t.Fatalf("the binary's notes lack %q:\n%s", note, want.Notes.Raw())
		}
	}
	for _, tw := range bundleTwins(t) {
		t.Run(tw.name, func(t *testing.T) {
			got, _, _ := w.collect(t, tw, args...)
			sameBundle(t, tw.name, got, want)
		})
	}
}

func noSecrets(t testing.TB, w *world, b *bundle.Bundle, path string, r result) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	whole, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range w.secrets {
		for _, probe := range []string{s, s[4:min(20, len(s))]} {
			for where, text := range map[string]string{"the bundle": string(whole), "stdout": r.stdout, "stderr": r.stderr} {
				if strings.Contains(text, probe) {
					t.Errorf("secret %d is in %s", i, where)
				}
			}
		}
	}
}

var recordHash = regexp.MustCompile(`"hash": "[0-9a-f]{64}"`)

var stamp = regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z`)

// snapshot returns the census just taken, without its times and without the
// name and digest of the bundle it read.
func snapshot(t testing.TB, env []string) string {
	t.Helper()
	var dir string
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "MUSTER_HOME="); ok {
			dir = v
		}
	}
	paths, _ := filepath.Glob(filepath.Join(dir, "tenants", "acme", "snapshots", "*.json.gz"))
	if len(paths) != 1 {
		t.Fatalf("snapshots %v", paths)
	}
	f, err := os.Open(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.NewDecoder(z).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	inputs, _ := doc["inputs"].([]any)
	if len(inputs) != 1 {
		t.Fatalf("inputs %v", doc["inputs"])
	}
	in := inputs[0].(map[string]any)
	delete(in, "bundle")
	delete(in, "sha256")
	if n, _ := in["files_read"].(float64); n < 20 {
		t.Fatalf("the census read %v files", in["files_read"])
	}
	b, err := json.MarshalIndent(doc, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	// A record's hash covers its times, which differ from run to run.
	return recordHash.ReplaceAllString(stamp.ReplaceAllString(string(b), "T"), `"hash": "H"`)
}

// PowerShell cannot open a name that is not UTF-8 and has to say so; the shell
// script reads it as the binary does.
func TestScriptBundleNameThatIsNotUTF8(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows names are UTF-16")
	}
	w := newWorld(t)
	for _, name := range []string{"bad\xffutf8", "bad\ufffdutf8"} {
		dir := filepath.Join(w.home, ".claude", "skills", name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Skip("this file system refuses names that are not UTF-8")
		}
		put(t, filepath.Join(dir, "SKILL.md"), "---\nname: s\n---\n")
	}
	bin := musterBinary(t)
	out := filepath.Join(t.TempDir(), "out")
	if r := runIn(t, w.env("MUSTER_COLLECT_KEY="+w.key), bin, "collect", "--home", w.home, "--out", out); r.code != 0 {
		t.Fatalf("binary: exit %d: %s", r.code, r.stderr)
	}
	want := readBundle(t, out)
	for _, tw := range bundleTwins(t) {
		t.Run(tw.name, func(t *testing.T) {
			got, _, _ := w.collect(t, tw, "--home", w.home)
			if !isPowerShell(tw) {
				sameBundle(t, tw.name, got, want)
				return
			}
			if len(got.Files) != len(want.Files)-1 || !strings.Contains(got.Notes.Raw(), "note bad-path: ~alice/.claude/skills\n") {
				t.Errorf("%d files, not %d\n%s", len(got.Files), len(want.Files)-1, got.Notes.Raw())
			}
		})
	}
}

// TestScriptBundleCensus imports the binary's bundle and each script's and
// requires the same census.
func TestScriptBundleCensus(t *testing.T) {
	w := newWorld(t)
	bin := musterBinary(t)
	tenantHome, key := acme(t, w, bin)
	w.key = key
	census := func(t *testing.T, path string) string {
		env := w.env("MUSTER_HOME=" + cloneHome(t, tenantHome))
		if r := runIn(t, env, bin, "import", "--tenant", "acme", path); r.code != 0 {
			t.Fatalf("import: exit %d: %s", r.code, r.stderr)
		}
		if r := runIn(t, env, bin, "census", "--tenant", "acme"); r.code != 0 {
			t.Fatalf("census: exit %d: %s%s", r.code, r.stdout, r.stderr)
		}
		return snapshot(t, env)
	}
	out := filepath.Join(t.TempDir(), "out")
	if r := runIn(t, w.env("MUSTER_COLLECT_KEY="+w.key), bin, "collect", "--home", w.home, "--out", out); r.code != 0 {
		t.Fatalf("binary: exit %d: %s", r.code, r.stderr)
	}
	want := census(t, onlyBundle(t, out))
	for _, tw := range bundleTwins(t) {
		t.Run(tw.name, func(t *testing.T) {
			_, gotOut, _ := w.collect(t, tw, "--home", w.home)
			if got := census(t, onlyBundle(t, gotOut)); got != want {
				t.Errorf("census differs at %s", firstDifference(got, want))
			}
		})
	}
}

// acme creates a tenant and returns its data folder and the key from its kit.
func acme(t testing.TB, w *world, bin string) (home, key string) {
	t.Helper()
	home, out := filepath.Join(t.TempDir(), "muster"), t.TempDir()
	env := w.env("MUSTER_HOME=" + home)
	for _, args := range [][]string{{"tenant", "init", "acme", "--name", "Acme"}, {"tenant", "kit", "--tenant", "acme", "--out", out}} {
		if r := runIn(t, env, append([]string{bin}, args...)...); r.code != 0 {
			t.Fatalf("%v: exit %d: %s", args, r.code, r.stderr)
		}
	}
	keys, _ := filepath.Glob(filepath.Join(out, "kit-acme-*", "collect.key"))
	if len(keys) != 1 {
		t.Fatalf("kit keys %v", keys)
	}
	return home, keys[0]
}

// cloneHome copies a tenant's data folder, so each import starts from nothing.
func cloneHome(t testing.TB, src string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "muster")
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.Mkdir(to, info.Mode().Perm())
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(to, data, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

// TestScriptBundleLeavesEscapedSecretsToImport records the one difference
// from the binary: a script has no structural pass, so import finds what only
// that pass sees.
func TestScriptBundleLeavesEscapedSecretsToImport(t *testing.T) {
	w := newWorld(t)
	bin := musterBinary(t)
	gh := tokens.Shapes["github-classic"].Good(21)
	put(t, filepath.Join(w.home, ".claude.json"), `{"mcpServers": {"gh": {"command": "run \u0067`+gh[1:]+`"}}}`+"\n")
	tenantHome, key := acme(t, w, bin)
	w.key = key
	_, out, _ := w.collect(t, bundleTwins(t)[0], "--home", w.home)
	env := w.env("MUSTER_HOME=" + tenantHome)
	r := runIn(t, env, bin, "import", "--tenant", "acme", onlyBundle(t, out))
	if r.code != 0 || !strings.Contains(r.stdout+r.stderr, "MS-903") {
		t.Errorf("exit %d: %s%s", r.code, r.stdout, r.stderr)
	}
}

// A link or a file already at the bundle's name is left as it is.
func TestScriptBundleNeverOverwrites(t *testing.T) {
	w := newWorld(t)
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(w.root, "victim")
	put(t, victim, "keep\n")
	for _, tw := range bundleTwins(t) {
		for _, kind := range []string{"file", "link", "digest link"} {
			t.Run(tw.name+" "+kind, func(t *testing.T) {
				out := t.TempDir()
				var planted []string
				for i := range 120 {
					name := filepath.Join(out, bundle.Name("local", host, time.Now().Add(time.Duration(i)*time.Second)))
					switch kind {
					case "file":
						put(t, name, "keep\n")
					case "link":
						symlink(t, victim, name)
					default:
						name += ".sha256"
						symlink(t, victim, name)
					}
					planted = append(planted, name)
				}
				r := runIn(t, w.env(), append(slices.Clone(tw.argv), "--home", w.home, "--out", out)...)
				if r.code != 1 {
					t.Errorf("exit %d: %s", r.code, r.stderr)
				}
				for _, p := range append(planted, victim) {
					if b, err := os.ReadFile(p); err != nil || string(b) != "keep\n" {
						t.Fatalf("%s was changed: %v", p, err)
					}
				}
			})
		}
	}
}

// lowered copies the shell script with one limit made small.
func lowered(t testing.TB, tw twin, name string, value int) twin {
	t.Helper()
	argv := slices.Clone(tw.argv)
	script := argv[len(argv)-1]
	b, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	before, equals := "", "="
	if filepath.Ext(script) == ".ps1" {
		before, equals = "$", " = "
		words := strings.Split(strings.TrimPrefix(name, "mu_"), "_")
		for i, word := range words {
			words[i] = strings.ToUpper(word[:1]) + word[1:]
		}
		name = "Mu" + strings.Join(words, "")
	}
	re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(before+name+equals) + `[0-9]+$`)
	if !re.Match(b) {
		t.Fatalf("no limit %s in the script", name)
	}
	p := filepath.Join(t.TempDir(), filepath.Base(script))
	put(t, p, string(re.ReplaceAllLiteral(b, fmt.Appendf(nil, "%s%s%s%d", before, name, equals, value))))
	argv[len(argv)-1] = p
	return twin{tw.name, argv}
}

func TestScriptBundleReportsEveryLimit(t *testing.T) {
	w := newWorld(t)
	twins := bundleTwins(t)
	// The shells run the same script, so one of them stands for all.
	for i, tw := range twins {
		if i == 0 || isPowerShell(tw) {
			t.Run(tw.name, func(t *testing.T) { everyLimit(t, w, tw) })
		}
	}
}

func everyLimit(t *testing.T, w *world, tw twin) {
	notes := func(t *testing.T, name string, value int) (*bundle.Bundle, string) {
		b, _, _ := w.collect(t, lowered(t, tw, name, value), "--home", w.home)
		return b, b.Notes.Raw()
	}
	t.Run("files", func(t *testing.T) {
		b, n := notes(t, "mu_max_files", 3)
		if len(b.Files) != 3 || !strings.Contains(n, "note the bundle holds at most 3 files; the rest were not read\n") {
			t.Errorf("%d files\n%s", len(b.Files), n)
		}
	})
	t.Run("matches", func(t *testing.T) {
		if _, n := notes(t, "mu_max_matches", 2); !strings.Contains(n, "note too-many matches of .claude/skills/*/SKILL.md: ") {
			t.Error(n)
		}
	})
	t.Run("projects", func(t *testing.T) {
		if _, n := notes(t, "mu_max_projects", 1); !strings.Contains(n, "note too-many projects in ~alice/.claude.json: ") {
			t.Error(n)
		}
	})
	t.Run("project flags", func(t *testing.T) {
		b, _, _ := w.collect(t, lowered(t, tw, "mu_max_projects", 1), "--home", w.home, "--projects", w.project, "--projects", w.project+"/", "--projects", w.home+"/.claude")
		if want := "note too-many projects in --projects: only the first 1 were read; left out: 1\n"; !strings.Contains(b.Notes.Raw(), want) {
			t.Errorf("no %q\n%s", want, b.Notes.Raw())
		}
	})
	t.Run("rule files", func(t *testing.T) {
		b, n := notes(t, "mu_max_rule_files", 1)
		if !strings.Contains(n, "note too-many rule or instruction files of jetbrains under ") {
			t.Error(n)
		}
		kept := map[string]int{}
		for _, f := range b.Manifest.Files {
			if strings.HasSuffix(f.Kind, "/rules") {
				kept[f.Kind+" "+f.User.Raw()+" "+f.Project.Raw()]++
			}
		}
		for place, count := range kept {
			if count > 1 {
				t.Errorf("%s: %d rule files", place, count)
			}
		}
		if len(kept) == 0 {
			t.Error("the fixture holds no rule file")
		}
	})
	t.Run("keys", func(t *testing.T) {
		b, n := notes(t, "mu_max_keys", 1)
		if !strings.Contains(n, "note too-many keys in ~alice/.codex/auth.json: ") {
			t.Error(n)
		}
		for _, c := range b.Manifest.CredentialFiles {
			if len(c.JSONKeys) > 1 {
				t.Errorf("%s: %d keys", c.Path.Raw(), len(c.JSONKeys))
			}
		}
	})
	t.Run("directory", func(t *testing.T) {
		if _, n := notes(t, "mu_max_entries", 2); !strings.Contains(n, "note too-many: ~alice/.claude/skills\n") {
			t.Error(n)
		}
	})
	t.Run("skill folder names", func(t *testing.T) { siblingBudget(t, w, tw) })
	t.Run("size", func(t *testing.T) {
		b, n := notes(t, "mu_max_file", 40)
		if !strings.Contains(n, "skipped ~alice/.claude/settings.json: too-large\n") {
			t.Error(n)
		}
		for i, f := range b.Files {
			if len(f) > 40 && !bytes.Contains(f, []byte("MUSTER-REDACTED-")) {
				t.Errorf("%s: %d bytes", b.Manifest.Files[i].Path.Raw(), len(f))
			}
		}
	})
}

func TestScriptBundleRefusesBadRequests(t *testing.T) {
	w := newWorld(t)
	loose := filepath.Join(w.root, "loose.key")
	put(t, loose, strings.Repeat("k", 32))
	os.Chmod(loose, 0o640)
	linked := filepath.Join(w.root, "linked.key")
	symlink(t, w.key, linked)
	fifo := filepath.Join(w.root, "fifo.key")
	piped := mkfifo(t, fifo)
	for _, tw := range bundleTwins(t) {
		t.Run(tw.name, func(t *testing.T) {
			type request struct {
				key  string
				args []string
			}
			requests := map[string]request{
				"loose key":            {loose, nil},
				"linked key":           {linked, nil},
				"pipe for a key":       {fifo, nil},
				"tenant":               {w.key, []string{"--tenant", "Bad Slug"}},
				"tenant path":          {w.key, []string{"--tenant", "../up"}},
				"line break in a path": {w.key, []string{"--projects", "/src/a\nb"}},
				"unknown flag":         {w.key, []string{"--force"}},
				"missing value":        {w.key, []string{"--projects"}},
			}
			if !piped {
				delete(requests, "pipe for a key")
			}
			if runtime.GOOS == "windows" { // the script cannot read who else may open a file there
				delete(requests, "loose key")
			}
			for name, c := range requests {
				out := filepath.Join(t.TempDir(), "out")
				argv := append(slices.Clone(tw.argv), "--home", w.home, "--out", out)
				r := runIn(t, w.env("MUSTER_COLLECT_KEY="+c.key), append(argv, c.args...)...)
				if r.code != 2 {
					t.Errorf("%s: exit %d %s", name, r.code, r.stderr)
				}
				if ents, _ := os.ReadDir(out); len(ents) != 0 {
					t.Errorf("%s: something was written", name)
				}
			}
		})
	}
}

// TestScriptBundleWithoutKeyIsSalted also covers a home that cannot be read
// and terminal control characters in a name.
func TestScriptBundleWithoutKeyIsSalted(t *testing.T) {
	w := newWorld(t)
	for _, tw := range bundleTwins(t) {
		t.Run(tw.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "out")
			bad := filepath.Join(w.root, "home", "b\x1bob")
			r := runIn(t, w.env(), append(slices.Clone(tw.argv), "--home", bad, "--home", w.home, "--out", out)...)
			if r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.stderr)
			}
			b := readBundle(t, out)
			if b.Manifest.CollectionKeyID != "none" || b.Manifest.Tenant != "local" {
				t.Errorf("key %q tenant %q", b.Manifest.CollectionKeyID, b.Manifest.Tenant)
			}
			if !strings.Contains(r.stderr, "no collection key: fingerprints in this bundle link only with each other") {
				t.Error(r.stderr)
			}
			if !strings.Contains(b.Notes.Raw(), ": home-unreadable\n") || strings.Contains(r.stderr+r.stdout, "\x1b") {
				t.Errorf("%q", r.stderr)
			}
		})
	}
}

// TestScriptBundleEnvironment covers the variables a script reads instead of
// flags, and a key kept beside the script.
func TestScriptBundleEnvironment(t *testing.T) {
	w := newWorld(t)
	for _, tw := range bundleTwins(t) {
		t.Run(tw.name, func(t *testing.T) {
			kit := filepath.Join(t.TempDir(), "kit-beta-20270101T000000Z")
			argv := slices.Clone(tw.argv)
			script, err := os.ReadFile(argv[len(argv)-1])
			if err != nil {
				t.Fatal(err)
			}
			copyPath := filepath.Join(kit, filepath.Base(argv[len(argv)-1]))
			put(t, copyPath, string(script))
			put(t, filepath.Join(kit, "collect.key"), strings.Repeat("k", 32))
			argv[len(argv)-1] = copyPath
			if runtime.GOOS == "windows" { // an Administrator would otherwise read every home
				argv = append(argv, "--home", w.home)
			}
			for tenant, env := range map[string][]string{"beta": nil, "gamma": {"MUSTER_TENANT=gamma"}} {
				out := filepath.Join(t.TempDir(), "out")
				r := runIn(t, w.env(env...), append(slices.Clone(argv), "--out", out)...)
				if r.code != 0 {
					t.Fatalf("exit %d: %s", r.code, r.stderr)
				}
				m := readBundle(t, out).Manifest
				if m.Tenant != tenant || m.CollectionKeyID == "none" || len(m.Host.Users) != 1 || m.Host.Users[0].Raw() != "alice" {
					t.Errorf("tenant %q key %q users %v", m.Tenant, m.CollectionKeyID, m.Host.Users)
				}
			}
		})
	}
}

// The names beside a SKILL.md travel with it: enough to say it has scripts,
// never a secret or a file's content.
func TestBundlesNameTheFilesOfASkillFolder(t *testing.T) {
	w := newWorld(t)
	bin := musterBinary(t)
	out := filepath.Join(t.TempDir(), "out")
	args := []string{"--home", w.home + "/", "--projects", w.project + "/"}
	if r := runIn(t, w.env("MUSTER_COLLECT_KEY="+w.key), append([]string{bin, "collect", "--out", out}, args...)...); r.code != 0 {
		t.Fatalf("binary: exit %d: %s", r.code, r.stderr)
	}
	b := readBundle(t, out)
	got := map[string]bundle.File{}
	for _, f := range b.Manifest.Files {
		if strings.HasSuffix(f.Path.Raw(), "/SKILL.md") {
			p := strings.Split(f.Path.Raw(), "/")
			got[p[len(p)-2]] = f
		}
	}
	names := func(skill string) []string {
		var out []string
		for _, n := range got[skill].Siblings {
			out = append(out, n.Raw())
		}
		return out
	}
	for _, want := range []string{"SKILL.md\u200b", "run.sh", "SKILL.md.bak", "refs/a.md", "refs/SKILL.md", "refs/deep/b.py", "refs/deep/er/", "a b.txt", ".env", "linked.md/", "more/"} {
		if !slices.Contains(names("contents"), want) {
			t.Errorf("contents lacks %q: %q", want, names("contents"))
		}
	}
	for skill, want := range map[string]struct {
		count int
		cut   bool
	}{"markdown-only": {2, false}, "long-names": {1, true}, "crowded": {bundle.MaxSiblings, true}, "just-full": {bundle.MaxSiblings, false},
		"in-project": {1, false}, "deploy": {0, false}} {
		if f := got[skill]; len(f.Siblings) != want.count || f.SiblingsCut != want.cut {
			t.Errorf("%s: %d names, cut %v, want %d, %v", skill, len(f.Siblings), f.SiblingsCut, want.count, want.cut)
		}
	}
	if !got["contents"].SiblingsCut || runtime.GOOS != "windows" && !got["half-locked"].SiblingsCut {
		t.Error("names that were left out are not said")
	}
	noSecrets(t, w, b, onlyBundle(t, out), result{})
}

// siblingBudget checks that the script spends the run's budget for names as
// the binary does: in file order, each name costing its JSON form and a comma.
func siblingBudget(t *testing.T, w *world, tw twin) {
	full, _, _ := w.collect(t, tw, "--home", w.home)
	const budget = 200
	b, _, _ := w.collect(t, lowered(t, tw, "mu_max_sibling_bytes", budget), "--home", w.home)
	spent, stopped := 0, 0
	for i, f := range full.Manifest.Files {
		var want []model.Text
		cut := f.SiblingsCut
		for _, name := range f.Siblings {
			quoted, err := jsontext.AppendQuote(nil, name.Raw())
			if err != nil {
				t.Fatal(err)
			}
			if spent+len(quoted)+1 > budget {
				cut, stopped = true, stopped+1
				break
			}
			spent += len(quoted) + 1
			want = append(want, name)
		}
		got := b.Manifest.Files[i]
		if !slices.EqualFunc(got.Siblings, want, model.Text.Equal) || got.SiblingsCut != cut {
			t.Errorf("%s: %d names, cut %v, want %d, %v", f.Path.Raw(), len(got.Siblings), got.SiblingsCut, len(want), cut)
		}
	}
	if stopped < 2 {
		t.Fatal("the budget did not bind")
	}
}

// Comparisons of names are by code point: a linguistic one passes over
// characters such as U+200B, and would take another file for SKILL.md.
func TestPowerShellComparesSkillNamesByCodePoint(t *testing.T) {
	script, err := os.ReadFile(Windows)
	if err != nil {
		t.Fatal(err)
	}
	if m := regexp.MustCompile(`(?i)-[ci]?(eq|ne) 'SKILL\.md'`).Find(script); m != nil {
		t.Errorf("a linguistic comparison of a name: %s", m)
	}
}
