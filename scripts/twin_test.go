package scripts

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

// twin is one way to run a script's --redact-only mode.
type twin struct {
	name string
	argv []string
}

// shellTwins lists the POSIX shells present on this machine.
func shellTwins(t testing.TB) []twin {
	// The shell script is for Unix: a shell found on Windows is not one it runs under.
	if runtime.GOOS == "windows" {
		return nil
	}
	tw := []twin{{"sh", []string{"/bin/sh", Unix}}}
	if p, err := exec.LookPath("dash"); err == nil {
		tw = append(tw, twin{"dash", []string{p, Unix}})
	}
	if p, err := exec.LookPath("bash"); err == nil {
		tw = append(tw, twin{"bash --posix", []string{p, "--posix", Unix}})
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	for _, tool := range []string{"sha256sum", "shasum", "openssl"} {
		if _, err := exec.LookPath(tool); err == nil {
			return tw
		}
	}
	t.Skip("no SHA-256 tool, so the shell twin writes 'none' fingerprints")
	return nil
}

// Unix and Windows name the scripts in this directory.
const (
	Unix    = "collect-unix.sh"
	Windows = "collect-windows.ps1"
)

// powershellEnv names the PowerShell to check with. When it is set, a missing
// one fails the tests instead of leaving the script unchecked.
const powershellEnv = "MUSTER_POWERSHELL"

func powershellTwin(t testing.TB) (twin, bool) {
	asked := os.Getenv(powershellEnv)
	name := cmp.Or(asked, "pwsh")
	p, err := exec.LookPath(name)
	if err != nil {
		if asked != "" {
			t.Fatalf("%s names %q, which is not here: %v", powershellEnv, asked, err)
		}
		return twin{}, false
	}
	argv := []string{p, "-NoProfile", "-NonInteractive"}
	if runtime.GOOS == "windows" {
		argv = append(argv, "-ExecutionPolicy", "Bypass")
	}
	return twin{name, append(argv, "-File", Windows)}, true
}

func isPowerShell(tw twin) bool { return filepath.Ext(tw.argv[len(tw.argv)-1]) == ".ps1" }

// allTwins is every way to run a script here.
func allTwins(t testing.TB) []twin {
	tws := shellTwins(t)
	if ps, ok := powershellTwin(t); ok {
		tws = append(tws, ps)
	} else {
		t.Log("pwsh is not installed: the PowerShell twin is not checked here")
	}
	if len(tws) == 0 {
		t.Skip("nothing here can run a script")
	}
	return tws
}

// environ is this process's environment as a script should get it.
func environ() []string {
	env := os.Environ()
	if runtime.GOOS != "windows" {
		return env
	}
	// PowerShell 7 puts its own module path here, which Windows PowerShell cannot load.
	return slices.DeleteFunc(env, func(v string) bool {
		k, _, _ := strings.Cut(v, "=")
		return strings.EqualFold(k, "PSModulePath")
	})
}

// run runs a twin on a file and returns stdout and the exit status.
func (tw twin) run(keyPath, file string) ([]byte, int, error) {
	cmd := exec.Command(tw.argv[0], append(tw.argv[1:], "--redact-only", file)...)
	cmd.Env = append(environ(), "MUSTER_COLLECT_KEY="+keyPath)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.Bytes(), ee.ExitCode(), nil
	}
	if err != nil {
		return nil, 0, err
	}
	return out.Bytes(), 0, nil
}

func testKey(t testing.TB) (redact.Key, string) {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i)
	}
	k, err := redact.NewKey(b)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "collection.key")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return k, p
}

var marker = regexp.MustCompile(`\{\{([a-z]+):([A-Za-z0-9-]*)(?::([0-9]+))?\}\}`)

// expand fills a fixture template: tokens are built here, so the repository
// never holds one whole. Markers: {{token:SHAPE:SEED}}, {{short:SHAPE:SEED}},
// {{fill:LENGTH:SEED}}, {{begin:TYPE}} and {{end:TYPE}}.
func expand(t testing.TB, tmpl string) string {
	out := marker.ReplaceAllStringFunc(tmpl, func(m string) string {
		g := marker.FindStringSubmatch(m)
		n, _ := strconv.Atoi(g[3])
		switch g[1] {
		case "token", "short":
			r, ok := tokens.Shapes[g[2]]
			if !ok {
				t.Fatalf("no token recipe %s", g[2])
			}
			if g[1] == "short" {
				return r.Short(n)
			}
			return r.Good(n)
		case "fill":
			ln, _ := strconv.Atoi(g[2])
			return tokens.Fill(ln, tokens.Alpha, n)
		case "begin", "end":
			kind := g[2]
			if kind != "" {
				kind += " "
			}
			if g[1] == "begin" {
				return tokens.Begin(kind)
			}
			return tokens.End(kind)
		}
		t.Fatalf("unknown marker %s", m)
		return ""
	})
	if strings.Contains(out, "{{") {
		t.Fatalf("marker left after expansion: %q", out)
	}
	return out
}

// hostile builds a generated test file: tokens in odd places, near misses,
// references beside literals, CRLF, BOM, long lines, key blocks, non-ASCII
// text and now and then a file that must not be copied at all.
func hostile(seed int) []byte {
	r := rand.New(rand.NewPCG(uint64(seed), 7))
	names := make([]string, 0, len(tokens.Shapes))
	for n := range tokens.Shapes {
		names = append(names, n)
	}
	slices.Sort(names)
	tok := func() string {
		rc := tokens.Shapes[names[r.IntN(len(names))]]
		if r.IntN(5) == 0 {
			return rc.Short(r.IntN(50))
		}
		return rc.Good(r.IntN(50))
	}
	keys := []string{"api_key", "API-KEY", "token", "Authorization", "password", "x.api.key", "client_secret", "db_password", "public_key", "max_tokens", "monkey", "name", "session", "my_pat"}
	seps := []string{": ", "=", " = ", `":"`, `': '`, ":\t", `" : "`, "=\""}
	vals := []string{"${HOME}", "$VAR", "env:X", "op://v/i", "true", "none", "****", "xxxx", "abc", "MUSTER-REDACTED-l8-0123456789ab", "hunter22", "s3cr3t!value", "a b c d"}
	wraps := []string{"%s", `"%s"`, "'%s'", "https://example.com/v1?key=%s&x=1", "https://user:%s@example.com", "Bearer %s", `%s\n`, `\"%s\"`, "%s%s", "%s,%s", "[%s]", "(%s)", "é%s→", "%s" + strings.Repeat("y", 300)}
	ends := []string{"\n", "\r\n", " ", "", "\t", ","}
	var b strings.Builder
	if r.IntN(10) == 0 {
		b.WriteString("\ufeff")
	}
	for range 1 + r.IntN(12) {
		switch r.IntN(9) {
		case 0:
			b.WriteString(keys[r.IntN(len(keys))] + seps[r.IntN(len(seps))] + vals[r.IntN(len(vals))])
		case 1:
			b.WriteString(keys[r.IntN(len(keys))] + seps[r.IntN(len(seps))] + tok())
		case 2:
			nl := []string{"\n", "\r\n"}[r.IntN(2)]
			kind := []string{"RSA ", "EC ", "OPENSSH ", ""}[r.IntN(4)]
			b.WriteString("pre " + tokens.Begin(kind) + nl + tokens.Fill(1+r.IntN(64), tokens.Alpha, r.IntN(99)) + nl)
			if r.IntN(4) > 0 {
				b.WriteString(tokens.End(kind) + " post")
			}
		case 3:
			b.WriteString(tokens.Begin("") + tokens.Fill(20, tokens.Alpha, r.IntN(9)) + tokens.End(""))
		case 4:
			b.WriteString(tokens.Fill(1+r.IntN(80), tokens.Alpha+"+/=_-.:~%$&", r.IntN(500)))
		case 5:
			b.WriteString("名前: 値 🙂 " + tok())
		default:
			b.WriteString(strings.ReplaceAll(wraps[r.IntN(len(wraps))], "%s", tok()))
		}
		b.WriteString(ends[r.IntN(len(ends))])
	}
	out := []byte(b.String())
	switch r.IntN(100) {
	case 0:
		out = append(out, 0)
	case 1:
		out = append(out, 0xff, 'x')
	}
	return out
}

type twinCase struct {
	name string
	data []byte
}

func twinCases(t *testing.T) []twinCase {
	var cs []twinCase
	tmpls, _ := filepath.Glob(filepath.Join("testdata", "twins", "*.tmpl"))
	if len(tmpls) == 0 {
		t.Fatal("no twin fixtures")
	}
	for _, p := range tmpls {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		cs = append(cs, twinCase{filepath.Base(p), []byte(expand(t, string(b)))})
	}
	n := 2000
	if testing.Short() {
		n = 150
	}
	for i := range n {
		cs = append(cs, twinCase{fmt.Sprintf("hostile-%d", i), hostile(i)})
	}
	return cs
}

// compare checks one twin against the Go textual pass on one input.
func compare(e *redact.Engine, k redact.Key, tw twin, keyPath, dir string, c twinCase) error {
	f := filepath.Join(dir, c.name)
	if err := os.WriteFile(f, c.data, 0o600); err != nil {
		return err
	}
	want := e.Textual(c.data, k)
	got, code, err := tw.run(keyPath, f)
	if err != nil {
		return err
	}
	switch {
	case want.Skipped != "" && (code != 3 || len(got) != 0):
		return fmt.Errorf("%s: %s: Go skips the file (%s), the twin exited %d with %d bytes", tw.name, c.name, want.Skipped, code, len(got))
	case want.Skipped == "" && code != 0:
		return fmt.Errorf("%s: %s: twin exited %d", tw.name, c.name, code)
	case want.Skipped == "" && !bytes.Equal(got, want.Text):
		return fmt.Errorf("%s: %s: outputs differ\n in  %q\n go  %q\n twin %q", tw.name, c.name, c.data, want.Text, got)
	}
	return nil
}

// TestTwinsAgree runs the binary's textual pass and each script twin on the
// fixture corpus and on generated hostile files and requires the same bytes.
func TestTwinsAgree(t *testing.T) {
	e, err := redact.Default()
	if err != nil {
		t.Fatal(err)
	}
	k, keyPath := testKey(t)
	cases := twinCases(t)
	tws := allTwins(t)
	// One limit for every shell: the three shells run side by side and share
	// the machine, so no shell waits for the slowest case of the one before.
	sem := make(chan struct{}, runtime.GOMAXPROCS(0))
	for _, tw := range tws {
		t.Run(tw.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			var mu sync.Mutex
			var errs []error
			var wg sync.WaitGroup
			for _, c := range cases {
				sem <- struct{}{}
				wg.Go(func() {
					defer func() { <-sem }()
					if err := compare(e, k, tw, keyPath, dir, c); err != nil {
						mu.Lock()
						errs = append(errs, err)
						mu.Unlock()
					}
				})
			}
			wg.Wait()
			for i, err := range errs {
				if i == 5 {
					t.Errorf("and %d more", len(errs)-5)
					break
				}
				t.Error(err)
			}
		})
	}
}

// TestPowerShellTwin says plainly when the PowerShell twin was not run.
func TestPowerShellTwin(t *testing.T) {
	if _, ok := powershellTwin(t); !ok {
		t.Skip("pwsh is not installed; TestTwinsAgree checks collect-windows.ps1 wherever it is")
	}
}

// TestPowerShellCheckSeesADifference changes a copy of the PowerShell script
// and requires the comparison to fail, so that a pass means something.
func TestPowerShellCheckSeesADifference(t *testing.T) {
	ps, ok := powershellTwin(t)
	if !ok {
		t.Skip("pwsh is not installed")
	}
	e, err := redact.Default()
	if err != nil {
		t.Fatal(err)
	}
	k, keyPath := testKey(t)
	script, err := os.ReadFile(Windows)
	if err != nil {
		t.Fatal(err)
	}
	const marker = `return "MUSTER-REDACTED-$c-"`
	if n := bytes.Count(script, []byte(marker)); n != 1 {
		t.Fatalf("%d places write the marker, not 1", n)
	}
	dir := t.TempDir()
	changed := filepath.Join(dir, Windows)
	if err := os.WriteFile(changed, bytes.Replace(script, []byte(marker), []byte(`return "MUSTER-REDACTED-x$c-"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	c := twinCase{"in.txt", []byte("api_key: abcd1234\n")}
	if err := compare(e, k, ps, keyPath, dir, c); err != nil {
		t.Fatal(err)
	}
	ps.argv = append(slices.Clone(ps.argv[:len(ps.argv)-1]), changed)
	if err := compare(e, k, ps, keyPath, dir, c); err == nil || !strings.Contains(err.Error(), "outputs differ") {
		t.Errorf("a changed script passed: %v", err)
	}
}

func TestScriptKeyHandling(t *testing.T) {
	tws := allTwins(t)
	dir := t.TempDir()
	f := filepath.Join(dir, "in.txt")
	in := "api_key: abcd1234\n"
	if err := os.WriteFile(f, []byte(in), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty.key")
	long := filepath.Join(dir, "long.key")
	os.WriteFile(empty, nil, 0o600)
	os.WriteFile(long, make([]byte, 65), 0o600)
	salted := regexp.MustCompile(`^api_key: MUSTER-REDACTED-l8-b[0-9a-f]{11}\n$`)
	for _, tw := range tws {
		for _, bad := range []string{empty, long, filepath.Join(dir, "missing.key")} {
			if _, code, err := tw.run(bad, f); err != nil || code != 2 {
				t.Errorf("%s: key %s: exit %d, %v", tw.name, filepath.Base(bad), code, err)
			}
		}
		out, code, err := tw.run("", f)
		if err != nil || code != 0 || !salted.Match(out) {
			t.Errorf("%s: without a key: exit %d %q %v", tw.name, code, out, err)
		}
	}
}

func FuzzRedactTwins(f *testing.F) {
	f.Add([]byte("api_key: abcd1234\r\n"))
	for i := range 20 {
		f.Add(hostile(i))
	}
	e, err := redact.Default()
	if err != nil {
		f.Fatal(err)
	}
	k, keyPath := testKey(f)
	tws := shellTwins(f)
	if len(tws) == 0 {
		f.Skip("no POSIX shell")
	}
	tw := tws[0]
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, in []byte) {
		if err := compare(e, k, tw, keyPath, dir, twinCase{"fuzz", in}); err != nil {
			t.Fatal(err)
		}
	})
}
