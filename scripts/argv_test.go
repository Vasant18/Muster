package scripts

import (
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// externals are the programs collect-unix.sh may start. Each is replaced by
// a shim that logs its arguments and then runs the real program.
var externals = []string{"od", "tr", "sha256sum", "shasum", "openssl", "grep", "awk", "sort", "cut", "wc", "cat", "uname", "id", "printf", "sed", "head", "env", "ls", "date", "gzip", "mkdir", "rm", "readlink"}

// TestScriptKeyNotInArgv runs the shell script with every external program
// shimmed, and fails if the key, in raw or hex form, reaches any program's
// arguments, where other users of the machine could read it.
func TestScriptKeyNotInArgv(t *testing.T) {
	tws := shellTwins(t)
	if len(tws) == 0 {
		t.Skip("no POSIX shell")
	}
	dir := t.TempDir()
	shims := filepath.Join(dir, "bin")
	os.Mkdir(shims, 0o700)
	logf := filepath.Join(dir, "argv.log")
	found := 0
	for _, name := range externals {
		real, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		found++
		shim := "#!/bin/sh\nprintf '%s\\n' \"$0 $*\" >> '" + logf + "'\nexec '" + real + "' \"$@\"\n"
		if err := os.WriteFile(filepath.Join(shims, name), []byte(shim), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if found < 8 {
		t.Skip("too few of the script's tools are installed")
	}
	key := []byte("argv-probe-" + strings.Repeat("Q", 21))
	keyPath := filepath.Join(dir, "collect.key")
	os.WriteFile(keyPath, key, 0o600)
	in := filepath.Join(dir, "in.json")
	os.WriteFile(in, []byte("{\"api_key\": \"abcdefgh12345678\"}\n"), 0o600)
	for _, tw := range tws {
		os.Remove(logf)
		cmd := exec.Command(tw.argv[0], append(tw.argv[1:], "--redact-only", in)...)
		cmd.Env = []string{"PATH=" + shims, "MUSTER_COLLECT_KEY=" + keyPath, "LC_ALL=C"}
		out, err := cmd.Output()
		if err != nil || !strings.Contains(string(out), "MUSTER-REDACTED-") {
			t.Fatalf("%s: %v %q", tw.name, err, out)
		}
		// A bundle run hashes the key for its id and reads it for every
		// fingerprint; none of that may show either.
		home := filepath.Join(t.TempDir(), "home")
		os.MkdirAll(filepath.Join(home, ".claude"), 0o700)
		os.WriteFile(filepath.Join(home, ".claude", "settings.json"), []byte("{\"env\": {\"api_key\": \"abcdefgh12345678\"}}\n"), 0o600)
		cmd = exec.Command(tw.argv[0], append(absolute(t, tw).argv[1:], "--home", home, "--out", t.TempDir())...)
		cmd.Env = []string{"PATH=" + shims, "MUSTER_COLLECT_KEY=" + keyPath, "LC_ALL=C"}
		cmd.Dir = t.TempDir()
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "1 files") {
			t.Fatalf("%s: bundle: %v %q", tw.name, err, out)
		}
		logged, err := os.ReadFile(logf)
		if err != nil || len(logged) == 0 {
			t.Fatalf("%s: the shims logged nothing, so the test proves nothing", tw.name)
		}
		h := hex.EncodeToString(key)
		for _, probe := range []string{string(key), h, h[:16], strings.ToUpper(h[:16])} {
			if strings.Contains(string(logged), probe) {
				t.Errorf("%s: the key reached a program's arguments", tw.name)
			}
		}
		// The HMAC pads are the key XORed with constants; their octal
		// escapes must not be on a command line either.
		if regexp.MustCompile(`(\\[0-7]{3}){16}`).Match(logged) {
			t.Errorf("%s: key-derived bytes reached a program's arguments", tw.name)
		}
	}
}

// TestPowerShellStartsNoProgram checks statically that the Windows script
// never starts another program, so no key can reach a command line there.
func TestPowerShellStartsNoProgram(t *testing.T) {
	b, err := os.ReadFile(Windows)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*regexp.Regexp{
		regexp.MustCompile(`(?i)Start-Process|Invoke-Expression|\biex\b|Invoke-Command|\[Diagnostics\.Process\]|cmd(\.exe)?\s+/c`),
		regexp.MustCompile(`(?m)^\s*&\s`),
		regexp.MustCompile(`(?i)\bcertutil\b|\bopenssl\b`),
	} {
		if m := bad.Find(b); m != nil {
			t.Errorf("collect-windows.ps1 starts a program: %q", m)
		}
	}
}
