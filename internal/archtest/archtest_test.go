package archtest

import (
	"strings"
	"sync"
	"testing"
)

var (
	repoOnce sync.Once
	repoV    []string
	repoErr  error
)

// repoViolations runs every rule on this repository once per test binary.
func repoViolations(t *testing.T) []string {
	t.Helper()
	repoOnce.Do(func() { repoV, repoErr = check("../..") })
	if repoErr != nil {
		t.Fatal(repoErr)
	}
	return repoV
}

func expectNone(t *testing.T, match func(string) bool) {
	t.Helper()
	for _, v := range repoViolations(t) {
		if match(v) {
			t.Error(v)
		}
	}
}

func TestNoExec(t *testing.T) {
	expectNone(t, func(v string) bool { return strings.Contains(v, "os/exec") || strings.Contains(v, "plugin") })
}

func TestNoNet(t *testing.T) {
	expectNone(t, func(v string) bool {
		return strings.Contains(v, "imports net") || strings.Contains(v, "crypto/tls") || strings.Contains(v, "syscall/js")
	})
}

func TestKryptPackagesAreTheLibraryOnly(t *testing.T) {
	expectNone(t, func(v string) bool { return strings.Contains(v, "KRYPT package") })
	m, err := loadModule("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, tg := range targets {
		from, _, err := m.graph(targetContext(tg.goos, tg.goarch), "cmd/muster")
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range kryptAllowed {
			if _, ok := from[p]; !ok {
				t.Errorf("binary (%s) does not reach %s: the check would pass on nothing", tg.goos, p)
			}
		}
	}
}

// The check must name each KRYPT package that does not belong, or it proves nothing.
func TestKryptViolationsAreNamed(t *testing.T) {
	from := map[string]edge{"example.com/m/cmd/muster": {}}
	for _, p := range kryptAllowed {
		from[p] = edge{from: "example.com/m/cmd/muster", to: p}
	}
	if v := kryptViolations("linux", from); len(v) != 0 {
		t.Fatalf("the allowed packages are refused: %v", v)
	}
	for _, p := range []string{"server", "store", "store/remote", "vault", "chain", "cert", "keyfile", "cmd/kryptd", "internal/armor", "newpackage"} {
		g := map[string]edge{"example.com/m/cmd/muster": {}, kryptModule + "/sign": {from: "example.com/m/cmd/muster"}}
		g[kryptModule+"/"+p] = edge{from: kryptModule + "/sign", to: kryptModule + "/" + p}
		v := kryptViolations("linux", g)
		if len(v) != 1 || !strings.Contains(v[0], kryptModule+"/"+p) {
			t.Errorf("%s: %v", p, v)
		}
	}
	if v := kryptViolations("linux", map[string]edge{kryptModule: {}}); len(v) != 1 {
		t.Errorf("the module root: %v", v)
	}
	if v := kryptViolations("linux", map[string]edge{kryptModule + "x/server": {}}); len(v) != 0 {
		t.Errorf("another module whose name starts the same: %v", v)
	}
}

func TestNoProcessTableRead(t *testing.T) {
	expectNone(t, func(v string) bool { return strings.Contains(v, "names the process table") })
}

func TestNoRawInRenderers(t *testing.T) {
	expectNone(t, func(v string) bool { return strings.Contains(v, "calls Raw") })
}

func TestArchitecture(t *testing.T) {
	expectNone(t, func(string) bool { return true })
}

// TestPlantedViolationsAreCaught runs the rules on a small module under
// testdata that breaks each of them once.
func TestPlantedViolationsAreCaught(t *testing.T) {
	got, err := check("testdata/planted")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"binary (darwin): imports os/exec: example.com/planted/cmd/muster -> example.com/planted/internal/report -> os/exec",
		"binary (linux): imports os/exec:",
		"binary (windows): imports os/exec:",
		"internal/report: imports os/exec",
		"internal/report/report.go:11: a renderer calls Raw; write evidence through safeout",
		"binary (darwin): imports net/http:",
		"binary (darwin): imports net:",
		"internal/analysis: imports net/http",
		"internal/analysis: imports os; only cmd/muster, walk, bundle, tenant and store touch files",
		"internal/analysis/analysis.go:14: time.Now; take the time from internal/clock",
		"internal/analysis/analysis.go:16: time.Since; take the time from internal/clock",
		"internal/analysis/analysis.go:18: names the process table",
		"internal/analysis: core package imports edge package internal/store",
		"internal/model: base package imports internal/catalog",
		"internal/collect/claudecode/claudecode.go:5: Collect must return collect.Result and no error",
		"internal/census: a test imports os/exec; only internal/redact and scripts may",
		"internal/weird: not in the layer table",
		"internal/eval: imports test-only internal/testkit/x outside a test",
		"binary (windows): contains test-only example.com/planted/internal/testkit/x",
		"internal/parse: imports unsafe",
		"internal/walk/walk.go: imports unsafe",
		"binary (darwin): example.com/planted/internal/parse imports unsafe",
		"internal/analysis/analysis.go:20: time.Sleep; Muster is started by a scheduler and never waits",
		"internal/analysis/analysis.go:22: time.After; Muster is started by a scheduler and never waits",
		"internal/watch/watch.go:11: a goroutine in muster watch",
		"internal/watch/watch.go:12: a loop with no condition in muster watch",
		"internal/watch/watch.go:13: time.Sleep; Muster is started by a scheduler and never waits",
		"internal/watch/watch.go:18: os.StartProcess; Muster is started by a scheduler and never waits or starts a process",
		"internal/watch/watch.go:19: syscall.ForkExec; Muster is started by a scheduler and never waits or starts a process",
		"internal/watch: imports os/signal",
		"binary (darwin): imports os/signal:",
	}
	for _, w := range want {
		found := false
		for _, g := range got {
			if strings.HasPrefix(g, w) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("planted violation not caught: %s", w)
		}
	}
	if t.Failed() {
		t.Logf("caught:\n%s", strings.Join(got, "\n"))
	}
}

func TestLayerTable(t *testing.T) {
	cases := map[string]layer{
		"cmd/muster": cmdLayer, "internal/model": baseLayer, "internal/catalog": baseLayer,
		"internal/collect/codex": coreLayer, "internal/collect/cline": coreLayer, "internal/collect/continuedev": coreLayer, "internal/collect/goose": coreLayer, "internal/collect/acp": coreLayer, "internal/collect/zed": coreLayer, "internal/collect/jetbrains": coreLayer, "internal/seal": coreLayer, "internal/collect/gemini": coreLayer, "internal/procs": coreLayer, "internal/collect/openclaw": coreLayer, "internal/collect/windsurf": coreLayer, "internal/report": coreLayer, "internal/store": edgeLayer,
		"internal/testkit/schemacheck": testOnly, "internal/watch": edgeLayer, "internal/watch/x": unknownLayer, "scripts": toolLayer, "internal/model/sub": unknownLayer,
		"internal/walk/x": unknownLayer, "internal/other": unknownLayer, "cmd/other": unknownLayer,
	}
	for rel, want := range cases {
		if got := layerOf(rel); got != want {
			t.Errorf("layerOf(%s) = %s, want %s", rel, got, want)
		}
	}
	if escapePath("github.com/Vasant18/x") != "github.com/!vasant18/x" {
		t.Error("module cache escaping")
	}
}
