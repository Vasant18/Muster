package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/model"
)

func (ta *testApp) tenantPath(name string) string {
	return filepath.Join(ta.env["MUSTER_HOME"], "tenants", "acme", filepath.FromSlash(name))
}

// later moves the clock on, so the next snapshot sorts after the last.
func (ta *testApp) later(d time.Duration) {
	ta.clock = clock.Fixed{T: ta.clock.Now().Add(d)}
}

// censusOfBob imports one bypass-mode bundle and takes a census.
func censusOfBob(t *testing.T) *testApp {
	t.Helper()
	ta := newTestApp(t)
	ta.initAcme(t)
	if c := ta.do("import", laptopBundle(t, ta, t0, bypass)); c != exitOK {
		t.Fatalf("import %d: %s", c, ta.err.String())
	}
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census %d: %s", c, ta.err.String())
	}
	ta.later(time.Hour)
	ta.out.Reset()
	ta.err.Reset()
	return ta
}

func TestCensusReadsWeights(t *testing.T) {
	ta := censusOfBob(t)
	before, _ := latestSnapshot(t, ta)
	var toml strings.Builder
	toml.WriteString("schema = \"muster.weights/1.0\"\n[points]\n")
	seen := map[string]bool{}
	for _, f := range before.Findings {
		key := f.Rule + "." + f.Severity.Name()
		if f.Severity >= model.Medium && !strings.HasPrefix(f.Rule, "MS-9") && !seen[key] {
			seen[key] = true
			fmt.Fprintf(&toml, "%q = 100\n", key)
		}
	}
	if len(seen) == 0 || len(before.Scores) == 0 {
		t.Fatal("the fixture has no scoring finding")
	}
	write(t, ta.tenantPath("weights.toml"), toml.String())
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census %d: %s", c, ta.err.String())
	}
	after, _ := latestSnapshot(t, ta)
	if after.Scores[0].Score <= before.Scores[0].Score {
		t.Errorf("score %d, was %d", after.Scores[0].Score, before.Scores[0].Score)
	}
}

func TestCensusReadsOwners(t *testing.T) {
	ta := censusOfBob(t)
	write(t, ta.tenantPath("owners.csv"), "account,owner,cost\nbob,bob@example.com,3\n")
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census %d: %s", c, ta.err.String())
	}
	if _, data := latestSnapshot(t, ta); !bytes.Contains(data, []byte("bob@example.com")) {
		t.Error("the owner is not in the snapshot")
	}
	if !strings.Contains(ta.err.String(), "column cost is ignored") {
		t.Errorf("stderr: %s", ta.err.String())
	}
}

func TestCensusRefusesBadInputs(t *testing.T) {
	for name, body := range map[string]string{
		"weights.toml":      "schema = \"muster.weights/1.0\"\n[points]\n\"MS-001.critical\" = 1000\n",
		"owners.csv":        "nothing\n",
		"registry.json":     "{}\n",
		"registry-map.toml": "schema = \"muster.registry-map/1.0\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			ta := censusOfBob(t)
			_, first := latestSnapshot(t, ta)
			if name == "registry-map.toml" {
				write(t, ta.tenantPath("registry.json"), "[]\n")
				write(t, ta.tenantPath("registry.loaded"), "2027-01-08T09:12:44Z\n")
			}
			write(t, ta.tenantPath(name), body)
			if c := ta.do("census"); c != exitRefused {
				t.Fatalf("census %d: %s", c, ta.err.String())
			}
			if _, now := latestSnapshot(t, ta); !bytes.Equal(first, now) {
				t.Error("a snapshot was written")
			}
		})
	}
}

func TestRegistry(t *testing.T) {
	ta := censusOfBob(t)
	export := []byte(`[{"name":"finance-agent","owner":"bob@example.com","status":"active"}]` + "\n")
	src := filepath.Join(ta.dir, "agents.json")
	write(t, src, string(export))
	if c := ta.do("registry", src); c != exitOK {
		t.Fatalf("registry %d: %s", c, ta.err.String())
	}
	if got := ta.out.String(); got != "registry: 1 agent(s)\n" {
		t.Errorf("stdout %q", got)
	}
	stored, err := os.ReadFile(ta.tenantPath("registry.json"))
	if err != nil || !bytes.Equal(stored, export) {
		t.Fatalf("stored: %v", err)
	}
	ta.later(time.Hour)
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census %d: %s", c, ta.err.String())
	}
	snap, _ := latestSnapshot(t, ta)
	sum := sha256.Sum256(export)
	if snap.Registry == nil || snap.Registry.Digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("registry state: %+v", snap.Registry)
	}
	var agent model.ID
	for _, r := range snap.Records {
		if a, ok := r.(*model.Agent); ok {
			agent = a.ID
			if a.Registry != model.RegistryUnknown {
				t.Errorf("status %q", a.Registry)
			}
		}
	}
	write(t, ta.tenantPath("registry-map.toml"),
		"schema = \"muster.registry-map/1.0\"\n[map]\n\""+string(agent)+"\" = \"finance-agent\"\n")
	ta.later(time.Hour)
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census %d: %s", c, ta.err.String())
	}
	snap, _ = latestSnapshot(t, ta)
	for _, r := range snap.Records {
		if a, ok := r.(*model.Agent); ok && a.Registry == model.RegistryUnknown {
			t.Error("a mapped agent is still unknown")
		}
	}
}

func TestRegistryExitCodes(t *testing.T) {
	ta := newTestApp(t)
	src := filepath.Join(ta.dir, "agents.json")
	write(t, src, "[]\n")
	if c := ta.do("registry", src); c != exitUsage {
		t.Errorf("no tenant: %d", c)
	}
	ta.initAcme(t)
	if c := ta.do("registry"); c != exitUsage {
		t.Errorf("no file: %d", c)
	}
	if c := ta.do("registry", "--nope", src); c != exitUsage {
		t.Errorf("unknown flag: %d", c)
	}
	write(t, src, "{\"not\":\"a list\"}\n")
	if c := ta.do("registry", src); c != exitRefused {
		t.Errorf("bad export: %d", c)
	}
	if _, err := os.Lstat(ta.tenantPath("registry.json")); err == nil {
		t.Error("a refused export was stored")
	}
	if c := ta.do("registry", filepath.Join(ta.dir, "absent.json")); c == exitOK {
		t.Error("absent file accepted")
	}
}

func TestCensusFailOn(t *testing.T) {
	ta := censusOfBob(t)
	for _, tc := range []struct {
		level string
		want  int
	}{{"info", exitFindings}, {"medium", exitFindings}, {"none", exitOK}, {"severe", exitUsage}} {
		ta.later(time.Hour)
		if c := ta.do("census", "--fail-on", tc.level); c != tc.want {
			t.Errorf("--fail-on %s: exit %d, want %d: %s", tc.level, c, tc.want, ta.err.String())
		}
	}
}
