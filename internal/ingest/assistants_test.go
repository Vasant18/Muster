package ingest_test

import (
	"slices"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func TestOpenClawGatewayAndKeysBecomeFindings(t *testing.T) {
	m := newBundle()
	m.file("~alice/.openclaw/openclaw.json", "openclaw/config", "user",
		`{gateway:{bind:"lan",port:18789},models:{providers:{a:{apiKey:"MUSTER-REDACTED-l32-0123456789ab"}}},channels:{telegram:{}}}`)
	snap := take(t, m.read(t, model.HostID(tenant, "host-a")))
	path := []string{"~alice/.openclaw/openclaw.json"}
	for _, rule := range []string{"MS-090", "MS-091", "MS-001"} {
		if got := findings(snap, rule); !slices.Equal(got, path) {
			t.Errorf("%s on %v", rule, got)
		}
	}
	if got := findings(snap, "MS-900"); len(got) != 0 {
		t.Errorf("the file was read, yet MS-900 on %v", got)
	}
}

func TestOpenClawOnLoopbackWithAuthRaisesNoGatewayFinding(t *testing.T) {
	m := newBundle()
	m.file("~alice/.openclaw/openclaw.json", "openclaw/config", "user",
		`{gateway:{bind:"loopback",port:18789,auth:{token:"env:GW"}},models:{providers:{a:{apiKey:"env:KEY"}}}}`)
	snap := take(t, m.read(t, model.HostID(tenant, "host-a")))
	for _, rule := range []string{"MS-090", "MS-091"} {
		if got := findings(snap, rule); len(got) != 0 {
			t.Errorf("%s on %v", rule, got)
		}
	}
}

func TestGeminiTrustedServerRaisesMS024(t *testing.T) {
	m := newBundle()
	m.file("~alice/.gemini/settings.json", "gemini/settings", "user",
		`{"mcpServers":{"build":{"command":"python3","args":["serve.py"],"trust":true},"docs":{"command":"python3","args":["docs.py"]}}}`)
	snap := take(t, m.read(t, model.HostID(tenant, "host-a")))
	if got := findings(snap, "MS-024"); !slices.Equal(got, []string{"~alice/.gemini/settings.json"}) {
		t.Errorf("MS-024 on %v", got)
	}
	n := 0
	for _, f := range snap.Findings {
		if f.Rule == "MS-024" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d MS-024 findings, want one for the trusted server", n)
	}
	if got := findings(snap, "MS-900"); len(got) != 0 {
		t.Errorf("MS-900 on %v", got)
	}
}
