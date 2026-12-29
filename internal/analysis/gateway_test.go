package analysis

import (
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func gatewayFinding(t *testing.T, modes map[string]string) (string, bool) {
	t.Helper()
	b := &bld{}
	b.agent("openclaw", model.LocalAssistant, "alice", modes)
	for _, f := range b.run().Findings {
		if f.Rule == "MS-090" {
			if f.Severity != model.Critical {
				t.Errorf("severity %s", f.Severity.Name())
			}
			return f.Explanation.Raw(), true
		}
	}
	return "", false
}

func TestGatewayExposure(t *testing.T) {
	for _, tc := range []struct {
		bind, auth string
		fires      bool
		why        []string
	}{
		{"127.0.0.1:18789", "present", false, nil},
		{"localhost:18789", "present", false, nil},
		{"[::1]:18789", "present", false, nil},
		{"127.0.0.1", " Present ", false, nil},
		{"0.0.0.0:18789", "present", true, []string{"listens on 0.0.0.0:18789"}},
		{"[::]:18789", "present", true, []string{"listens on"}},
		{"192.168.1.20:18789", "present", true, []string{"listens on"}},
		{"tailnet", "present", true, []string{"listens on tailnet"}},
		{"auto:18789", "present", true, []string{"listens on"}},
		{"unknown", "present", true, []string{"listens on unknown"}},
		{"127.0.0.1:18789", "absent", true, []string{"no authentication"}},
		{"127.0.0.1:18789", "", true, []string{"no authentication"}},
		{"127.0.0.1:18789", "none", true, []string{"no authentication"}},
		{"0.0.0.0:18789", "absent", true, []string{"listens on", "no authentication"}},
	} {
		why, fires := gatewayFinding(t, map[string]string{"gateway_bind": tc.bind, "gateway_auth": tc.auth})
		if fires != tc.fires {
			t.Errorf("bind %q auth %q: fires %v", tc.bind, tc.auth, fires)
			continue
		}
		for _, w := range tc.why {
			if !strings.Contains(why, w) {
				t.Errorf("bind %q auth %q: %q does not say %q", tc.bind, tc.auth, why, w)
			}
		}
		if tc.auth == "present" && strings.Contains(why, "no authentication") {
			t.Errorf("bind %q: says there is no authentication", tc.bind)
		}
	}
}

func TestNoGatewayNoExposureFinding(t *testing.T) {
	if _, fires := gatewayFinding(t, nil); fires {
		t.Error("an assistant with no gateway setting raises MS-090")
	}
}

func TestGatewayRuleIsForLocalAssistantsOnly(t *testing.T) {
	b := &bld{}
	b.agent("claude-code", model.CodingAgent, "alice", map[string]string{"gateway_bind": "0.0.0.0:1", "gateway_auth": "absent"})
	if hasRule(b.run(), "MS-090") {
		t.Error("a coding agent raises MS-090")
	}
}

func TestLiteralKeyOfALocalAssistant(t *testing.T) {
	for place, want := range map[model.Place]bool{
		model.PlaceConfigLiteral: true, model.PlaceEnvLiteral: true, model.PlaceHeaderLiteral: true,
		model.PlaceEnvReference: false, model.PlaceHeaderReference: false,
	} {
		b := &bld{}
		a := b.agent("openclaw", model.LocalAssistant, "alice", nil)
		b.cred(a.ID, place, "channels.telegram.botToken", "", false)
		if got := hasRule(b.run(), "MS-091"); got != want {
			t.Errorf("%s: MS-091 %v", place, got)
		}
	}
}
