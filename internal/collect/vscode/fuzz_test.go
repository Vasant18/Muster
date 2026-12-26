package vscode_test

import (
	"testing"

	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

// FuzzCollectVSCode feeds arbitrary bytes to both collectors for each
// fixture file: they never fail and what they return is well formed.
func FuzzCollectVSCode(f *testing.F) {
	base := collecttest.Fixture(f, fixture, nil)
	for i, in := range base {
		f.Add(uint8(i), in.Text)
	}
	f.Add(uint8(1), []byte(`{"chat.tools.global.autoApprove":["x"],"chat.tools.terminal.autoApprove":{"a":{"approve":1},"b":[]},"chat.mcp.access":5,"mcp":{"servers":7}}`))
	f.Add(uint8(0), []byte(`{"inputs":5,"servers":{"a":{"command":[1],"envFile":{},"headers":"x"},"b":3}}`))
	f.Add(uint8(6), []byte(`{"trusted_folders":{"a":1},"logged_in_users":"x","token":"MUSTER-REDACTED-l16-0123456789ab"}`))
	f.Fuzz(func(t *testing.T, idx uint8, data []byte) {
		in := base[int(idx)%len(base)]
		collecttest.Fuzz(t, collector(in), in, data)
	})
}
