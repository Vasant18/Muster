package zed_test

import (
	"testing"

	"github.com/Vasant18/muster/internal/collect/zed"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

// FuzzCollectZed feeds arbitrary bytes to the collector for each fixture file:
// it never fails, and what it returns is well formed.
func FuzzCollectZed(f *testing.F) {
	base := collecttest.Fixture(f, fixtures+"1.x", nil)
	for _, dir := range []string{"0.x-legacy", "1.x-flat"} {
		base = append(base, collecttest.Fixture(f, fixtures+dir, nil)...)
	}
	for i, in := range base {
		f.Add(uint8(i), in.Text)
	}
	f.Add(uint8(0), []byte(`{"agent":{"tool_permissions":{"default":1,"tools":{"a b)(":[{"pattern":"("}],"mcp:":7}},"profiles":[[]],"sandbox_permissions":[]}}`))
	f.Add(uint8(0), []byte(`{"context_servers":{"":{"command":{"path":1,"args":{}}}},"agent_servers":[{"name":[],"command":{},"env":[]}]}`))
	f.Fuzz(func(t *testing.T, idx uint8, data []byte) {
		collecttest.Fuzz(t, zed.Collector{}, base[int(idx)%len(base)], data)
	})
}
