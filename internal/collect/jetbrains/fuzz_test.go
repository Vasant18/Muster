package jetbrains_test

import (
	"testing"

	"github.com/Vasant18/muster/internal/collect/jetbrains"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

// FuzzCollectJetBrains feeds arbitrary bytes to the collector for each fixture
// file: it never fails, and what it returns is well formed.
func FuzzCollectJetBrains(f *testing.F) {
	base := collecttest.Fixture(f, fixtures+"2025", nil)
	base = append(base, collecttest.Fixture(f, fixtures+"flat", nil)...)
	for i, in := range base {
		f.Add(uint8(i), in.Text)
	}
	f.Add(uint8(0), []byte(`{"default_mcp_settings":{"use_idea_mcp":[],"idea_mcp_allowed_tools":[[1],"a )("]},"agent_servers":{"":7}}`))
	f.Fuzz(func(t *testing.T, idx uint8, data []byte) {
		collecttest.Fuzz(t, jetbrains.Collector{}, base[int(idx)%len(base)], data)
	})
}
