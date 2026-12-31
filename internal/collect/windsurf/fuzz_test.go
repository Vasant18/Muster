package windsurf_test

import (
	"testing"

	"github.com/Vasant18/muster/internal/collect/windsurf"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

// FuzzCollectWindsurf feeds arbitrary bytes to the collector for each fixture
// file: it never fails, and what it returns is well formed.
func FuzzCollectWindsurf(f *testing.F) {
	base := collecttest.Fixture(f, fixtures+"devin-1", nil)
	base = append(base, collecttest.Fixture(f, fixtures+"codeium-1", nil)...)
	for i, in := range base {
		f.Add(uint8(i), in.Text)
	}
	f.Add(uint8(0), []byte(`{"mcpServers":[1,{"name":1,"env":[1],"disabled":{},"disabledTools":{"a":1},"transport":[],"oauthClientSecret":{}}],"permissions":5,"hooks":7,"proxy":"x"}`))
	f.Fuzz(func(t *testing.T, idx uint8, data []byte) {
		collecttest.Fuzz(t, windsurf.Collector{}, base[int(idx)%len(base)], data)
	})
}
