package gemini_test

import (
	"testing"

	"github.com/Vasant18/muster/internal/collect/gemini"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

// FuzzCollectGemini feeds arbitrary bytes in place of each fixture file: the
// collector never fails and what it returns is well formed.
func FuzzCollectGemini(f *testing.F) {
	base := collecttest.Fixture(f, nested, nil)
	base = append(base, collecttest.Fixture(f, flat, nil)...)
	for i, in := range base {
		f.Add(uint8(i), in.Text)
	}
	f.Add(uint8(0), []byte(`{"general":1,"tools":{"allowed":3,"exclude":[{}],"core":"x"},"mcp":{"allowed":{},"excluded":7},"mcpServers":{"a":{"includeTools":1,"trust":[],"httpUrl":5}}}`))
	f.Add(uint8(0), []byte(`{"approvalMode":[],"allowedTools":{"a":1},"excludeTools":1,"coreTools":null,"allowMCPServers":1,"excludeMCPServers":"x","mcpServers":[1]}`))
	f.Fuzz(func(t *testing.T, idx uint8, data []byte) {
		in := base[int(idx)%len(base)]
		collecttest.Fuzz(t, gemini.Collector{}, in, data)
	})
}
