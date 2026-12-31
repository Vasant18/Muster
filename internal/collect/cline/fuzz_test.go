package cline_test

import (
	"testing"

	"github.com/Vasant18/muster/internal/collect/cline"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

// FuzzCollectCline feeds arbitrary bytes to the collector for each fixture
// file: it never fails, and what it returns is well formed.
func FuzzCollectCline(f *testing.F) {
	base := collecttest.Fixture(f, fixtures+"cli-1", nil)
	base = append(base, collecttest.Fixture(f, fixtures+"vscode-1", nil)...)
	for i, in := range base {
		f.Add(uint8(i), in.Text)
	}
	f.Add(uint8(0), []byte(`{"mcpServers":[1,{"name":1,"env":[1],"disabled":{},"autoApprove":{"a":1},"type":[],"url":"x"}],"approve":1}`))
	f.Fuzz(func(t *testing.T, idx uint8, data []byte) {
		collecttest.Fuzz(t, cline.Collector{}, base[int(idx)%len(base)], data)
	})
}

// FuzzCollectRoo does the same for the Roo Code collector.
func FuzzCollectRoo(f *testing.F) {
	base := collecttest.Fixture(f, rooFixtures+"3.x", nil)
	base = append(base, collecttest.Fixture(f, rooFixtures+"3.x-flat", nil)...)
	for i, in := range base {
		f.Add(uint8(i), in.Text)
	}
	f.Add(uint8(2), []byte("customModes: &a [*a, {slug: 1, groups: [edit, [edit, 7]]}]"))
	f.Fuzz(func(t *testing.T, idx uint8, data []byte) {
		collecttest.Fuzz(t, cline.RooCollector{}, base[int(idx)%len(base)], data)
	})
}
