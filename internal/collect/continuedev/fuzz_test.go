package continuedev_test

import (
	"testing"

	"github.com/Vasant18/muster/internal/collect/continuedev"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

// FuzzCollectContinue feeds arbitrary bytes to the collector for each fixture
// file: it never fails, and what it returns is well formed.
func FuzzCollectContinue(f *testing.F) {
	base := collecttest.Fixture(f, fixtures+"1.x", nil)
	for _, dir := range []string{"0.x-json", "1.x-blocks", "1.x-flat"} {
		base = append(base, collecttest.Fixture(f, fixtures+dir, nil)...)
	}
	for i, in := range base {
		f.Add(uint8(i), in.Text)
	}
	f.Add(uint8(0), []byte("mcpServers: [1, {uses: 'a@'}, {uses: 7, override: 1, with: [1]}]\nmodels: {apiBase: [1]}\nrules: &a [*a]\ndata: [{destination: 'file:'}]\n"))
	f.Fuzz(func(t *testing.T, idx uint8, data []byte) {
		collecttest.Fuzz(t, continuedev.Collector{}, base[int(idx)%len(base)], data)
	})
}
