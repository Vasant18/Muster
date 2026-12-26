package codex_test

import (
	"testing"

	"github.com/Vasant18/muster/internal/collect/codex"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

// FuzzCollectCodex feeds arbitrary bytes in place of each fixture file: the
// collector never fails and what it returns is well formed.
func FuzzCollectCodex(f *testing.F) {
	base := collecttest.Fixture(f, fixture, nil)
	for i, in := range base {
		f.Add(uint8(i), in.Text)
	}
	f.Add(uint8(0), []byte("profile = 1\nprofiles = [1]\nprojects = \"x\"\nhooks = 3\nplugins = 2\nmodel_providers = []\ntools = 1\n"))
	f.Add(uint8(0), []byte("[profiles]\na = 1\n[hooks]\nstate = []\nStop = [1, {hooks = [2, {command = [1]}]}]\n[plugins]\nb = 3\n"))
	f.Fuzz(func(t *testing.T, idx uint8, data []byte) {
		in := base[int(idx)%len(base)]
		collecttest.Fuzz(t, codex.Collector{}, in, data)
	})
}
