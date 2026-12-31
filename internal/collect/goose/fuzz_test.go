package goose_test

import (
	"testing"

	"github.com/Vasant18/muster/internal/collect/goose"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

// FuzzCollectGoose feeds arbitrary bytes to the collector for each fixture
// file: it never fails, and what it returns is well formed.
func FuzzCollectGoose(f *testing.F) {
	base := collecttest.Fixture(f, fixtures+"1.x-desktop", nil)
	for _, dir := range []string{"1.x-cli", "1.x-flat"} {
		base = append(base, collecttest.Fixture(f, fixtures+dir, nil)...)
	}
	for i, in := range base {
		f.Add(uint8(i), in.Text)
	}
	f.Add(uint8(0), []byte("extensions: [1, {name: 1, cmd: [1], envs: 1, env_keys: [[1], {a: 1}], enabled: x}]\nGOOSE_MODE: {a: 1}\n"))
	f.Add(uint8(1), []byte("always_allow: [[{name: 1}], {a: false}, 7]\nx: &a [*a]\n"))
	f.Add(uint8(4), []byte(`{"hooks":[1,{"hooks":7,"matcher":[1],"command":{}}]}`))
	f.Fuzz(func(t *testing.T, idx uint8, data []byte) {
		collecttest.Fuzz(t, goose.Collector{}, base[int(idx)%len(base)], data)
	})
}
