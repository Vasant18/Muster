package openclaw_test

import (
	"testing"

	"github.com/Vasant18/muster/internal/collect/openclaw"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

// FuzzCollectOpenClaw feeds arbitrary bytes in place of each fixture file: the
// collector never fails and what it returns is well formed.
func FuzzCollectOpenClaw(f *testing.F) {
	base := collecttest.Fixture(f, fixtureDir, nil)
	for i, in := range base {
		f.Add(uint8(i), in.Text)
	}
	f.Add(uint8(0), []byte(`{gateway:[],channels:{a:[],b:{enabled:[]}},skills:{load:{extraDirs:{}},entries:3},security:[],env:7,models:{providers:{x:{apiKey:{source:1}}}}}`))
	f.Add(uint8(0), []byte(`{gateway:{bind:{},port:[],auth:{token:[]}},gateway:3,channels:3,skills:{load:[1,{}]}}`))
	f.Fuzz(func(t *testing.T, idx uint8, data []byte) {
		in := base[int(idx)%len(base)]
		collecttest.Fuzz(t, openclaw.Collector{}, in, data)
	})
}
