package cursor_test

import (
	"testing"

	"github.com/Vasant18/muster/internal/collect/cursor"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

// FuzzCollectCursor feeds arbitrary bytes to the Cursor collector for each
// fixture file: it never fails, and what it returns is well formed.
func FuzzCollectCursor(f *testing.F) {
	base := collecttest.Fixture(f, fixture, nil)
	for i, in := range base {
		f.Add(uint8(i), in.Text)
	}
	f.Add(uint8(0), []byte(`{"mcpServers":{"a":{"command":["x"],"args":{"k":1},"env":[1],"envFile":{},"url":5,"headers":"h","auth":[]},"b":7},"mcpServers":[]}`))
	f.Fuzz(func(t *testing.T, idx uint8, data []byte) {
		collecttest.Fuzz(t, cursor.Collector{}, base[int(idx)%len(base)], data)
	})
}
