package claudedesktop_test

import (
	"testing"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/claudedesktop"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

// FuzzCollectDesktop feeds arbitrary bytes to both Claude Desktop file kinds.
func FuzzCollectDesktop(f *testing.F) {
	f.Add(false, read(f, "claude_desktop_config.json"))
	f.Add(true, read(f, "extension/manifest.json"))
	f.Add(true, read(f, "extension-newer/manifest.json"))
	f.Add(false, []byte(`{"mcpServers":{"x":{"command":["a"],"args":"b","env":[1],"headers":"h"},"y":5},"mcpServers":[1]}`))
	f.Add(true, []byte(`{"name":5,"server":[1],"user_config":[{"sensitive":true}]}`))
	f.Fuzz(func(t *testing.T, extension bool, data []byte) {
		spec := configSpec
		if extension {
			spec = extSpec
		}
		in := collecttest.Input(t, spec, data)
		res := collect.Run(claudedesktop.Collector{}, in)
		for _, n := range res.Notes {
			if n.Reason == collect.ReasonInternal {
				t.Fatalf("failed on %d bytes", len(data))
			}
		}
		collecttest.Check(t, res.Records, res.Notes)
		if len(res.Records) == 0 {
			t.Fatal("a file is always listed")
		}
	})
}
