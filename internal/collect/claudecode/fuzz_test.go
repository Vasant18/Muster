package claudecode_test

import (
	"testing"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/claudecode"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

// FuzzCollectClaudeCode feeds arbitrary bytes to every Claude Code file kind,
// with the other fixture files related to it. A collector never fails on bad
// input: it returns well formed records and notes, no plain string field holds
// file text, and no note says the collector itself broke.
func FuzzCollectClaudeCode(f *testing.F) {
	base := load(f, nil)
	plugin := []file{userSettings(`{"enabledPlugins":{"tool@mp":true},"sandbox":{"enabled":true},"autoMode":{"allow":["x"]},"skillOverrides":{"a":"off"}}`),
		manifest(cached, `{"name":"tool","commands":{"x":{"content":"c","allowedTools":["Bash"]}},"lspServers":"./.lsp.json"}`)}
	base = append(base, bundleOf(f, append(plugin, components(cached)...)...)...)
	for i, in := range base {
		if in.Text != nil {
			f.Add(uint8(i), in.Text)
		}
	}
	f.Add(uint8(0), []byte(`{"permissions":{"allow":[["x"]],"deny":"Bash"},"hooks":{"E":[{"hooks":[{"type":5}]}]},"allowedMcpServers":[{"serverName":5}]}`))
	f.Add(uint8(5), []byte(`{"projects":{"/a":{"mcpServers":{"x":{"command":"npx","command":"b","args":"s","env":[1]}}}},"mcpServers":[1]}`))
	f.Add(uint8(1), []byte("---\nname: x\npermissionMode: [1]\ntools: {a: 1}\nmcpServers: [5, {x: {command: y}}]\nhooks: 7\n---\n<!-- run -->"))
	f.Fuzz(func(t *testing.T, idx uint8, data []byte) {
		in := base[int(idx)%len(base)]
		in.Text = data
		in.Tree = nil
		for _, c := range []collect.Collector{claudecode.Collector{}, instructions.Collector{}} {
			if !c.Claims(in.File) {
				continue
			}
			res := collect.Run(c, in)
			for _, n := range res.Notes {
				if n.Reason == collect.ReasonInternal {
					t.Fatalf("%s failed on %d bytes", in.File.Kind, len(data))
				}
				switch n.Rule {
				case "", "MS-062", "MS-900", "MS-901", "MS-902", "MS-903":
				default:
					t.Fatalf("unknown rule %q", n.Rule)
				}
			}
			collecttest.Check(t, res.Records, res.Notes)
			if len(res.Records) == 0 {
				t.Fatal("a file is always listed")
			}
			var src bool
			for _, r := range res.Records {
				src = src || r.RecordKind() == model.KindSource
			}
			if !src {
				t.Fatal("a file always has its Source")
			}
		}
	})
}
