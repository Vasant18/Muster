// Package cursor reads Cursor's MCP server files: the user's ~/.cursor/mcp.json
// and a project's .cursor/mcp.json. Cursor's own rules files are instruction
// files, read by the instructions collector. One Agent per host and OS user,
// one user Context and one per project.
package cursor

import (
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

const (
	// Name is the collector's name and the agent's tool.
	Name    = "cursor"
	version = "1"

	// KindMCP is the allowlist kind of an mcp.json file.
	KindMCP = "cursor/mcp"
)

var topKeys = []string{"mcpServers"}

// Collector reads Cursor files.
type Collector struct{}

func (Collector) Name() string    { return Name }
func (Collector) Version() string { return version }

func (Collector) Claims(f collect.File) bool { return f.Kind == KindMCP }

// Collect never fails: a file it cannot read becomes a Source and a note.
func (Collector) Collect(in collect.Input) collect.Result {
	s := scaffold.New(in, Name, "Cursor", model.CodingAgent, "user")
	root := s.Parse(parse.JSONC)
	c := s.FileContext()
	if root != nil {
		// Whether a server is switched on is kept in Cursor's own state, not in
		// this file: every server the file declares counts, as "if enabled".
		s.Servers(c, root, "mcpServers", nil)
		s.EnvFiles(root, "mcpServers")
		s.Unknown(root, "", topKeys, "")
	}
	s.Limits("Cursor keeps its auto-run setting and which servers are switched on in its application state, which Muster does not read: autonomy is unknown and every declared server counts as active if enabled")
	return s.Result()
}
