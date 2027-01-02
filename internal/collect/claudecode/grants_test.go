package claudecode

import (
	"testing"

	"github.com/Vasant18/muster/internal/parse"
)

func TestAProjectEntryThatEnablesEveryServerGrants(t *testing.T) {
	for entry, want := range map[string]bool{
		`{}`:                                      false,
		`{"enableAllProjectMcpServers": true}`:    true,
		`{"enableAllProjectMcpServers": " Yes"}`:  true,
		`{"enableAllProjectMcpServers": false}`:   false,
		`{"enableAllProjectMcpServers": "no"}`:    false,
		`{"enableAllProjectMcpServers": {"x":1}}`: false,
	} {
		res := parse.Parse(parse.JSON5, []byte(entry), parse.Limits{})
		if got := Grants(res.Tree.Root); got != want {
			t.Errorf("%s: %v", entry, got)
		}
	}
}
