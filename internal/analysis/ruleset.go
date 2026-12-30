package analysis

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

// RuleInfo describes one rule for `muster rules`.
type RuleInfo struct {
	ID       string
	Severity string
	Title    string
}

// Rules lists every rule this version checks, in ID order.
var Rules = []RuleInfo{
	{"MS-001", "critical / high", "Private data, untrusted input and a way out meet in one context (the lethal trifecta)"},
	{"MS-002", "high / medium", "The trifecta is possible: every leg is present or may be"},
	{"MS-010", "high", "A secret is written in a config file as a literal value"},
	{"MS-011", "high", "A credential file is readable by others or sits in a synced folder"},
	{"MS-012", "medium", "A helper command prints the credential"},
	{"MS-020", "high / medium", "A local server runs an unpinned package: the next start may run other code"},
	{"MS-021", "medium", "A server's package comes from a path outside the project and home, a git URL, another registry, or a near copy of a known name"},
	{"MS-022", "high", "A remote server has no authentication"},
	{"MS-023", "high", "A remote server uses plain HTTP or an IP address"},
	{"MS-024", "medium", "A server is trusted: its tools run without asking"},
	{"MS-025", "high / medium", "An editor runs tools of an MCP server without asking: a pre-approved list that is not read-only"},
	{"MS-030", "critical / high", "The agent may write or run code without asking (bypass or auto mode, full-access sandbox, approval never)"},
	{"MS-031", "medium", "An allow rule matches every command or tool"},
	{"MS-032", "medium", "Managed settings can be undone: hooks turned off, or bypass mode not disabled"},
	{"MS-033", "high / info", "A project file tries to loosen permissions"},
	{"MS-040", "medium / low", "AI traffic that no known agent explains"},
	{"MS-041", "medium", "The agent is not in the registry"},
	{"MS-042", "low", "A registry entry matched no agent for too long"},
	{"MS-050", "high / medium", "A hook runs a command"},
	{"MS-051", "high", "A hook is defined in a project file"},
	{"MS-060", "high / medium", "A skill or plugin comes from a source not on the allow list"},
	{"MS-061", "medium", "A skill or instruction file changed since the previous snapshot"},
	{"MS-062", "medium", "An instruction file hides text"},
	{"MS-064", "medium", "An extension gallery is set to a host that is not the product's own or on the allow list"},
	{"MS-070", "critical / high", "An untrusted trigger starts a CI agent that holds secrets or a write token"},
	{"MS-071", "high", "A CI agent's token may write"},
	{"MS-072", "critical", "An agent action input lets anyone start the agent"},
	{"MS-073", "medium", "A workflow step uses an action not pinned to a commit"},
	{"MS-080", "high", "A SaaS agent holds broad permissions"},
	{"MS-081", "high", "A SaaS agent has no accountable owner"},
	{"MS-082", "high", "A SaaS agent has access that the whole account granted"},
	{"MS-083", "high", "A cloud agent holds administrator permissions"},
	{"MS-084", "high", "A cloud agent's endpoint accepts callers that did not sign in"},
	{"MS-085", "high", "A cloud agent can read every secret in its account, subscription, project, cluster or namespace"},
	{"MS-086", "high / medium", "A low-code agent that anyone can start can act"},
	{"MS-087", "high", "The model of a low-code agent can choose to run code"},
	{"MS-088", "high", "A low-code agent runs as a highly privileged identity"},
	{"MS-089", "high", "A low-code agent has no accountable owner"},
	{"MS-090", "critical", "A local assistant's gateway listens beyond this machine or has no authentication"},
	{"MS-091", "high", "A local assistant's config holds a literal key"},
	{"MS-100", "medium", "No owner was found for the agent"},
	{"MS-110", "high", "A permission or mode became looser since the previous snapshot"},
	{"MS-111", "high", "A server kept its name but now runs other code"},
	{"MS-112", "high", "A server's pin got weaker"},
	{"MS-900", "info", "A file could not be read in full"},
	{"MS-901", "low", "A file's format is newer than the collector knows"},
	{"MS-902", "low / medium", "A file was skipped"},
	{"MS-903", "critical", "A secret was found in a script bundle and redacted"},
	{"MS-904", "high", "Two hosts gave different fields for one record; the riskier reading is used"},
}

// RulesText is the text `muster rules` prints: each rule, its severity, its
// standards labels and the default points.
func RulesText(cat *catalog.Catalog, wt Weights, only ...string) string {
	if wt.Points == nil {
		wt = DefaultWeights()
	}
	var b strings.Builder
	for _, r := range Rules {
		if len(only) > 0 && !slices.Contains(only, r.ID) {
			continue
		}
		fmt.Fprintf(&b, "%s  %-15s  %s\n", r.ID, r.Severity, r.Title)
		if cat != nil {
			if l := cat.Labels(r.ID).All(); len(l) > 0 {
				fmt.Fprintf(&b, "        labels: %s\n", strings.Join(l, ", "))
			}
		}
		var pts []string
		for _, sev := range []string{"critical", "high", "medium"} {
			if !strings.Contains(r.Severity, sev) {
				continue
			}
			s, _ := model.ParseSeverity(sev)
			if p := wt.points(r.ID, s, ""); p > 0 {
				pts = append(pts, fmt.Sprintf("%g %s", p, sev))
			}
		}
		if len(pts) > 0 {
			fmt.Fprintf(&b, "        points: %s\n", strings.Join(pts, ", "))
		}
	}
	b.WriteString("\nThe score is a sorting aid: the report lists every finding and the points behind it.\n")
	return b.String()
}
