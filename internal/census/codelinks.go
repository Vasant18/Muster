package census

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

// ErrCodeLinks is returned for a code-links.csv that cannot be read.
var ErrCodeLinks = errors.New("census: code-links.csv is not valid")

// ParseCodeLinks reads code-links.csv: one row per cloud agent, with the
// columns agent (cloud:<provider>:<account>:<resource>) and repo. The notes say
// which rows were ignored; they never quote a cell.
func ParseCodeLinks(data []byte) ([]CodeLink, []string, error) {
	data = []byte(strings.TrimPrefix(string(data), "\ufeff"))
	header, _, _ := strings.Cut(string(data), "\n")
	res := parse.Parse(parse.CSV, data, parse.ConfigLimits(nil))
	if res.Refusal != nil {
		return nil, nil, fmt.Errorf("%w: could not be read: %s", ErrCodeLinks, res.Refusal.Reason)
	}
	rows := res.Tree.Root
	if strings.TrimSpace(header) == "" || rows == nil || rows.Kind != parse.List {
		return nil, nil, fmt.Errorf("%w: no header row", ErrCodeLinks)
	}
	hdr := parse.Parse(parse.CSV, []byte(header+"\n"+header), parse.ConfigLimits(nil))
	if hdr.Refusal != nil || hdr.Tree.Root == nil || len(hdr.Tree.Root.Items) != 1 {
		return nil, nil, fmt.Errorf("%w: the header row could not be read", ErrCodeLinks)
	}
	columns := map[string]string{}
	var notes []string
	for _, e := range hdr.Tree.Root.Items[0].Entries {
		switch name := strings.ToLower(strings.TrimSpace(e.Key)); name {
		case "agent", "repo":
			if _, dup := columns[name]; dup {
				return nil, nil, fmt.Errorf("%w: two %s columns", ErrCodeLinks, name)
			}
			columns[name] = e.Key
		default:
			notes = append(notes, "column "+e.Key+" is ignored")
		}
	}
	for _, c := range []string{"agent", "repo"} {
		if _, ok := columns[c]; !ok {
			return nil, nil, fmt.Errorf("%w: no %s column", ErrCodeLinks, c)
		}
	}
	var out []CodeLink
	for _, row := range rows.Items {
		cell := func(c string) string {
			s, _ := row.Get(columns[c]).Str()
			return strings.TrimSpace(s)
		}
		agent, repo := cell("agent"), cell("repo")
		switch {
		case agent == "" || repo == "":
			notes = append(notes, fmt.Sprintf("line %d: agent or repo is empty, row ignored", row.Line))
		case !strings.HasPrefix(agent, "cloud:"):
			notes = append(notes, fmt.Sprintf("line %d: agent does not start with cloud:, row ignored", row.Line))
		default:
			out = append(out, CodeLink{Agent: agent, Repo: repo})
		}
	}
	return out, notes, nil
}
