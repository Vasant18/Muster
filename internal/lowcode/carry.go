package lowcode

import (
	"fmt"
	"slices"

	"github.com/Vasant18/muster/internal/model"
)

// Carry joins the records of a partial import with those of the last complete
// import of the same account. A partial import never proves absence: an agent,
// a permission or an owner the earlier import had and this one lacks stays, and
// the agent is marked carried. Where both have a record, this import's wins.
func Carry(now, earlier Result) (Result, string) {
	have := map[model.ID]bool{}
	agents := map[model.ID]*model.Agent{}
	ctxAgent := map[model.ID]model.ID{}
	for _, r := range now.Records {
		have[r.RecordID()] = true
		switch x := r.(type) {
		case *model.Agent:
			agents[x.ID] = x
		case *model.Context:
			ctxAgent[x.ID] = x.Agent
		}
	}
	for _, r := range earlier.Records {
		if c, ok := r.(*model.Context); ok {
			if _, there := ctxAgent[c.ID]; !there {
				ctxAgent[c.ID] = c.Agent
			}
		}
	}
	missing := map[model.ID]bool{}
	for _, r := range earlier.Records {
		if a, ok := r.(*model.Agent); ok && !have[a.ID] {
			missing[a.ID] = true
		}
	}
	out := Result{Records: slices.Clone(now.Records), Notes: now.Notes, Info: now.Info}
	wholeAgents, perms, owners := len(missing), 0, 0
	for _, r := range earlier.Records {
		switch x := r.(type) {
		case *model.Agent:
			if missing[x.ID] {
				c := *x
				c.Modes = map[string]model.Text{}
				for k, v := range x.Modes {
					c.Modes[k] = v
				}
				c.Modes[model.ModeLowcodeCarried] = model.T("true")
				out.Records = append(out.Records, &c)
				continue
			}
			if cur := agents[x.ID]; cur != nil && cur.Owner == "" && x.Owner != "" {
				cur.Owner, cur.OwnerSource = x.Owner, x.OwnerSource
				for _, k := range []string{model.ModeLowcodeOwnerState, model.ModeLowcodeOwnerDetail} {
					if v, ok := x.Modes[k]; ok {
						cur.Modes[k] = v
					}
				}
				owners++
			}
		case *model.Context:
			if missing[x.Agent] {
				c := *x
				out.Records = append(out.Records, &c)
			}
		case *model.Permission:
			ag := ctxAgent[x.Context]
			switch {
			case missing[ag]:
				c := *x
				out.Records = append(out.Records, &c)
			case !have[x.ID] && agents[ag] != nil:
				c := *x
				out.Records = append(out.Records, &c)
				agents[ag].Modes[model.ModeLowcodeCarried] = model.T("true")
				perms++
			}
		case *model.Credential:
			if missing[x.Agent] && !have[x.ID] {
				c := *x
				out.Records = append(out.Records, &c)
			}
		case *model.McpServer:
			if !have[x.ID] && slices.ContainsFunc(x.UsedBy, func(id model.ID) bool { return missing[id] }) {
				c := *x
				out.Records = append(out.Records, &c)
				have[c.ID] = true
			}
		case *model.Owner:
			if !have[x.ID] {
				c := *x
				out.Records = append(out.Records, &c)
				have[x.ID] = true
			}
		}
	}
	msg := fmt.Sprintf("partial import: %d agents, %d further permissions and %d owners carried from the last complete import", wholeAgents, perms, owners)
	return out, msg
}
