package saas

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
	have := map[model.ID]model.Record{}
	for _, r := range now.Records {
		have[r.RecordID()] = r
	}
	agents := map[model.ID]*model.Agent{}
	ctxAgent := map[model.ID]model.ID{}
	for _, r := range now.Records {
		switch x := r.(type) {
		case *model.Agent:
			agents[x.ID] = x
		case *model.Context:
			ctxAgent[x.ID] = x.Agent
		}
	}
	wholeAgents, perms, owners := 0, 0, 0
	out := Result{Records: slices.Clone(now.Records), Notes: now.Notes, Info: now.Info}
	missing := map[model.ID]bool{}
	for _, r := range earlier.Records {
		a, ok := r.(*model.Agent)
		if !ok || have[a.ID] != nil {
			continue
		}
		missing[a.ID] = true
		wholeAgents++
	}
	for _, r := range earlier.Records {
		switch x := r.(type) {
		case *model.Source:
			// The earlier import's files are not this import's evidence.
		case *model.Agent:
			if missing[x.ID] {
				c := *x
				c.Modes = map[string]model.Text{}
				for k, v := range x.Modes {
					c.Modes[k] = v
				}
				c.Modes[model.ModeSaaSCarried] = model.T("true")
				out.Records = append(out.Records, &c)
				have[c.ID] = &c
				continue
			}
			if cur := agents[x.ID]; cur != nil && cur.Owner == "" && x.Owner != "" {
				cur.Owner, cur.OwnerSource = x.Owner, x.OwnerSource
				for _, k := range []string{model.ModeSaaSOwnerState, model.ModeSaaSOwnerDetail} {
					if v, ok := x.Modes[k]; ok {
						cur.Modes[k] = v
					}
				}
				owners++
			}
		case *model.Context:
			if missing[x.Agent] {
				out.Records = append(out.Records, clone(x))
			}
		case *model.Permission:
			ag := ctxAgent[x.Context]
			if ag == "" {
				for _, e := range earlier.Records {
					if c, ok := e.(*model.Context); ok && c.ID == x.Context {
						ag = c.Agent
					}
				}
			}
			if missing[ag] {
				out.Records = append(out.Records, clone(x))
			} else if have[x.ID] == nil && agents[ag] != nil {
				out.Records = append(out.Records, clone(x))
				agents[ag].Modes[model.ModeSaaSCarried] = model.T("true")
				perms++
			}
		case *model.Owner:
			if have[x.ID] == nil {
				out.Records = append(out.Records, clone(x))
				have[x.ID] = x
			}
		}
	}
	msg := fmt.Sprintf("partial import: %d agents, %d further permissions and %d owners carried from the last complete import", wholeAgents, perms, owners)
	return out, msg
}

func clone[T model.Record](r T) T {
	var out any
	switch x := any(r).(type) {
	case *model.Context:
		c := *x
		out = &c
	case *model.Permission:
		c := *x
		out = &c
	case *model.Owner:
		c := *x
		out = &c
	}
	return out.(T)
}
