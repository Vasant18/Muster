package cloud

import (
	"fmt"
	"slices"

	"github.com/Vasant18/muster/internal/model"
)

// Carry joins the records of a partial import with those of an earlier import
// of the same places. A partial import never proves absence: an agent or a
// permission the earlier import had and this one lacks stays, and the agent is
// marked carried. Where both have a record, this import's wins.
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
	missing := map[model.ID]bool{}
	for _, r := range earlier.Records {
		if a, ok := r.(*model.Agent); ok && !have[a.ID] {
			missing[a.ID] = true
		}
	}
	earlierCtx := map[model.ID]model.ID{}
	for _, r := range earlier.Records {
		if c, ok := r.(*model.Context); ok {
			earlierCtx[c.ID] = c.Agent
		}
	}
	out := Result{Records: slices.Clone(now.Records), Notes: now.Notes, Info: now.Info}
	perms := 0
	for _, r := range earlier.Records {
		switch x := r.(type) {
		case *model.Agent:
			if missing[x.ID] {
				c := *x
				c.Modes = map[string]model.Text{}
				for k, v := range x.Modes {
					c.Modes[k] = v
				}
				c.Modes[model.ModeCloudCarried] = model.T("true")
				out.Records = append(out.Records, &c)
			} else if cur := agents[x.ID]; cur != nil {
				for _, k := range []string{model.ModeCloudOwner, model.ModeCloudCreator, model.ModeCloudRepo} {
					if v, ok := x.Modes[k]; ok && cur.Modes[k].Raw() == "" {
						cur.Modes[k] = v
						cur.Modes[model.ModeCloudCarried] = model.T("true")
					}
				}
			}
		case *model.Context:
			if missing[x.Agent] {
				c := *x
				out.Records = append(out.Records, &c)
			}
		case *model.Permission:
			ag := earlierCtx[x.Context]
			if missing[ag] {
				c := *x
				out.Records = append(out.Records, &c)
			} else if !have[x.ID] && agents[ag] != nil {
				c := *x
				out.Records = append(out.Records, &c)
				agents[ag].Modes[model.ModeCloudCarried] = model.T("true")
				perms++
				have[x.ID] = true
			}
		case *model.Credential:
			if missing[x.Agent] {
				c := *x
				out.Records = append(out.Records, &c)
			}
		case *model.McpServer:
			if !have[x.ID] {
				c := *x
				c.UsedBy = nil
				for _, u := range x.UsedBy {
					if missing[earlierCtx[u]] {
						c.UsedBy = append(c.UsedBy, u)
					}
				}
				if len(c.UsedBy) > 0 {
					out.Records = append(out.Records, &c)
					have[c.ID] = true
				}
			}
		}
	}
	msg := fmt.Sprintf("partial import: %d agents and %d further permissions carried from an earlier import", len(missing), perms)
	return out, msg
}

// Filter keeps the agents whose location keep accepts, with what belongs to
// them. A server stays while an agent that uses it stays.
func Filter(res Result, keep func(location string) bool) Result {
	kept := map[model.ID]bool{}
	ctxs := map[model.ID]bool{}
	for _, r := range res.Records {
		if a, ok := r.(*model.Agent); ok && keep(a.Modes[model.ModeCloudLocation].Raw()) {
			kept[a.ID] = true
		}
	}
	for _, r := range res.Records {
		if c, ok := r.(*model.Context); ok && kept[c.Agent] {
			ctxs[c.ID] = true
		}
	}
	out := Result{Notes: res.Notes, Info: res.Info}
	for _, r := range res.Records {
		switch x := r.(type) {
		case *model.Agent:
			if kept[x.ID] {
				out.Records = append(out.Records, x)
			}
		case *model.Context:
			if kept[x.Agent] {
				out.Records = append(out.Records, x)
			}
		case *model.Permission:
			if ctxs[x.Context] {
				out.Records = append(out.Records, x)
			}
		case *model.Credential:
			if kept[x.Agent] {
				out.Records = append(out.Records, x)
			}
		case *model.McpServer:
			c := *x
			c.UsedBy = nil
			for _, u := range x.UsedBy {
				if ctxs[u] {
					c.UsedBy = append(c.UsedBy, u)
				}
			}
			if len(c.UsedBy) > 0 {
				out.Records = append(out.Records, &c)
			}
		default:
			out.Records = append(out.Records, r)
		}
	}
	return out
}
