package lowcode

import "slices"

// callGraph holds the workflows that call others, by the ID they name.
type callGraph struct {
	known map[string]bool
	calls map[string][]string // caller -> the targets its enabled sub-workflow nodes name; "" when unreadable
}

func newCallGraph(rs *Rows) *callGraph {
	g := &callGraph{known: map[string]bool{}, calls: map[string][]string{}}
	for _, a := range rs.Agents {
		g.known[a.ID] = true
	}
	for _, n := range rs.Nodes {
		if n.Role == "sub-workflow" && n.Disabled != Yes {
			g.calls[n.Agent] = append(g.calls[n.Agent], n.Target)
		}
	}
	return g
}

// Reach is what one workflow can call.
type Reach struct {
	Callees    []string // IDs inside the set, sorted, not including the workflow itself
	Unresolved int      // calls that name no workflow in the set, name none at all, or lie past the depth limit
	DepthStops int      // of the unresolved calls, those cut by the depth limit
	Loops      int      // calls that lead back to a workflow already on the way
}

// reach follows calls from a workflow, up to MaxCallDepth levels. A loop ends
// at the workflow met twice; a call that leaves the set or the limit is
// unresolved, and the caller then has tools nobody can name.
func (g *callGraph) reach(root string) Reach {
	var out Reach
	seen := map[string]bool{root: true}
	type item struct {
		id    string
		depth int
	}
	queue := []item{{root, 0}}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		targets := slices.Clone(g.calls[cur.id])
		slices.Sort(targets)
		for _, t := range targets {
			switch {
			case t == "" || !g.known[t]:
				out.Unresolved++
			case seen[t]:
				out.Loops++
			case cur.depth+1 > MaxCallDepth:
				out.Unresolved++
				out.DepthStops++
			default:
				seen[t] = true
				out.Callees = append(out.Callees, t)
				queue = append(queue, item{t, cur.depth + 1})
			}
		}
	}
	slices.Sort(out.Callees)
	return out
}

// callDepthStops counts the calls that the depth limit cuts, over all workflows.
func callDepthStops(rs *Rows) int {
	g := newCallGraph(rs)
	n := 0
	for _, a := range rs.Agents {
		if len(g.calls[a.ID]) > 0 {
			n += g.reach(a.ID).DepthStops
		}
	}
	return n
}
