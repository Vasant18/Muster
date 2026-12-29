package census

import (
	"maps"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/model"
)

// CodeLink says that a cloud resource runs the code of a repository. Agent is
// cloud:<provider>:<account>:<resource>, as in code-links.csv.
type CodeLink struct {
	Agent string
	Repo  string
}

// cloudKey is the name a cloud agent has in code-links.csv and owners.csv.
func cloudKey(a *model.Agent) string {
	return "cloud:" + a.Modes[model.ModeCloudProvider].Raw() + ":" + a.Modes[model.ModeCloudAccount].Raw() + ":" + a.Modes[model.ModeCloudResource].Raw()
}

func cloudAgentOf(r model.Record) *model.Agent {
	a, ok := r.(*model.Agent)
	if !ok {
		return nil
	}
	if _, ok := a.Modes[model.ModeCloudProvider]; !ok {
		return nil
	}
	return a
}

// foldCode makes a cloud agent and the code it runs one record, where
// somebody said so: a repository name on the resource, or a row of
// code-links.csv. The repository's framework-app records go into the cloud
// agent, whose ID stays. A name that only matches gives a notice and changes
// nothing. The result does not depend on the order of bundles.
func foldCode(snap *Snapshot, merged map[model.ID]model.Record, bs []Bundle, links []CodeLink) (map[model.ID][]analysis.Commit, []Notice) {
	repos := map[string][]model.ID{} // lower-case repository name to its framework-app agents
	scanned := map[string]string{}   // lower-case name to the name as scanned
	authors := map[string][]analysis.Commit{}
	for _, in := range snap.Inputs {
		if in.Repo == "" || in.Stale {
			continue
		}
		k := strings.ToLower(in.Repo)
		scanned[k] = in.Repo
		for _, id := range in.Records {
			if a, ok := merged[id].(*model.Agent); ok && a.AgentKind == model.FrameworkApp && a.Host == "" {
				repos[k] = append(repos[k], id)
			}
		}
	}
	for _, b := range bs {
		if b.Repo != "" {
			authors[strings.ToLower(b.Repo)] = b.Authors
		}
	}
	byKey := map[string][]string{}
	for _, l := range links {
		k := strings.ToLower(strings.TrimSpace(l.Agent))
		byKey[k] = append(byKey[k], strings.TrimSpace(l.Repo))
	}

	var notices []Notice
	outAuthors := map[model.ID][]analysis.Commit{}
	folded := map[model.ID]bool{}
	for _, id := range slices.Sorted(maps.Keys(merged)) {
		c := cloudAgentOf(merged[id])
		if c == nil {
			continue
		}
		var want []string
		if r := strings.TrimSpace(c.Modes[model.ModeCloudRepo].Raw()); r != "" {
			want = append(want, r)
		}
		want = append(want, byKey[strings.ToLower(cloudKey(c))]...)
		var codes, frameworks []string
		for _, r := range want {
			k := strings.ToLower(r)
			name, ok := scanned[k]
			if !ok {
				notices = append(notices, Notice{Reason: NoticeCloudLink, Subject: c.ID, Name: model.T(r),
					Message: "a cloud agent is linked to a repository that was not scanned"})
				continue
			}
			ids := repos[k]
			if len(ids) == 0 {
				notices = append(notices, Notice{Reason: NoticeCloudLink, Subject: c.ID, Name: model.T(name),
					Message: "a cloud agent is linked to a repository in which no framework was found"})
			}
			for _, rid := range ids {
				ra := merged[rid].(*model.Agent)
				for _, e := range ra.Evidence {
					if !slices.ContainsFunc(c.Evidence, func(x model.Evidence) bool {
						return x.Source == e.Source && x.Path.Equal(e.Path) && x.Line == e.Line && x.Pointer.Equal(e.Pointer)
					}) {
						c.Evidence = append(c.Evidence, e)
					}
				}
				frameworks = append(frameworks, ra.Name.Raw())
				folded[rid] = true
			}
			codes = append(codes, name)
			outAuthors[c.ID] = append(outAuthors[c.ID], authors[k]...)
		}
		if len(codes) > 0 {
			slices.Sort(codes)
			slices.Sort(frameworks)
			c.Modes[model.ModeCloudCode] = model.T(strings.Join(slices.Compact(codes), "\n"))
			if len(frameworks) > 0 {
				c.Modes[model.ModeCloudFramework] = model.T(strings.Join(slices.Compact(frameworks), "\n"))
			}
		} else if len(want) == 0 {
			for _, name := range slices.Sorted(maps.Values(scanned)) {
				if strings.EqualFold(c.Name.Raw(), name) {
					notices = append(notices, Notice{Reason: NoticeCloudLink, Subject: c.ID, Name: model.T(name),
						Message: "the name of a cloud agent matches a scanned repository; a name alone does not merge them: add a muster-repo tag or a row to code-links.csv"})
				}
			}
		}
	}
	for id := range folded {
		delete(merged, id)
	}
	slices.SortFunc(notices, func(a, b Notice) int {
		return strings.Compare(string(a.Subject)+a.Name.Raw()+a.Message, string(b.Subject)+b.Name.Raw()+b.Message)
	})
	return outAuthors, notices
}
