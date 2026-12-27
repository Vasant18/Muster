package census

import (
	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/model"
)

// RepoScope is the host-kind ID a repository's input is filed under. It names
// no machine: a repository's agents have no host.
func RepoScope(tenant, name string) model.ID { return model.HostID(tenant, "repo:"+name) }

// A repository bundle may give only its source files and the agents found in
// them, so that it can change nothing that belongs to a host.
func repoLocal(tenant, repo string, r model.Record) (proven bool, reason string) {
	switch x := r.(type) {
	case *model.Source:
		return false, ""
	case *model.Agent:
		if x.Host != "" || x.OSUser.Raw() != "" {
			return false, refHost
		}
		var want model.ID
		switch x.AgentKind {
		case model.CIAgent:
			want = model.AgentID(tenant, "", x.Tool, "", repo+":"+x.Name.Raw())
		case model.FrameworkApp:
			want = model.AgentID(tenant, "", x.Name.Raw(), "", repo)
		}
		if x.ID != want {
			return false, refID
		}
		return true, ""
	}
	return false, refHost
}

func repoAuthors(bundles []Bundle, entries []*boundRecord) map[model.ID][]analysis.Commit {
	out := map[model.ID][]analysis.Commit{}
	for _, e := range entries {
		if b := bundles[e.b]; b.Repo != "" && e.alive() && e.rec.RecordKind() == model.KindAgent {
			out[e.rec.RecordID()] = b.Authors
		}
	}
	return out
}
