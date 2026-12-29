package census

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// NetworkScope is the host-kind ID the traffic of one network source is filed
// under. It is not a machine and does not count as a host.
func NetworkScope(tenant, source string) model.ID {
	return model.HostID(tenant, "network:"+source)
}

func networkSource(s string) bool {
	kind, name, ok := strings.Cut(s, ":")
	return ok && name != "" && len(s) <= 100 && (kind == "zeek" || kind == "proxy" || kind == "veil")
}

// networkModeKeys are the only settings an import gives an observed client.
var networkModeKeys = []string{model.ModeNetProviders, model.ModeNetEntries, model.ModeNetFirstSeen, model.ModeNetLastSeen, model.ModeNetEvents,
	model.ModeNetBytesOut, model.ModeNetBytesIn, model.ModeNetVia, model.ModeNetSources, model.ModeNetClient, model.ModeNetMatch,
	model.ModeNetMatchDetail, model.ModeNetUsers, model.ModeNetUser, model.ModeNetUA, model.ModeNetGoverned, model.ModeNetWindow, model.ModeNetCut}

// networkLocal checks one record of a network import. A scope may give sources
// and observed clients. A client may name the host it was matched to, but has
// no OS user, no context and no setting beyond those a network import writes,
// and its ID must follow from its tenant, host and client key.
func networkLocal(tenant string, r model.Record) (proven bool, reason string) {
	switch x := r.(type) {
	case *model.Source:
		return false, ""
	case *model.Agent:
		name := x.Name.Raw()
		if x.AgentKind != model.ObservedClient || x.Tool != "network" || x.OSUser.Raw() != "" || len(x.Contexts) != 0 ||
			x.Host != "" && x.Host.Kind() != model.KindHost {
			return false, refID
		}
		id := func(key string) model.ID { return model.AgentID(tenant, x.Host, "network", "", key) }
		if x.ID != id("addr:"+name) && x.ID != id("name:"+name) && x.ID != id(name) {
			return false, refID
		}
		for k := range x.Modes {
			if !slices.Contains(networkModeKeys, k) {
				return false, refID
			}
		}
		return true, ""
	}
	return false, refHost
}
