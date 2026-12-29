package analysis

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

func isObserved(a *model.Agent) bool { return a != nil && a.AgentKind == model.ObservedClient }

// netEntry is one line of an observed client's user.net_entries.
type netEntry struct {
	key, category string
	shared        bool
	events        int64
}

func netEntries(a *model.Agent) []netEntry {
	var out []netEntry
	for _, line := range strings.Split(a.Modes[model.ModeNetEntries].Raw(), "\n") {
		f := strings.Fields(line)
		if len(f) != 5 {
			continue
		}
		ev, err := strconv.ParseInt(f[3], 10, 64)
		if err != nil {
			continue
		}
		out = append(out, netEntry{key: f[0], category: f[1], shared: f[2] == "shared", events: ev})
	}
	return out
}

// counts says whether traffic to the entry is software on a machine and not a
// person in a browser or a download, and not a name other services share.
func (e netEntry) counts() bool {
	switch e.category {
	case catalog.CatModelAPI, catalog.CatAgentPlatform, catalog.CatCodingAssistant, catalog.CatMCPServer:
		return !e.shared
	}
	return false
}

// networkRules raises MS-040 for an observed client whose traffic no agent
// explains. An entry with only NXDOMAIN answers has no events and never counts.
func (w *world) networkRules() {
	for _, a := range w.agents {
		if !isObserved(a) || a.Modes[model.ModeNetClient].Raw() == "shared" {
			continue
		}
		var keys []string
		for _, e := range netEntries(a) {
			if e.counts() && e.events > 0 {
				keys = append(keys, e.key)
			}
		}
		if len(keys) == 0 {
			continue
		}
		sev, where := model.Low, "a client that no collected host matched"
		if a.Host != "" {
			sev, where = model.Medium, "a collected host"
		}
		expl := fmt.Sprintf("AI traffic from %s (%s) to %s that no known agent explains", a.Name.Raw(), where, strings.Join(keys, ", "))
		if n := w.skippedFiles(a.Host); n > 0 {
			expl += fmt.Sprintf("; %d file(s) of that host were not read, so an agent may exist that was missed", n)
		}
		w.emit("MS-040", a.ID, sev, "", expl, a.Evidence)
	}
}

// skippedFiles counts the files MS-902 says the host's collection skipped.
func (w *world) skippedFiles(host model.ID) int {
	own := w.in.HostSources[host]
	if host == "" || len(own) == 0 {
		return 0
	}
	n := 0
	for _, note := range w.in.Notes {
		if note.Rule == "MS-902" && own[note.Source] {
			n++
		}
	}
	return n
}

// networkOwner works out the owner of an observed client, for the report only:
// MS-100 does not apply to it. The order is owners.csv, the host's other
// agents, and the one user a proxy log named.
func (w *world) networkOwner(a *model.Agent) {
	a.Owner, a.OwnerSource = "", model.OwnerNone
	kind := a.Modes[model.ModeNetClient].Raw()
	if kind == "shared" {
		return
	}
	key := a.Name.Raw()
	switch kind {
	case "address":
		key = "addr:" + key
	case "name":
		key = "name:" + key
	}
	for _, e := range w.in.Owners {
		if strings.EqualFold(strings.TrimSpace(e.Account), "network:"+key) && !e.Shared {
			principal := e.Principal.Raw()
			if principal == "" {
				principal = "account:network:" + strings.ToLower(key)
			}
			w.setOwner(a, w.owner(principal, e.Name, e.Team), model.OwnerFileOwner)
			return
		}
	}
	if a.Host != "" {
		var owner model.ID
		agree, users := true, map[string]bool{}
		for _, o := range w.agents {
			if o.Host != a.Host || isObserved(o) || isSaaS(o) {
				continue
			}
			if o.Owner != "" {
				if owner != "" && owner != o.Owner {
					agree = false
				}
				owner = o.Owner
			}
			if u := o.OSUser.Raw(); personLike(u) {
				users[strings.ToLower(u)] = true
			}
		}
		if owner != "" && agree {
			a.Owner, a.OwnerSource = owner, model.OwnerFileOwner
			return
		}
		if len(users) == 1 {
			for u := range users {
				if o, ok := w.byAccount(u); ok {
					w.setOwner(a, o, model.OwnerFileOwner)
					return
				}
			}
		}
	}
	if a.Modes[model.ModeNetUsers].Raw() == "one" {
		if u := a.Modes[model.ModeNetUser].Raw(); personLike(u) {
			if o, ok := w.byAccount(u); ok {
				w.setOwner(a, o, model.OwnerNetworkUser)
			}
		}
	}
}
