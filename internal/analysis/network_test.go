package analysis

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

// netClient is an observed client with the given entry lines ("key category shared events nxdomain").
func netClient(b *bld, host model.ID, label string, extra map[string]string, lines ...string) *model.Agent {
	id := model.AgentID(tenant, host, "network", "", "addr:"+label)
	a := &model.Agent{Common: common(id, model.KindAgent, ev("network/20270107T120000Z-abc.json.gz", 0, "/usage/0")),
		Name: model.T(label), AgentKind: model.ObservedClient, Tool: "network", Host: host,
		Modes: map[string]model.Text{model.ModeNetClient: model.T("address"), model.ModeNetMatch: model.T("unattributed"),
			model.ModeNetUsers: model.T("none"), model.ModeNetEntries: model.T(strings.Join(lines, "\n"))}, Registry: model.RegistryNotCompared}
	a.Confidence = model.Observed
	for k, v := range extra {
		a.Modes[k] = model.T(v)
	}
	b.add(a)
	return a
}

func netFindings(r Result) []model.Finding {
	var out []model.Finding
	for _, f := range r.Findings {
		if f.Rule == "MS-040" {
			out = append(out, f)
		}
	}
	return out
}

func netHost() *bld {
	b := &bld{}
	plain(b, nil)
	netClient(b, model.HostID(tenant, "host-1"), "10.20.1.5", map[string]string{model.ModeNetMatch: "name"}, "deepseek-api model-api - 40 0")
	return b
}

func netChatOnly() *bld {
	b := &bld{}
	plain(b, nil)
	netClient(b, "", "10.20.1.6", nil, "chatgpt-app chat-app shared 12 0", "huggingface model-hub shared 3 0")
	return b
}

func TestMS040Fixtures(t *testing.T) {
	host1 := model.HostID(tenant, "host-1")
	cases := []struct {
		name  string
		build func() *bld
		want  model.Severity
		fire  bool
	}{
		{"host matched", netHost, model.Medium, true},
		{"unattributed", func() *bld {
			b := &bld{}
			netClient(b, "", "10.20.1.6", nil, "openai-api model-api - 4 0")
			return b
		}, model.Low, true},
		{"agent platform", func() *bld {
			b := &bld{}
			netClient(b, "", "10.20.1.6", nil, "azure-ai-foundry agent-platform - 2 0")
			return b
		}, model.Low, true},
		{"one counted among others", func() *bld {
			b := &bld{}
			netClient(b, "", "10.20.1.6", nil, "chatgpt-app chat-app shared 12 0", "mistral-api model-api - 1 0")
			return b
		}, model.Low, true},
		{"chat and hub only", netChatOnly, 0, false},
		{"shared entry alone", func() *bld {
			b := &bld{}
			netClient(b, "", "10.20.1.6", nil, "openrouter model-api shared 9 0")
			return b
		}, 0, false},
		{"nxdomain only", func() *bld {
			b := &bld{}
			netClient(b, "", "10.20.1.6", nil, "openai-api model-api - 0 7")
			return b
		}, 0, false},
		{"shared client", func() *bld {
			b := &bld{}
			netClient(b, "", "10.20.0.53", map[string]string{model.ModeNetClient: "shared"}, "openai-api model-api - 400 0")
			return b
		}, 0, false},
		{"no list entry", func() *bld {
			b := &bld{}
			netClient(b, "", "10.20.1.6", nil)
			return b
		}, 0, false},
		{"unknown category", func() *bld {
			b := &bld{}
			netClient(b, "", "10.20.1.6", nil, "odd unknown - 4 0", "bad line")
			return b
		}, 0, false},
	}
	for _, c := range cases {
		fs := netFindings(c.build().run())
		if c.fire != (len(fs) == 1) || len(fs) > 1 {
			t.Errorf("%s: %d finding(s)", c.name, len(fs))
			continue
		}
		if c.fire && fs[0].Severity != c.want {
			t.Errorf("%s: severity %v, want %v", c.name, fs[0].Severity, c.want)
		}
		if c.fire && fs[0].Points != map[model.Severity]float64{model.Medium: 6, model.Low: 0}[c.want] {
			t.Errorf("%s: points %v", c.name, fs[0].Points)
		}
	}
	_ = host1
}

func TestMS040SkippedFilesAreSaid(t *testing.T) {
	b := netHost()
	host := model.HostID(tenant, "host-1")
	src := model.SourceID(tenant, sha("big.json"))
	b.hostSources = map[model.ID]map[model.ID]bool{host: {src: true}}
	b.notes = []model.Note{{Rule: "MS-902", Reason: "too-large", Source: src, Path: model.T("/home/alice/.claude/big.json")}}
	fs := netFindings(b.run())
	if len(fs) != 1 || !strings.Contains(fs[0].Explanation.Raw(), "1 file(s) of that host were not read") {
		t.Fatalf("%+v", fs)
	}
}

func TestNetworkObservedClientIsNotAnOwnerlessAgent(t *testing.T) {
	r := netHost().run()
	for _, rule := range []string{"MS-100", "MS-041"} {
		for _, f := range r.Findings {
			if f.Rule == rule && f.Subject == model.AgentID(tenant, model.HostID(tenant, "host-1"), "network", "", "addr:10.20.1.5") {
				t.Errorf("%s applies to an observed client", rule)
			}
		}
	}
	b := netHost()
	b.registry = true
	for _, r := range b.recs {
		if a, ok := r.(*model.Agent); ok && a.Tool == "network" {
			a.Registry = model.RegistryUnknown
		}
	}
	for _, f := range b.run().Findings {
		if f.Rule == "MS-041" && strings.Contains(f.Explanation.Raw(), "10.20.1.5") {
			t.Error("MS-041 applies to an observed client")
		}
	}
}

func ownerOf(r Result, label string) (model.OwnerSource, model.ID) {
	for _, a := range r.Agents {
		if a.Tool == "network" && a.Name.Raw() == label {
			return a.OwnerSource, a.Owner
		}
	}
	return "missing", ""
}

func TestNetworkOwnerNeedsOneUser(t *testing.T) {
	mk := func(users, user, kind string, host model.ID) *bld {
		b := &bld{}
		if host != "" {
			b.agent("codex", model.CodingAgent, "root", nil)
		}
		netClient(b, host, "10.20.1.5", map[string]string{model.ModeNetUsers: users, model.ModeNetUser: user, model.ModeNetClient: kind}, "openai-api model-api - 4 0")
		return b
	}
	if src, o := ownerOf(mk("one", "alice@example.com", "address", "").run(), "10.20.1.5"); src != model.OwnerNetworkUser || o == "" {
		t.Errorf("one user: %v %v", src, o)
	}
	for name, b := range map[string]*bld{
		"many users":     mk("many", "", "address", ""),
		"shared client":  mk("one", "alice@example.com", "shared", ""),
		"admin account":  mk("one", "admin", "address", ""),
		"service":        mk("one", "svc-backup", "address", ""),
		"device account": mk("one", `corp\alice`, "address", ""),
		"no user":        mk("none", "", "address", ""),
	} {
		if src, o := ownerOf(b.run(), "10.20.1.5"); src != model.OwnerNone || o != "" {
			t.Errorf("%s: %v %v", name, src, o)
		}
	}
	// a row of owners.csv for the client wins
	b := mk("one", "alice@example.com", "address", "")
	b.owners = []OwnerEntry{{Account: "network:addr:10.20.1.5", Principal: model.T("bob@example.com"), Name: model.T("Bob")}}
	if src, o := ownerOf(b.run(), "10.20.1.5"); src != model.OwnerFileOwner || o != model.OwnerID(tenant, "bob@example.com") {
		t.Errorf("owners.csv: %v %v", src, o)
	}
	// a client matched to a host takes the owner its host's agents have
	b = &bld{}
	plain(b, nil)
	netClient(b, model.HostID(tenant, "host-1"), "10.20.1.5", map[string]string{model.ModeNetMatch: "name"}, "openai-api model-api - 4 0")
	if src, o := ownerOf(b.run(), "10.20.1.5"); src != model.OwnerFileOwner || o == "" {
		t.Errorf("host owner: %v %v", src, o)
	}
}

func TestMS040SkippedFilesOfOtherHostsAreNotCounted(t *testing.T) {
	b := netHost()
	host := model.HostID(tenant, "host-1")
	mine, other := model.SourceID(tenant, sha("mine.json")), model.SourceID(tenant, sha("other.json"))
	b.hostSources = map[model.ID]map[model.ID]bool{host: {mine: true}, model.HostID(tenant, "host-2"): {other: true}}
	b.notes = []model.Note{{Rule: "MS-902", Reason: "too-large", Source: other, Path: model.T("/home/bob/.claude/big.json")}}
	fs := netFindings(b.run())
	if len(fs) != 1 || strings.Contains(fs[0].Explanation.Raw(), "were not read") {
		t.Fatalf("a file of another host is counted: %+v", fs)
	}
}

func TestNetworkOwnerOnlyFromEvidence(t *testing.T) {
	host := model.HostID(tenant, "host-1")
	row := func(b *bld, label string) {
		netClient(b, host, label, map[string]string{model.ModeNetMatch: "name"}, "openai-api model-api - 4 0")
	}
	// a shared row of owners.csv names no owner
	b := &bld{}
	netClient(b, "", "10.20.1.5", nil, "openai-api model-api - 4 0")
	b.owners = []OwnerEntry{{Account: "network:addr:10.20.1.5", Principal: model.T("bob@example.com"), Shared: true}}
	if src, o := ownerOf(b.run(), "10.20.1.5"); src != model.OwnerNone || o != "" {
		t.Errorf("shared owners.csv row: %v %v", src, o)
	}
	// two people's agents on one host leave the client without an owner
	b = &bld{}
	b.agent("claude-code", model.CodingAgent, "alice", nil)
	b.agent("codex", model.CodingAgent, "bob", nil)
	row(b, "10.20.1.5")
	if src, o := ownerOf(b.run(), "10.20.1.5"); src != model.OwnerNone || o != "" {
		t.Errorf("two owners on a host: %v %v", src, o)
	}
	// the owner of another client is not the host agents' owner
	b = &bld{}
	b.agent("claude-code", model.CodingAgent, "alice", nil)
	for i := 1; i <= 5; i++ {
		label := fmt.Sprintf("10.20.1.%d", i)
		row(b, label)
		b.owners = append(b.owners, OwnerEntry{Account: "network:addr:" + label, Principal: model.T(fmt.Sprintf("p%d@example.com", i))})
	}
	row(b, "10.20.1.9")
	if src, o := ownerOf(b.run(), "10.20.1.9"); src != model.OwnerFileOwner || o == "" {
		t.Errorf("alice's host: %v %v", src, o)
	}
}
