package census

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/model"
)

// A synthetic fleet: one coding agent per laptop with one server, one skill
// and one allow rule. Tests plant changes through spec.

const tn = "acme"

var t0 = time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)

func sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

type spec struct {
	mode  string
	pin   model.Pin
	skill string
	pkg   string
	extra bool // a second agent
	name  string
}

func base() spec {
	return spec{mode: "default", pin: model.PinExact, skill: sha("notes v1"), pkg: "@example/files-mcp", name: "claude-code"}
}

// ids are the record IDs one machine produces.
type ids struct {
	host, agent, ctx, server, skill, perm, extraAgent, extraCtx model.ID
}

func idsOf(host string, sp spec) ids {
	h := model.HostID(tn, host)
	a := model.AgentID(tn, h, "claude-code", "sam", "")
	c := model.ContextID(tn, a, "")
	ea := model.AgentID(tn, h, "codex", "sam", "")
	return ids{
		host: h, agent: a, ctx: c,
		server:     model.McpStdioID(tn, "npx", serverArgs(host, sp)...),
		skill:      model.SkillID(tn, a, "/home/sam/.claude/skills/notes", sp.skill),
		perm:       model.PermissionID(tn, c, "user", model.DecisionAllow, "Bash(git status)"),
		extraAgent: ea, extraCtx: model.ContextID(tn, ea, ""),
	}
}

func serverArgs(host string, sp spec) []string {
	return []string{"-y", sp.pkg + "@1.2.0", "--root", "/home/sam/" + host}
}

// machine builds one host's bundle. salt changes the evidence sources and
// the bundle digest, as a new collection of unchanged files would.
func machine(host string, sp spec, at time.Time, salt string) Bundle {
	id := idsOf(host, sp)
	ev := func(path string, line int) []model.Evidence {
		return []model.Evidence{{Source: model.SourceID(tn, sha(salt+path)), Path: model.T(path), Line: line, Pointer: model.T("/")}}
	}
	com := func(i model.ID, k model.Kind, e []model.Evidence) model.Common {
		return model.Common{ID: i, Kind: k, Tenant: tn, Confidence: model.Declared, Evidence: e}
	}
	settings := "/home/sam/.claude/settings.json"
	hst := &model.Host{Common: com(id.host, model.KindHost, ev("/etc/hostname", 1)), Hostname: model.T(host), CollectedAt: at}
	a := &model.Agent{Common: com(id.agent, model.KindAgent, ev(settings, 1)), Name: model.T(sp.name), AgentKind: model.CodingAgent,
		Tool: "claude-code", Host: id.host, OSUser: model.T("sam"), Contexts: []model.ID{id.ctx},
		Modes: map[string]model.Text{model.ModePermission: model.T(sp.mode), "mcp_state@" + string(id.ctx): model.T("known")}}
	c := &model.Context{Common: com(id.ctx, model.KindContext, ev(settings, 1)), Agent: id.agent,
		Servers: []model.ID{id.server}, ActiveServers: []model.ID{id.server}}
	args := serverArgs(host, sp)
	s := &model.McpServer{Common: com(id.server, model.KindMcpServer, ev("/home/sam/.claude.json", 3)), Name: model.T("files"),
		Transport: model.TransportStdio, Package: model.T(sp.pkg + "@1.2.0"), Pin: sp.pin, Command: model.T("npx"),
		Args: model.Texts(args...), UsedBy: []model.ID{id.ctx}}
	dir := "/home/sam/.claude/skills/notes"
	sk := &model.Skill{Common: com(id.skill, model.KindSkill, ev(dir+"/SKILL.md", 1)), Name: model.T("notes"),
		Source: model.T("local"), Dir: model.T(dir), Digest: sp.skill, Agent: id.agent}
	p := &model.Permission{Common: com(id.perm, model.KindPermission, ev(settings, 5)), Context: id.ctx, Scope: model.ScopeUser,
		Decision: model.DecisionAllow, Rule: model.T("Bash(git status)")}
	recs := []model.Record{hst, a, c, s, sk, p}
	if sp.extra {
		cfg := "/home/sam/.codex/config.toml"
		recs = append(recs,
			&model.Agent{Common: com(id.extraAgent, model.KindAgent, ev(cfg, 1)), Name: model.T("codex"), AgentKind: model.CodingAgent,
				Tool: "codex", Host: id.host, OSUser: model.T("sam"), Contexts: []model.ID{id.extraCtx}},
			&model.Context{Common: com(id.extraCtx, model.KindContext, ev(cfg, 1)), Agent: id.extraAgent})
	}
	return Bundle{Name: host + "-" + at.Format("20060102") + ".mbundle", SHA256: sha(host + at.String() + salt), Host: id.host,
		CollectedAt: at, Collectors: map[string]string{"claude-code": "1.0.0"}, Records: recs, FilesRead: 4, FilesSkipped: 1}
}

func opts(at time.Time) Options {
	return Options{Tenant: tn, Muster: "0.1.0", Clock: clock.Fixed{T: at}, CatalogVersion: "2026.12"}
}

func take(t *testing.T, o Options, bs []Bundle, prev *Snapshot) *Snapshot {
	t.Helper()
	s, err := Take(o, bs, prev)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func findingsOf(s *Snapshot, rule string, subject model.ID) []model.Finding {
	var out []model.Finding
	for _, f := range s.Findings {
		if f.Rule == rule && (subject == "" || f.Subject == subject) {
			out = append(out, f)
		}
	}
	return out
}

func noticesOf(s *Snapshot, reason string) []Notice {
	var out []Notice
	for _, n := range s.Notices {
		if n.Reason == reason {
			out = append(out, n)
		}
	}
	return out
}

func mustCompare(old, new *Snapshot) Diff {
	d, err := Compare(old, new)
	if err != nil {
		panic(err)
	}
	return d
}

// addSource gives a bundle a source file record and returns its ID.
func addSource(b *Bundle, path, content string) model.ID {
	id := model.SourceID(tn, sha(content))
	b.Records = append(b.Records, &model.Source{Common: model.Common{ID: id, Kind: model.KindSource, Tenant: tn, Confidence: model.Declared,
		Evidence: []model.Evidence{{Source: id, Path: model.T(path)}}}, Path: model.T(path), SHA256: sha(content), Parse: model.ParseOK})
	return id
}
