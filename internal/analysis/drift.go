package analysis

import (
	"fmt"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// drift compares this snapshot with the previous one: MS-061 (content
// changed under the same name), MS-110 (looser), MS-111 (server replaced),
// MS-112 (weaker pin).
func (w *world) drift(prev *world) {
	w.driftSkills(prev)
	w.driftModes(prev)
	w.driftRules(prev)
	w.driftServers(prev)
}

func (w *world) driftSkills(prev *world) {
	for _, s := range w.skills {
		for _, p := range prev.skills {
			if p.Agent == s.Agent && p.Dir.Equal(s.Dir) && p.Digest != "" && s.Digest != "" && p.Digest != s.Digest {
				w.emit("MS-061", s.ID, model.Medium, "", fmt.Sprintf("skill %s changed: digest %s became %s", s.Name.Raw(), short(p.Digest), short(s.Digest)),
					append(p.Evidence, s.Evidence...), p.Digest, s.Digest)
			}
		}
	}
	for _, s := range w.sources {
		if !instructionSource(s) {
			continue
		}
		for _, p := range prev.sources {
			if instructionSource(p) && p.Collector == s.Collector && p.Path.Equal(s.Path) && p.SHA256 != s.SHA256 {
				w.emit("MS-061", s.ID, model.Medium, "", fmt.Sprintf("instruction file %s changed: digest %s became %s", s.Path.Raw(), short(p.SHA256), short(s.SHA256)),
					append(p.Evidence, s.Evidence...), p.SHA256, s.SHA256)
			}
		}
	}
}

func instructionSource(s *model.Source) bool {
	return strings.HasSuffix(s.Collector, "instructions") || strings.HasSuffix(s.Collector, "/rules") || s.Format == "instructions"
}

func short(d string) string {
	if len(d) > 12 {
		return d[:12]
	}
	return d
}

// driftModes: a mode became looser for the same agent.
func (w *world) driftModes(prev *world) {
	for _, a := range w.agents {
		pa := prev.agentBy[a.ID]
		if pa == nil {
			continue
		}
		for _, c := range w.ctxOf[a.ID] {
			pc := prev.ctxBy[c.ID]
			if pc == nil {
				continue
			}
			for _, name := range []string{model.ModePermission, model.ModeApproval} {
				now, _ := mode(a, c, name)
				was, _ := mode(pa, pc, name)
				if name == model.ModePermission {
					now, _, _ = permissionMode(a, c)
					was, _, _ = permissionMode(pa, pc)
				}
				nv, wv := defaulted(name, now.val), defaulted(name, was.val)
				if modeRank(name, nv) > modeRank(name, wv) || (modeRank(name, nv) == -1 && modeRank(name, wv) != -1) {
					w.emit("MS-110", c.ID, model.High, "", fmt.Sprintf("%s became looser: %s to %s", name, wv, nv),
						append(modeEvidence(pa, name), modeEvidence(a, name)...), name, wv, nv)
				}
			}
			if a.Tool == "codex" {
				nr, nv := codexSandboxRank(a, c)
				wr, wv := codexSandboxRank(pa, pc)
				if nr > wr {
					w.emit("MS-110", c.ID, model.High, "", fmt.Sprintf("sandbox became looser: %s to %s", wv, nv),
						append(modeEvidence(pa, model.ModeSandbox), modeEvidence(a, model.ModeSandbox)...), "sandbox", wv, nv)
				}
			}
		}
	}
}

func defaulted(name, v string) string {
	if strings.TrimSpace(v) != "" {
		return norm(v)
	}
	switch name {
	case model.ModePermission:
		return "default"
	case model.ModeApproval:
		return "on-request"
	}
	return ""
}

func decisionRank(d model.Decision) int {
	switch d {
	case model.DecisionDeny:
		return 0
	case model.DecisionAsk:
		return 1
	}
	return 2
}

// driftRules: a rule's decision became looser, or a new broad allow rule.
func (w *world) driftRules(prev *world) {
	for _, p := range w.perms {
		text := ruleText(p)
		found := false
		for _, q := range prev.perms {
			if q.Context != p.Context || ruleText(q) != text {
				continue
			}
			found = true
			if decisionRank(p.Decision) > decisionRank(q.Decision) {
				w.emit("MS-110", p.ID, model.High, "", fmt.Sprintf("rule %s changed from %s to %s", text, q.Decision, p.Decision),
					append(q.Evidence, p.Evidence...), string(q.ID))
			}
		}
		if !found && p.Decision == model.DecisionAllow && broadAllow(text) {
			w.emit("MS-110", p.ID, model.High, "", "new allow rule "+text+" allows every command or tool", p.Evidence, "new")
		}
	}
}

func pinRank(p model.Pin) int {
	switch p {
	case model.PinDigest:
		return 0
	case model.PinExact:
		return 1
	case model.PinRange:
		return 2
	case model.PinLatest, model.PinNone:
		return 3
	}
	return -1
}

// serverKey names a server in a context across snapshots.
type serverKey struct {
	ctx  model.ID
	name string
}

func (w *world) serversByName() map[serverKey][]*model.McpServer {
	out := map[serverKey][]*model.McpServer{}
	for _, c := range w.contexts {
		for _, u := range w.ctxa[c.ID].servers {
			k := serverKey{c.ID, strings.TrimSpace(u.s.Name.Raw())}
			out[k] = append(out[k], u.s)
		}
	}
	return out
}

func (w *world) driftServers(prev *world) {
	prev.analyseContexts()
	before := prev.serversByName()
	for _, c := range w.contexts {
		for _, u := range w.ctxa[c.ID].servers {
			s := u.s
			for _, p := range before[serverKey{c.ID, strings.TrimSpace(s.Name.Raw())}] {
				ev := append(append([]model.Evidence{}, p.Evidence...), s.Evidence...)
				samePkg := basePackage(p.Package.Raw()) == basePackage(s.Package.Raw())
				changed := !samePkg || !p.Command.Equal(s.Command) || !p.RemoteHost.Equal(s.RemoteHost) || p.Scheme != s.Scheme
				if !changed && !p.Package.Equal(s.Package) && s.Pin != model.PinExact && s.Pin != model.PinDigest {
					changed = true
				}
				if changed {
					w.emit("MS-111", s.ID, model.High, "", fmt.Sprintf("server %s now runs %s %s (was %s %s)", s.Name.Raw(),
						s.Command.Raw(), s.Package.Raw()+s.RemoteHost.Raw(), p.Command.Raw(), p.Package.Raw()+p.RemoteHost.Raw()), ev, string(p.ID), string(c.ID))
				}
				if pr, nr := pinRank(p.Pin), pinRank(s.Pin); pr >= 0 && nr > pr {
					w.emit("MS-112", s.ID, model.High, "", fmt.Sprintf("server %s pin got weaker: %s to %s", s.Name.Raw(), p.Pin, s.Pin), ev, string(p.ID), string(c.ID))
				}
			}
		}
	}
}
