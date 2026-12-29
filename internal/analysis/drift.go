package analysis

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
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
	w.holdDrift(prev)
}

// The comparisons above see only the last step, so a change that stays in
// place is carried from the findings that were open.
func (w *world) holdDrift(prev *world) {
	for _, f := range w.in.Open {
		if !w.stillDrifted(prev, f) || slices.ContainsFunc(w.findings, func(x model.Finding) bool { return x.ID == f.ID }) {
			continue
		}
		w.findings = append(w.findings, model.Finding{Common: model.Common{ID: f.ID, Kind: model.KindFinding,
			Tenant: w.tenant, Confidence: f.Confidence, Evidence: f.Evidence}, Rule: f.Rule, Subject: f.Subject,
			Dimension: f.Dimension, Severity: f.Severity, Labels: w.cat.Labels(f.Rule).All(), Explanation: f.Explanation,
			Points: w.in.Weights.points(f.Rule, f.Severity, ""), State: model.StateOpen, Opened: f.Opened})
	}
}

// stillDrifted reports that a finding's subject is as it was in the last
// snapshot, or has moved further the same way.
func (w *world) stillDrifted(prev *world, f model.Finding) bool {
	switch f.Rule {
	// These IDs cover the content, the decision, or the command and URL.
	case "MS-061", "MS-111":
		return w.present(f.Subject)
	case "MS-110":
		if f.Subject.Kind() == model.KindPermission {
			return w.present(f.Subject)
		}
		return w.noStricter(prev, f.Subject, f.Dimension)
	case "MS-112":
		now, was := w.server(f.Subject), prev.server(f.Subject)
		return now != nil && was != nil && pinRank(now.Pin) >= pinRank(was.Pin)
	}
	return false
}

func (w *world) present(id model.ID) bool {
	return w.server(id) != nil ||
		slices.ContainsFunc(w.skills, func(x *model.Skill) bool { return x.ID == id }) ||
		slices.ContainsFunc(w.sources, func(x *model.Source) bool { return x.ID == id }) ||
		slices.ContainsFunc(w.perms, func(x *model.Permission) bool { return x.ID == id })
}

func (w *world) server(id model.ID) *model.McpServer {
	for _, s := range w.servers {
		if s.ID == id {
			return s
		}
	}
	return nil
}

// noStricter: what the finding reported is no stricter than in the last
// snapshot. A finding with no dimension predates them and reported a mode.
func (w *world) noStricter(prev *world, id model.ID, dimension string) bool {
	c, pc := w.ctxBy[id], prev.ctxBy[id]
	if c == nil || pc == nil {
		return false
	}
	a, pa := w.agentBy[c.Agent], prev.agentBy[pc.Agent]
	if a == nil || pa == nil {
		return false
	}
	modeHeld := func(name string) bool {
		now, was := effectiveMode(a, c, name), effectiveMode(pa, pc, name)
		return now == was || looser(name, was, now)
	}
	sandboxHeld := func() bool {
		now, nv := codexSandboxRank(a, c)
		was, wv := codexSandboxRank(pa, pc)
		return nv == wv || now > was
	}
	// A finding for one thing added is held while that thing is there.
	if h, ok := strings.CutPrefix(dimension, dimSandbox+":"); ok {
		now := w.claudeRank(a, c)
		return now.open == 2 || slices.ContainsFunc(now.holes, func(x string) bool { return digest(x) == h })
	}
	if line, ok := strings.CutPrefix(dimension, dimAutoMode+":"); ok {
		return slices.Contains(autoModeLoosens(a, c), line)
	}
	switch dimension {
	case model.ModePermission, model.ModeApproval:
		return modeHeld(dimension)
	case model.ModeSandbox:
		return sandboxHeld()
	case dimAutoAllow:
		now := w.claudeRank(a, c)
		return now.autoAllow && now.bash == model.Autonomous
	case "":
		return modeHeld(model.ModePermission) && modeHeld(model.ModeApproval) && (a.Tool != "codex" || sandboxHeld())
	}
	return true // a dimension this version does not know is not closed by it
}

// The dimensions of MS-110 that are not a mode's name.
const (
	dimSandbox   = "claude_sandbox"
	dimAutoAllow = "claude_sandbox_auto_allow_bash"
	dimAutoMode  = "claude_auto_mode"
)

// emitDrift records an MS-110 with the setting it is about.
func (w *world) emitDrift(dimension string, subject model.ID, expl string, ev []model.Evidence, keys ...string) {
	n := len(w.findings)
	w.emit("MS-110", subject, model.High, "", expl, ev, keys...)
	if len(w.findings) > n {
		w.findings[n].Dimension = dimension
	}
}

var driftModeNames = []string{model.ModePermission, model.ModeApproval}

func effectiveMode(a *model.Agent, c *model.Context, name string) string {
	e, _ := mode(a, c, name)
	if name == model.ModePermission {
		e, _, _ = permissionMode(a, c)
	}
	return defaulted(name, e.val)
}

func looser(name, was, now string) bool {
	return modeRank(name, now) > modeRank(name, was) || modeRank(name, now) == -1 && modeRank(name, was) != -1
}

func (w *world) driftSkills(prev *world) {
	type folder struct {
		agent model.ID
		dir   string
	}
	here := map[folder][]string{}
	for _, s := range w.skills {
		f := folder{s.Agent, s.Dir.Raw()}
		here[f] = append(here[f], s.Digest)
	}
	there := map[folder][]*model.Skill{}
	for _, p := range prev.skills {
		f := folder{p.Agent, p.Dir.Raw()}
		there[f] = append(there[f], p)
	}
	for _, s := range w.skills {
		f := folder{s.Agent, s.Dir.Raw()}
		// A folder can hold a plugin's manifest and its skill: only a digest that is gone was replaced.
		if s.Digest == "" || slices.ContainsFunc(there[f], func(p *model.Skill) bool { return p.Digest == s.Digest }) {
			continue
		}
		was := slices.DeleteFunc(slices.Clone(there[f]), func(p *model.Skill) bool { return !sameFile(p, s) })
		if len(was) == 0 {
			was = there[f]
		}
		for _, p := range was {
			if p.Digest == "" || slices.Contains(here[f], p.Digest) || newVersion(p.Version.Raw(), s.Version.Raw()) {
				continue
			}
			w.emit("MS-061", s.ID, model.Medium, "", fmt.Sprintf("skill %s changed: digest %s became %s", s.Name.Raw(), short(p.Digest), short(s.Digest)),
				append(p.Evidence, s.Evidence...), p.Digest, s.Digest)
		}
	}
	type file struct{ collector, path string }
	now, then := map[file][]string{}, map[file][]*model.Source{}
	for _, s := range w.sources {
		if instructionSource(s) {
			f := file{s.Collector, s.Path.Raw()}
			now[f] = append(now[f], s.SHA256)
		}
	}
	for _, p := range prev.sources {
		if instructionSource(p) {
			f := file{p.Collector, p.Path.Raw()}
			then[f] = append(then[f], p)
		}
	}
	hosts := slices.Sorted(maps.Keys(w.in.HostSources))
	for _, s := range w.sources {
		if !instructionSource(s) {
			continue
		}
		f := file{s.Collector, s.Path.Raw()}
		changed := func(p *model.Source) {
			w.emit("MS-061", s.ID, model.Medium, "", fmt.Sprintf("instruction file %s changed: digest %s became %s", s.Path.Raw(), short(p.SHA256), short(s.SHA256)),
				append(p.Evidence, s.Evidence...), p.SHA256, s.SHA256)
		}
		if w.in.PreviousHostSources == nil {
			// With no host known, only a digest that is gone was replaced.
			if !slices.ContainsFunc(then[f], func(p *model.Source) bool { return p.SHA256 == s.SHA256 }) {
				for _, p := range then[f] {
					if !slices.Contains(now[f], p.SHA256) {
						changed(p)
					}
				}
			}
			continue
		}
		// Repositories and hosts share paths and contents: each is compared with its own earlier files.
		for _, h := range hosts {
			before := w.in.PreviousHostSources[h]
			if !w.in.HostSources[h][s.ID] || before[s.ID] {
				continue
			}
			for _, p := range then[f] {
				if before[p.ID] && p.SHA256 != s.SHA256 {
					changed(p)
				}
			}
		}
	}
}

// sameFile reports that two records were read from a file of the same path.
func sameFile(a, b *model.Skill) bool {
	return slices.ContainsFunc(a.Evidence, func(x model.Evidence) bool {
		return slices.ContainsFunc(b.Evidence, func(y model.Evidence) bool { return x.Path.Equal(y.Path) })
	})
}

// newVersion reports that the author declared the change: both readings name a
// version and they differ.
func newVersion(was, now string) bool { return was != "" && now != "" && was != now }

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
			for _, name := range driftModeNames {
				nv, wv := effectiveMode(a, c, name), effectiveMode(pa, pc, name)
				if looser(name, wv, nv) {
					w.emitDrift(name, c.ID, fmt.Sprintf("%s became looser: %s to %s", name, wv, nv),
						append(modeEvidence(pa, name), modeEvidence(a, name)...), name, wv, nv)
				}
			}
			if a.Tool == "claude-code" {
				w.driftClaudeSandbox(prev, a, pa, c, pc)
				w.driftAutoMode(a, pa, c, pc)
			}
			if a.Tool == "codex" {
				nr, nv := codexSandboxRank(a, c)
				wr, wv := codexSandboxRank(pa, pc)
				if nr > wr {
					w.emitDrift(model.ModeSandbox, c.ID, fmt.Sprintf("sandbox became looser: %s to %s", wv, nv),
						append(modeEvidence(pa, model.ModeSandbox), modeEvidence(a, model.ModeSandbox)...), "sandbox", wv, nv)
				}
			}
		}
	}
}

type sandboxRank struct {
	open      int // 0 shut, 1 on with a way out, 2 off
	autoAllow bool
	bash      model.Autonomy
	anyBash   bool // every command ran without asking
	holes     []string
}

func (w *world) claudeRank(a *model.Agent, c *model.Context) sandboxRank {
	ca := &ctxAnalysis{c: &model.Context{Common: c.Common, Agent: c.Agent, Project: c.Project}, a: a, product: a.Tool}
	w.contextParts(ca)
	r := sandboxRank{open: 2, autoAllow: ca.sandbox.autoAllow, bash: ca.autonomy(toolRef{names: []string{"Bash"}}), anyBash: ca.bashUnrestricted(), holes: ca.sandbox.holes}
	switch ca.sandbox.state {
	case model.SandboxWorkspaceWriteNoNetwork:
		r.open = 0
	case model.SandboxWorkspaceWrite:
		r.open = 1
	}
	return r
}

// driftClaudeSandbox: the sandbox was opened or taken away, or began to run
// commands without asking. Each is its own finding, closed on its own.
func (w *world) driftClaudeSandbox(prev *world, a, pa *model.Agent, c, pc *model.Context) {
	now, was := w.claudeRank(a, c), prev.claudeRank(pa, pc)
	ev := append(slices.Clone(pa.Evidence), a.Evidence...)
	// One finding for each thing that now lets a command out and did not before.
	var added []string
	switch {
	case now.open == 2:
		if was.open < 2 {
			added = []string{"turned off"}
		}
	case was.open < 2:
		added = slices.DeleteFunc(slices.Clone(now.holes), func(h string) bool { return slices.Contains(was.holes, h) })
	}
	for _, h := range added {
		dim := dimSandbox + ":" + digest(h)
		w.emitDrift(dim, c.ID, "sandbox became looser: "+h, ev, dim)
	}
	if now.autoAllow && now.bash == model.Autonomous && !was.anyBash {
		w.emitDrift(dimAutoAllow, c.ID, "sandboxed commands now run without asking", ev, dimAutoAllow)
	}
}

// driftAutoMode: each way autoMode loosens the classifier that is new.
func (w *world) driftAutoMode(a, pa *model.Agent, c, pc *model.Context) {
	was := autoModeLoosens(pa, pc)
	for _, l := range autoModeLoosens(a, c) {
		if slices.Contains(was, l) {
			continue
		}
		dim := dimAutoMode + ":" + l
		w.emitDrift(dim, c.ID, "autoMode loosens the classifier further: "+l,
			append(slices.Clone(pa.Evidence), a.Evidence...), dim)
	}
}

// digest names a thing from a file without carrying its text.
func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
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
