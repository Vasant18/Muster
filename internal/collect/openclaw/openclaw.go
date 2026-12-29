// Package openclaw reads OpenClaw's files: the gateway's address and whether it
// asks for authentication, the keys and tokens the configuration holds, the
// chat channels that let outside text in and answers out, and the skills.
package openclaw

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

const (
	// Name is the collector and tool name.
	Name    = "openclaw"
	version = "1"

	// KindConfig is openclaw.json.
	KindConfig = "openclaw/config"
	// KindSkill is a skill's SKILL.md.
	KindSkill = "openclaw/skill"

	// maxChannels bounds the channels one file makes capabilities for, and
	// maxCreds the credentials its values make.
	maxChannels = 200
	maxCreds    = 5000

	// maxText bounds a value copied into a setting (an address, a policy).
	maxText = 255
)

var topKeys = []string{"gateway", "channels", "models", "skills", "env", "security", "agents", "tools", "plugins",
	"session", "messages", "logging", "auth", "hooks", "cron", "browser", "commands", "talk", "ui", "wizard", "meta",
	"update", "identity", "bindings", "web", "discovery", "canvasHost", "approvals", "memory", "diagnostics",
	"$schema"}

// Collector reads OpenClaw files.
type Collector struct{}

// Name implements collect.Collector.
func (Collector) Name() string { return Name }

// Version implements collect.Collector.
func (Collector) Version() string { return version }

// Claims implements collect.Collector.
func (Collector) Claims(f collect.File) bool { return f.Kind == KindConfig || f.Kind == KindSkill }

// Collect implements collect.Collector.
func (Collector) Collect(in collect.Input) collect.Result {
	s := scaffold.New(in, Name, "OpenClaw", model.LocalAssistant, "user")
	if in.File.Kind == KindSkill {
		instructions.SkillInto(s)
		return s.Result()
	}
	root := s.Parse(parse.JSON5)
	if root == nil {
		return s.Result()
	}
	r := &reader{s: s, c: s.Context("")}
	s.Unknown(root, "", topKeys, "")
	r.gateway(root)
	r.channels(root)
	r.security(root)
	r.skills(root)
	r.secrets(root, "", "", false)
	if r.creds > maxCreds {
		s.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonLimits, Source: s.Src, Path: in.File.Path,
			Message: model.T(strconv.Itoa(r.creds-maxCreds) + " credentials past the limit were not read")})
	}
	s.Limits("OpenClaw can take its gateway address, token and keys from environment variables and start-up flags, and keeps skills in a workspace and other folders: none of that is in this file")
	return s.Result()
}

type reader struct {
	s     *scaffold.Sink
	c     *model.Context
	creds int
}

func (r *reader) unknownValue(n *parse.Node, ptr, msg string) {
	r.s.Note(model.Note{Reason: collect.ReasonUnknownValue, Source: r.s.Src, Path: r.s.In.File.Path,
		Line: n.Line, Pointer: model.T(ptr), Message: model.T(msg)})
}

// sections returns the maps under key of m, noting a value of another kind.
func (r *reader) sections(m *parse.Node, ptr, key string) []*parse.Node {
	var out []*parse.Node
	for _, n := range m.All(key) {
		if n.Kind == parse.Map {
			out = append(out, n)
		} else {
			r.s.Shape(n, ptr+"/"+key, "map")
		}
	}
	return out
}

// gateway records where the gateway listens and whether it asks for
// authentication. Readings that differ (a key written twice) take the riskier
// side: the address that is not loopback, and no authentication.
func (r *reader) gateway(root *parse.Node) {
	var binds []string
	authed, seen := true, false
	for _, g := range root.All("gateway") {
		if g.Kind == parse.Null {
			continue
		}
		seen = true
		if g.Kind != parse.Map {
			r.s.Shape(g, "/gateway", "map")
			binds, authed = append(binds, "unknown"), false
			continue
		}
		binds = append(binds, r.bind(g))
		authed = authed && r.auth(g)
	}
	if !seen {
		r.s.Limits("the file has no gateway section: where the gateway listens and whether it asks for authentication are not in it")
		return
	}
	bind := binds[0]
	for _, b := range binds {
		if !loopback(b) {
			bind = b
			break
		}
	}
	r.s.Mode(r.c, model.ScopeUser, model.ModeGatewayBind, bind)
	auth := "absent"
	if authed {
		auth = "present"
	}
	r.s.Mode(r.c, model.ScopeUser, model.ModeGatewayAuth, auth)
}

// bind reads gateway.bind and gateway.port into one address. A bind that is
// not written is loopback, the documented default.
func (r *reader) bind(g *parse.Node) string {
	port := ""
	for _, p := range g.All("port") {
		switch {
		case p.Kind == parse.Null:
		case p.Kind != parse.Number:
			r.s.Shape(p, "/gateway/port", "number")
		default:
			if n, err := strconv.Atoi(p.Value); err != nil || n < 1 || n > 65535 {
				r.unknownValue(p, "/gateway/port", "not a port number")
			} else if port == "" {
				port = p.Value
			}
		}
	}
	custom := ""
	for _, c := range g.All("customBindHost") {
		if v, ok := c.Str(); ok {
			custom = strings.TrimSpace(v)
		} else {
			r.s.Shape(c, "/gateway/customBindHost", "string")
		}
	}
	var all []string
	for _, b := range g.All("bind") {
		if b.Kind == parse.Null {
			continue
		}
		v, ok := b.Str()
		if !ok {
			r.s.Shape(b, "/gateway/bind", "string")
			all = append(all, "unknown")
			continue
		}
		if len(v) > maxText {
			r.unknownValue(b, "/gateway/bind", "too long to be an address")
			all = append(all, "unknown")
			continue
		}
		all = append(all, address(strings.TrimSpace(v), custom, port))
	}
	if len(all) == 0 {
		return address("loopback", custom, port)
	}
	for _, a := range all {
		if !loopback(a) {
			return a
		}
	}
	return all[0]
}

// address turns a bind setting into the address the gateway listens on. The
// names loopback, lan and custom are OpenClaw's own; any other value is an
// address or a name, kept as written.
func address(bind, custom, port string) string {
	host := bind
	switch bind {
	case "":
		return "unknown"
	case "loopback":
		host = "127.0.0.1"
	case "lan":
		host = "0.0.0.0"
	case "custom":
		if custom == "" {
			return "unknown"
		}
		host = custom
	}
	if _, err := netip.ParseAddrPort(host); err == nil {
		return host
	}
	if port == "" {
		return host
	}
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && a.Is6() {
		host = "[" + a.String() + "]"
	}
	return host + ":" + port
}

// loopback reports an address that only this machine can reach.
func loopback(addr string) bool {
	host := addr
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		host = ap.Addr().String()
	} else if i := strings.LastIndexByte(addr, ':'); i > 0 && !strings.Contains(addr[:i], ":") {
		host = addr[:i]
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// auth reports whether the gateway section asks for a token or a password.
func (r *reader) auth(g *parse.Node) bool {
	nodes := g.All("auth")
	if len(nodes) == 0 {
		return false
	}
	present := true
	for _, n := range nodes {
		present = r.authReading(n) && present
	}
	return present
}

func (r *reader) authReading(n *parse.Node) bool {
	switch n.Kind {
	case parse.Null:
		return false
	case parse.String:
		return strings.TrimSpace(n.Value) != ""
	case parse.Map:
	default:
		r.s.Shape(n, "/gateway/auth", "map")
		return false
	}
	for _, m := range n.All("mode") {
		v, ok := m.Str()
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "none", "off", "disabled", "false":
			return false
		}
		if !ok && m.Kind != parse.Null {
			r.s.Shape(m, "/gateway/auth/mode", "string")
		}
	}
	present := false
	for _, key := range []string{"token", "password"} {
		for _, v := range n.All(key) {
			switch v.Kind {
			case parse.String:
				present = present || strings.TrimSpace(v.Value) != ""
			case parse.Number, parse.Bool:
				present = true
			case parse.Null:
			default:
				r.s.Shape(v, "/gateway/auth/"+key, "string")
			}
		}
	}
	return present
}

// channels turns every chat channel that is not switched off into the two
// capabilities a chat gives an assistant: outside text comes in, and answers
// go out. Nothing says a person is asked.
func (r *reader) channels(root *parse.Node) {
	count, skipped := 0, 0
	for _, ch := range r.sections(root, "", "channels") {
		for _, e := range ch.Entries {
			if e.Key == "defaults" || e.Value == nil || e.Value.Kind == parse.Null {
				continue
			}
			ptr := "/channels/" + parse.EscapePointer(e.Key)
			if e.Value.Kind == parse.Map {
				if r.off(e.Value, ptr) {
					continue
				}
			} else {
				r.s.Shape(e.Value, ptr, "map")
			}
			if count >= maxChannels {
				skipped++
				continue
			}
			count++
			from := model.NewID(r.s.In.Tenant, model.KindCapability, string(r.c.ID), "channel", e.Key)
			for _, class := range []model.Class{model.IngestUntrusted, model.CommunicateOut} {
				cp := &model.Capability{Context: r.c.ID, Class: class, Autonomy: model.Autonomous, Reach: model.ReachInternet}
				cp.Common = r.s.Ctx.Common(model.CapabilityID(r.s.In.Tenant, r.c.ID, class, from), model.KindCapability,
					r.s.Ctx.Ev(e.Line, ptr))
				r.s.Add(cp)
			}
		}
	}
	if skipped > 0 {
		r.s.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonLimits, Source: r.s.Src, Path: r.s.In.File.Path,
			Pointer: model.T("/channels"), Message: model.T(strconv.Itoa(skipped) + " channels past the limit were not read")})
	}
}

// off reports a channel that every reading of enabled switches off in plain
// false; any other value leaves it on.
func (r *reader) off(m *parse.Node, ptr string) bool {
	all := m.All("enabled")
	for _, n := range all {
		if b, ok := n.Truth(); !ok || b {
			if !ok && n.Kind != parse.Null {
				r.s.Shape(n, ptr+"/enabled", "boolean")
			}
			return false
		}
	}
	return len(all) > 0
}

func (r *reader) security(root *parse.Node) {
	for _, sec := range r.sections(root, "", "security") {
		for _, p := range sec.All("installPolicy") {
			if v, ok := p.Str(); ok && len(v) <= maxText {
				r.s.Mode(r.c, model.ScopeUser, model.ModeInstallPolicy, v)
			} else if ok {
				r.unknownValue(p, "/security/installPolicy", "too long to be a policy name")
			} else {
				r.s.Shape(p, "/security/installPolicy", "string")
			}
		}
	}
}

// skills notes the extra skill folders the file names: they are not collected.
func (r *reader) skills(root *parse.Node) {
	dirs := 0
	for _, sk := range r.sections(root, "", "skills") {
		for _, load := range r.sections(sk, "/skills", "load") {
			for _, l := range load.All("extraDirs") {
				if l.Kind != parse.List {
					r.s.Shape(l, "/skills/load/extraDirs", "list")
					continue
				}
				for i, it := range l.Items {
					if it.Kind == parse.String {
						dirs++
					} else {
						r.s.Shape(it, "/skills/load/extraDirs/"+strconv.Itoa(i), "string")
					}
				}
			}
		}
	}
	if dirs > 0 {
		noun := "directories"
		if dirs == 1 {
			noun = "directory"
		}
		r.s.Limits(strconv.Itoa(dirs) + " extra skill " + noun + " named in the file are not collected")
	}
}

// secrets records a credential for every value under a secret-like key: a
// literal, or a reference to an environment variable. A map under such a key
// that names where a secret is kept (a source) is a reference. Values in the
// env sections are environment variables.
func (r *reader) secrets(n *parse.Node, ptr, key string, env bool) {
	switch n.Kind {
	case parse.Map:
		if key != "" && mcpconf.SecretKey(key) && n.Has("source") {
			r.cred(model.PlaceEnvReference, ptr, key, mcpconf.Placeholder{}, n.Line)
		}
		for _, e := range n.Entries {
			r.secrets(e.Value, ptr+"/"+parse.EscapePointer(e.Key), e.Key, env || e.Key == "env" || e.Key == "vars")
		}
	case parse.List:
		for i, it := range n.Items {
			r.secrets(it, ptr+"/"+strconv.Itoa(i), key, env)
		}
	case parse.String, parse.Number, parse.Bool:
		val, ph := mcpconf.Classify(key, n.Value)
		switch val {
		case mcpconf.Literal:
			place := model.PlaceConfigLiteral
			if env {
				place = model.PlaceEnvLiteral
			}
			r.cred(place, ptr, key, ph, n.Line)
		case mcpconf.Reference:
			r.cred(model.PlaceEnvReference, ptr, key, mcpconf.Placeholder{}, n.Line)
		}
	}
}

func (r *reader) cred(place model.Place, ptr, key string, ph mcpconf.Placeholder, line int) {
	r.creds++
	if r.creds > maxCreds {
		return
	}
	r.s.Add(mcpconf.Cred(r.s.Ctx, place, ptr, key, ph, line))
}
