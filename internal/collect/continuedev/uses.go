package continuedev

import (
	"regexp"
	"strings"

	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

var exactVersion = regexp.MustCompile(`^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$`)

// uses records a server taken from a block by reference, with what the entry
// gives the block or writes over it. The block itself is never opened.
func (r *reader) uses(c *model.Context, n *parse.Node, ptr, given, fallback string, line int) {
	r.used++
	first := ""
	for _, u := range n.All("uses") {
		s, ok := u.Str()
		if s = strings.TrimSpace(s); !ok || s == "" {
			r.Shape(u, ptr+"/uses", "string")
			continue
		}
		label := r.reference(c, s, ptr+"/uses", given, u.Line, n.Ambiguous("uses"))
		if first == "" {
			first = label
		}
	}
	name := given
	if name == "" {
		name = first
	}
	r.with(n, ptr)
	for _, o := range n.All("override") {
		switch {
		case o.Kind != parse.Map:
			r.Shape(o, ptr+"/override", "map")
		case o.Has("command") || o.Has("url"):
			r.server(c, name, o, ptr+"/override", o.Line, true)
		default:
			r.addCreds(r.secrets(o, ptr+"/override", true))
			r.check(c, o, ptr+"/override", true)
		}
	}
	// An entry whose uses says nothing is still an entry.
	if n.Has("command") || n.Has("url") || first == "" {
		if name == "" {
			name = fallback
		}
		r.server(c, name, n, ptr, line, true)
		return
	}
	r.addCreds(r.secrets(n, ptr, true))
	r.check(c, n, ptr, true)
}

// reference records the server a uses value stands for and returns its label:
// the slug without its version, or a URL without user and query.
func (r *reader) reference(c *model.Context, s, ptr, given string, line int, ambiguous bool) string {
	srv := &model.McpServer{Transport: model.TransportUnknown, Pin: model.PinNotApplicable, Auth: model.AuthUnknown}
	label := s
	if strings.HasPrefix(strings.ToLower(s), "file:") {
		r.Add(mcpconf.Cred(r.Ctx, model.PlaceReference, ptr, "uses", mcpconf.Placeholder{}, line))
	} else {
		if strings.Contains(s, "://") {
			u := mcpconf.SplitURL(s)
			label = u.Host + u.Path
		}
		srv.Pin = model.PinNone
		if i := strings.LastIndexByte(label, '@'); i > 0 {
			var version string
			label, version = label[:i], label[i+1:]
			switch {
			case strings.Contains(version, "/"):
				// A user and password, not a version: only what follows is kept.
				label = version
			case version == "latest":
				srv.Pin = model.PinLatest
			case exactVersion.MatchString(version):
				srv.Pin = model.PinExact
			default:
				srv.Pin = model.PinRange
			}
		}
		srv.Package = model.T(mcpconf.Short(label))
	}
	label = mcpconf.Short(label)
	name := mcpconf.Short(given)
	if name == "" {
		name = label
	}
	srv.Name = model.T(name)
	srv.Common = r.Ctx.Common(model.NewID(r.In.Tenant, model.KindMcpServer, "uses", s), model.KindMcpServer, r.Ctx.Ev(line, ptr))
	srv.Ambiguous = ambiguous
	r.AddServers(c, []mcpconf.Entry{{Name: name, Server: srv}}, always)
	return label
}
