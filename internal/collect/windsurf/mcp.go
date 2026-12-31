package windsurf

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

var serverKeys = []string{"command", "url", "serverUrl"}

// readMCP reads mcp_config.json.
func readMCP(s *scaffold.Sink) {
	root := s.Parse(parse.JSON5)
	if root == nil {
		return
	}
	c := s.FileContext()
	s.ReadServerFile(c, root, serverFile(s))
	markKnown(s, c)
}

func serverFile(s *scaffold.Sink) scaffold.ServerFile {
	return scaffold.ServerFile{Keys: serverKeys, Active: active,
		Entry: func(n *parse.Node, ptr string) { entryShapes(s, n, ptr) }}
}

// entryShapes reports the members only this tool reads that hold the wrong
// kind of value.
func entryShapes(s *scaffold.Sink, n *parse.Node, ptr string) {
	if n == nil || n.Kind != parse.Map {
		return
	}
	for _, key := range []string{"transport", "oauthClientSecret", "oauthClientId"} {
		for _, v := range n.All(key) {
			if v.Kind != parse.String {
				s.Shape(v, ptr+"/"+key, "string")
			}
		}
	}
	s.SwitchShapes(n, ptr)
}

// transport is what the transport member says, when there is one. Several
// values take the one that is furthest from the default.
func transport(n *parse.Node) (model.Transport, bool) {
	var out model.Transport
	for _, v := range n.All("transport") {
		if v.Kind == parse.Null {
			continue
		}
		t, ok := v.Str()
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "sse":
			out = model.TransportSSE
		case "":
			if !ok {
				out = model.TransportUnknown
			}
		case "http":
			if out == "" {
				out = model.TransportHTTP
			}
		default:
			out = model.TransportUnknown
		}
	}
	return out, out != ""
}

// adjust reads the members of a server entry that only this tool has.
func adjust(c mcpconf.Ctx) func(*parse.Node, *mcpconf.Entry) {
	return func(n *parse.Node, e *mcpconf.Entry) {
		e.Disabled = mcpconf.SwitchedOff(n)
		srv := e.Server
		srv.Ambiguous = srv.Ambiguous || n.Ambiguous("disabled") || n.Ambiguous("disabledTools") || n.Ambiguous("transport")
		srv.ToolsDeny = mcpconf.DeniedTools(n)
		var secrets []parse.Entry
		for _, x := range n.Entries {
			if x.Key == "oauthClientSecret" {
				secrets = append(secrets, x)
			}
		}
		if len(secrets) > 0 {
			e.Creds = append(e.Creds, mcpconf.MapCreds(c, &parse.Node{Kind: parse.Map, Line: n.Line, Entries: secrets},
				srv.Evidence[0].Pointer.Raw(), model.PlaceConfigLiteral, model.PlaceEnvReference)...)
		}
		if e.URL == "" {
			return
		}
		if t, ok := transport(n); ok && t != srv.Transport {
			c.SetTransport(*e, t)
		}
		if slices.ContainsFunc([]string{"oauthClientId", "oauthClientSecret", "oauthResource", "oauthScopes"}, n.Has) {
			srv.Auth = model.AuthOAuth
		}
	}
}
