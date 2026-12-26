package mcpconf

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// Ctx is what every record read from one file shares.
type Ctx struct {
	Tenant  string
	Agent   model.ID
	Source  model.ID
	Path    model.Text
	Catalog *catalog.Catalog
}

// Ev is the evidence for a node of the file.
func (c Ctx) Ev(line int, ptr string) model.Evidence {
	return model.Evidence{Source: c.Source, Path: c.Path, Line: line, Pointer: model.T(ptr)}
}

// Common fills the common part of a record.
func (c Ctx) Common(id model.ID, k model.Kind, ev ...model.Evidence) model.Common {
	return model.Common{ID: id, Kind: k, Tenant: c.Tenant, Confidence: model.Declared, Evidence: ev}
}

// Entry is one server read from a file and the credentials it carries.
type Entry struct {
	Name   string
	URL    string // a remote server's URL as written
	Server *model.McpServer
	Creds  []*model.Credential

	// Capped is true when the entry had more readings than maxVariants, or
	// the file more servers than MaxServers, and the rest were not kept;
	// CapNotes reports it with CapReason.
	Capped    bool
	CapReason string
}

// maxVariants bounds the records one hostile entry can make.
const maxVariants = 8

// MaxServers bounds the servers read from one map. No real configuration
// comes near it.
const MaxServers = 2000

// Servers reads a map of name to server entry at pointer base. A name that
// appears twice gives a record for each occurrence, all marked ambiguous.
func Servers(c Ctx, m *parse.Node, base string) []Entry {
	if m == nil || m.Kind != parse.Map {
		return nil
	}
	var out []Entry
	for i, e := range m.Entries {
		if i >= MaxServers {
			if n := len(out); n > 0 {
				out[n-1].Capped, out[n-1].CapReason = true, collect.ReasonServers
			}
			break
		}
		ptr := base + "/" + parse.EscapePointer(e.Key)
		es := Server(c, e.Key, e.Value, ptr, e.Line)
		if m.Ambiguous(e.Key) {
			for _, x := range es {
				x.Server.Ambiguous = true
			}
		}
		out = append(out, es...)
	}
	return out
}

// Server reads one entry. A repeated command, url or args key gives one
// record per value (tools keep the last; Muster keeps every one), and an
// entry with both a command and a url gives both, all marked ambiguous.
func Server(c Ctx, name string, n *parse.Node, ptr string, line int) []Entry {
	if n == nil || n.Kind != parse.Map {
		return nil
	}
	if n.Line > 0 {
		line = n.Line
	}
	cmds := strs(n.All("command"))
	urls := strs(n.All("url"))
	if len(urls) == 0 {
		urls = strs(n.All("serverUrl")) // some tools write serverUrl
	}
	argSets := [][]string{}
	for _, a := range n.All("args") {
		argSets = append(argSets, strList(a))
	}
	if len(argSets) == 0 {
		argSets = [][]string{nil}
	}
	amb := len(cmds) > 1 || len(urls) > 1 || len(argSets) > 1 || (len(cmds) > 0 && len(urls) > 0) ||
		n.Ambiguous("type") || n.Ambiguous("env") || n.Ambiguous("headers")
	var out []Entry
	capped := false
	for _, cmd := range cmds {
		for _, args := range argSets {
			if len(out) >= maxVariants {
				capped = true
				continue
			}
			out = append(out, stdio(c, name, n, ptr, line, cmd, args))
		}
	}
	for _, u := range urls {
		if len(out) >= maxVariants {
			capped = true
			continue
		}
		out = append(out, remote(c, name, n, ptr, line, u))
	}
	if len(out) == 0 {
		// Neither a command nor a url: keep the name so the census shows it.
		s := &model.McpServer{Name: model.T(name), Transport: model.TransportUnknown, Pin: model.PinNotApplicable, Auth: model.AuthUnknown}
		s.Common = c.Common(model.NewID(c.Tenant, model.KindMcpServer, "unknown", string(c.Agent), name), model.KindMcpServer, c.Ev(line, ptr))
		out = append(out, Entry{Name: name, Server: s})
	}
	for i := range out {
		out[i].Server.Ambiguous = out[i].Server.Ambiguous || amb
		out[i].Capped = capped
		if capped {
			out[i].CapReason = collect.ReasonVariants
		}
	}
	return out
}

// CapNotes makes one MS-900 note for each entry set whose readings were cut
// at the limit, so that a hostile entry cannot hide a reading by having many.
func CapNotes(c Ctx, es []Entry) []model.Note {
	var out []model.Note
	seen := map[string]bool{}
	for _, e := range es {
		if !e.Capped || e.Server == nil || len(e.Server.Evidence) == 0 {
			continue
		}
		ev := e.Server.Evidence[0]
		k := e.CapReason + "\x00" + ev.Pointer.Raw()
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, model.Note{Rule: "MS-900", Reason: e.CapReason, Source: c.Source, Path: c.Path,
			Line: ev.Line, Pointer: ev.Pointer})
	}
	return out
}
func stdio(c Ctx, name string, n *parse.Node, ptr string, line int, cmd string, args []string) Entry {
	l := Launcher(cmd, args)
	s := &model.McpServer{Name: model.T(name), Transport: model.TransportStdio, Command: model.T(cmd),
		Args: model.Texts(args...), Package: model.T(l.Package), Pin: l.Pin}
	s.Common = c.Common(model.McpStdioID(c.Tenant, cmd, args...), model.KindMcpServer, c.Ev(line, ptr))
	if t, ok := n.Get("type").Str(); ok && !strings.EqualFold(strings.TrimSpace(t), "stdio") {
		s.Ambiguous = true // a type that says remote, with a command
	}
	s.CatalogEntry = match(c.Catalog, l, cmd, "")
	e := Entry{Name: name, Server: s}
	e.Creds = append(e.Creds, mapCreds(c, n.Get("env"), ptr+"/env", model.PlaceEnvLiteral, model.PlaceEnvReference)...)
	for i, a := range args {
		if p, ok := FindPlaceholder(a); ok {
			key := "args[" + strconv.Itoa(i) + "]"
			if i > 0 && strings.HasPrefix(args[i-1], "-") {
				key = args[i-1]
			} else if k, _, ok := strings.Cut(a, "="); ok && strings.HasPrefix(k, "-") {
				key = k
			}
			e.Creds = append(e.Creds, cred(c, model.PlaceConfigLiteral, ptr+"/args/"+strconv.Itoa(i), key, p, line))
		}
	}
	return e
}

func remote(c Ctx, name string, n *parse.Node, ptr string, line int, raw string) Entry {
	u := SplitURL(raw)
	t := transportOf(n, u.Scheme)
	s := &model.McpServer{Name: model.T(name), Transport: t, RemoteHost: model.T(u.Host), Scheme: u.Scheme,
		Pin: model.PinNotApplicable}
	id := model.McpRemoteID(c.Tenant, t, u.Scheme, u.Host, u.Port, u.Path)
	if u.Host == "" {
		id = model.NewID(c.Tenant, model.KindMcpServer, string(t), raw)
	}
	s.Common = c.Common(id, model.KindMcpServer, c.Ev(line, ptr))
	if ty, ok := n.Get("type").Str(); ok && strings.EqualFold(strings.TrimSpace(ty), "stdio") {
		s.Ambiguous = true // a type that says stdio, with a url
	}
	s.CatalogEntry = match(c.Catalog, Launch{}, "", u.Host)
	e := Entry{Name: name, URL: raw, Server: s}
	hdr := mapCreds(c, n.Get("headers"), ptr+"/headers", model.PlaceHeaderLiteral, model.PlaceHeaderReference)
	e.Creds = append(e.Creds, hdr...)
	if p, ok := FindPlaceholder(raw); ok {
		e.Creds = append(e.Creds, cred(c, model.PlaceConfigLiteral, ptr+"/url", "url", p, line))
	}
	helper := n.Get("headersHelper")
	if hs, ok := helper.Str(); ok && strings.TrimSpace(hs) != "" {
		cr := cred(c, model.PlaceHelperCommand, ptr+"/headersHelper", "headersHelper", Placeholder{}, line)
		e.Creds = append(e.Creds, cr)
	}
	switch {
	case n.Has("oauth") || n.Has("auth") && strings.EqualFold(strOf(n.Get("auth")), "oauth"):
		s.Auth = model.AuthOAuth
	case helper != nil || len(hdr) > 0 || hasAuthHeader(n.Get("headers")):
		s.Auth = model.AuthHeader
	default:
		// The tool may still negotiate OAuth when the server asks for it.
		s.Auth = model.AuthUnknown
	}
	return e
}

func transportOf(n *parse.Node, scheme string) model.Transport {
	switch t, _ := n.Get("type").Str(); strings.ToLower(strings.TrimSpace(t)) {
	case "http", "streamable-http", "streamablehttp", "streamable_http":
		return model.TransportHTTP
	case "sse":
		return model.TransportSSE
	case "ws", "websocket":
		return model.TransportWS
	}
	if scheme == "ws" || scheme == "wss" {
		return model.TransportWS
	}
	return model.TransportHTTP
}

func hasAuthHeader(h *parse.Node) bool {
	if h == nil || h.Kind != parse.Map {
		return false
	}
	for _, e := range h.Entries {
		k := strings.ToLower(e.Key)
		if k == "authorization" || SecretKey(e.Key) {
			return true
		}
	}
	return false
}

// mapCreds reads an env or headers map: every value that is a literal secret
// or a reference to one becomes a credential. Every value of a repeated key
// counts.
func mapCreds(c Ctx, m *parse.Node, base string, lit, ref model.Place) []*model.Credential {
	if m == nil || m.Kind != parse.Map {
		return nil
	}
	var out []*model.Credential
	for _, e := range m.Entries {
		v, ok := e.Value.Str()
		if !ok {
			continue
		}
		val, p := Classify(e.Key, v)
		place := lit
		switch val {
		case NotSecret:
			continue
		case Reference:
			place = ref
		}
		cr := cred(c, place, base+"/"+parse.EscapePointer(e.Key), e.Key, p, e.Line)
		cr.Ambiguous = m.Ambiguous(e.Key)
		out = append(out, cr)
	}
	return out
}

// Cred makes one credential record. The value is never kept: only the
// placeholder's length class and fingerprint.
func Cred(c Ctx, place model.Place, ptr, key string, p Placeholder, line int) *model.Credential {
	return cred(c, place, ptr, key, p, line)
}

func cred(c Ctx, place model.Place, ptr, key string, p Placeholder, line int) *model.Credential {
	cr := &model.Credential{Agent: c.Agent, Place: place, KeyName: model.T(key), KindGuess: KindGuess(key)}
	if place.Literal() {
		cr.Fingerprint, cr.LengthClass = p.Fingerprint, p.Length
	}
	id := model.CredentialID(c.Tenant, c.Agent, place, c.Path.Raw()+"#"+ptr, key)
	cr.Common = c.Common(id, model.KindCredential, c.Ev(line, ptr))
	return cr
}

// match finds the catalogue entry by package, image, host or command, never
// by the server's name, which the file's author chose.
func match(cat *catalog.Catalog, l Launch, cmd, host string) string {
	if cat == nil {
		return ""
	}
	if l.Package != "" && l.By != "" {
		if s, ok := cat.MatchServer(l.By, BasePackage(l.Package)); ok {
			return s.Key
		}
	}
	if host != "" {
		if s, ok := cat.MatchServer(catalog.ByURLHost, host); ok {
			return s.Key
		}
	}
	if cmd != "" && l.Package == "" {
		if s, ok := cat.MatchServer(catalog.ByCommand, cmd); ok {
			return s.Key
		}
	}
	return ""
}

// schemePattern is what a URL scheme may look like (RFC 3986). The scheme
// goes into a record as a plain string, so a file cannot put anything else
// there.
var schemePattern = regexp.MustCompile(`^[a-z][a-z0-9+.-]{0,15}$`)

func cleanScheme(s string) string {
	s = strings.ToLower(s)
	if schemePattern.MatchString(s) {
		return s
	}
	return "other"
}

// URL is a URL split into the parts an ID uses.
type URL struct {
	Scheme, Host, Port, Path string
}

// SplitURL splits a URL without resolving anything: no query, fragment or
// userinfo is kept. Hosts are lowercased.
func SplitURL(raw string) URL {
	s := strings.TrimSpace(raw)
	var u URL
	if i := strings.Index(s, "://"); i > 0 {
		u.Scheme, s = cleanScheme(s[:i]), s[i+3:]
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	auth := s
	if i := strings.IndexByte(s, '/'); i >= 0 {
		auth, u.Path = s[:i], s[i:]
	}
	if i := strings.LastIndexByte(auth, '@'); i >= 0 {
		auth = auth[i+1:]
	}
	if strings.HasPrefix(auth, "[") {
		if i := strings.IndexByte(auth, ']'); i > 0 {
			u.Host = auth[1:i]
			u.Port = strings.TrimPrefix(auth[i+1:], ":")
		}
	} else if i := strings.LastIndexByte(auth, ':'); i >= 0 {
		u.Host, u.Port = auth[:i], auth[i+1:]
	} else {
		u.Host = auth
	}
	u.Host = strings.ToLower(u.Host)
	return u
}

func strOf(n *parse.Node) string { s, _ := n.Str(); return s }

func strs(ns []*parse.Node) []string {
	var out []string
	for _, n := range ns {
		if s, ok := n.Str(); ok && strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return out
}

// StrList reads a list of strings; other items are skipped.
func StrList(n *parse.Node) []string { return strList(n) }

func strList(n *parse.Node) []string {
	if n == nil || n.Kind != parse.List {
		return nil
	}
	out := make([]string, 0, len(n.Items))
	for _, it := range n.Items {
		if s, ok := it.Str(); ok {
			out = append(out, s)
		} else if it.Kind == parse.Number || it.Kind == parse.Bool {
			out = append(out, it.Value)
		}
	}
	return out
}
