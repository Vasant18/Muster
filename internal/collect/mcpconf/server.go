package mcpconf

import (
	"fmt"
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

	// BothURLs reads serverUrl even beside url, for a tool whose order of
	// preference is not known.
	BothURLs bool
	// Adjust, when set, reads the members of an entry that only one tool has.
	Adjust func(n *parse.Node, e *Entry)
	// Twin, when set, gives a second reading of an entry the file leaves open.
	Twin func(n *parse.Node, e Entry) (Entry, bool)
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

	// Capped is true when the entry had more readings than maxVariants and
	// the rest were not kept; Read reports it.
	Capped bool

	// Disabled is true when the file switches the entry off.
	Disabled bool
}

// maxVariants bounds the records one hostile entry can make.
const maxVariants = 8

// MaxServers bounds the servers read from one map. No real configuration
// comes near it.
const MaxServers = 2000

// Read reads a map of name to server entry at pointer base and returns the
// entries with the notes about what it did not read: entries that are not
// maps, servers past MaxServers (with how many), and readings cut at the
// per-entry limit. A name that appears twice gives a record for each
// occurrence, all marked ambiguous. A value that is not a map at all gives a
// shape note and no entries.
func Read(c Ctx, m *parse.Node, base string) ([]Entry, []model.Note) {
	if m == nil {
		return nil, nil
	}
	if m.Kind != parse.Map {
		return nil, []model.Note{collect.ShapeNoteAt(c.Source, c.Path, base, m.Line, "map")}
	}
	var out []Entry
	var notes []model.Note
	notMaps := 0
	for i, e := range m.Entries {
		if len(out) >= MaxServers {
			notes = append(notes, model.Note{Rule: "MS-900", Reason: collect.ReasonServers, Source: c.Source,
				Path: c.Path, Line: m.Line, Pointer: model.T(base),
				Message: model.T(fmt.Sprintf("%d entries were not read", len(m.Entries)-i))})
			break
		}
		if e.Value == nil || e.Value.Kind != parse.Map {
			notMaps++
			continue
		}
		ptr := base + "/" + parse.EscapePointer(e.Key)
		es, ns := ReadOne(c, e.Key, e.Value, ptr, e.Line)
		if m.Ambiguous(e.Key) {
			for _, x := range es {
				x.Server.Ambiguous = true
			}
		}
		notes = append(notes, ns...)
		out = append(out, es...)
	}
	if notMaps > 0 {
		n := collect.ShapeNoteAt(c.Source, c.Path, base, m.Line, "map")
		n.Message = model.T(fmt.Sprintf("%d entries are not maps", notMaps))
		notes = append(notes, n)
	}
	return out, notes
}

// Servers is Read without the notes.
func Servers(c Ctx, m *parse.Node, base string) []Entry {
	es, _ := Read(c, m, base)
	return es
}

// ReadOne reads one server entry with the note about its readings when they
// were cut at the limit. Every caller that reads a single entry goes through
// it, so that a limit cannot be forgotten.
func ReadOne(c Ctx, name string, n *parse.Node, ptr string, line int) ([]Entry, []model.Note) {
	es := server(c, name, n, ptr, line)
	if c.Adjust != nil {
		for i := range es {
			c.Adjust(n, &es[i])
		}
	}
	if c.Twin != nil {
		for i, k := 0, len(es); i < k; i++ {
			if t, ok := c.Twin(n, es[i]); ok {
				es = append(es, t)
			}
		}
	}
	notes := entryShapeNotes(c, n, ptr)
	if len(es) > 0 && es[0].Capped {
		if n != nil && n.Line > 0 {
			line = n.Line
		}
		notes = append(notes, model.Note{Rule: "MS-900", Reason: collect.ReasonVariants, Source: c.Source, Path: c.Path,
			Line: line, Pointer: model.T(ptr)})
	}
	return es, notes
}

// entryShapeNotes reports the fields of a server entry that hold the wrong
// kind of value (an args string, an env list): the collector reads none of
// them, so what they would have meant is unknown. A null is an absent value.
func entryShapeNotes(c Ctx, n *parse.Node, ptr string) []model.Note {
	if n == nil || n.Kind != parse.Map {
		return nil
	}
	var out []model.Note
	note := func(v *parse.Node, at, want string) {
		if v != nil && v.Kind != parse.Null {
			out = append(out, collect.ShapeNoteAt(c.Source, c.Path, at, v.Line, want))
		}
	}
	for _, key := range []string{"command", "url", "serverUrl", "httpUrl", "type", "headersHelper", "cwd", "bearer_token_env_var"} {
		for _, v := range n.All(key) {
			if v.Kind != parse.String && v.Kind != parse.Null {
				note(v, ptr+"/"+key, "string")
			}
		}
	}
	for _, v := range n.All("args") {
		if v.Kind != parse.List {
			note(v, ptr+"/args", "list")
			continue
		}
		for i, it := range v.Items {
			if it.Kind == parse.Map || it.Kind == parse.List {
				note(it, ptr+"/args/"+strconv.Itoa(i), "string")
			}
		}
	}
	for _, key := range []string{"env", "headers", "http_headers", "env_http_headers"} {
		for _, v := range n.All(key) {
			if v.Kind != parse.Map {
				note(v, ptr+"/"+key, "map")
				continue
			}
			for _, e := range v.Entries {
				if e.Value.Kind == parse.Map || e.Value.Kind == parse.List {
					note(e.Value, ptr+"/"+key+"/"+parse.EscapePointer(e.Key), "string")
				}
			}
		}
	}
	return out
}

// server reads one entry. A repeated command, url or args key gives one
// record per value (tools keep the last; Muster keeps every one), and an
// entry with both a command and a url gives both, all marked ambiguous.
func server(c Ctx, name string, n *parse.Node, ptr string, line int) []Entry {
	if n == nil || n.Kind != parse.Map {
		return nil
	}
	if n.Line > 0 {
		line = n.Line
	}
	cmds := strs(n.All("command"))
	urls := strs(n.All("url"))
	if len(urls) == 0 || c.BothURLs {
		urls = append(urls, strs(n.All("serverUrl"))...) // some tools write serverUrl
	}
	urls = append(urls, strs(n.All("httpUrl"))...) // Gemini CLI's streamable HTTP endpoint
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
	}
	return out
}

func stdio(c Ctx, name string, n *parse.Node, ptr string, line int, cmd string, args []string) Entry {
	l := Launcher(cmd, args)
	s := &model.McpServer{Name: model.T(name), Transport: model.TransportStdio, Command: model.T(cmd),
		Args: model.Texts(args...), Package: model.T(l.Package), Pin: l.Pin}
	s.Common = c.Common(model.McpStdioID(c.Tenant, cmd, args...), model.KindMcpServer, c.Ev(line, ptr))
	// Copilot calls a stdio server "local".
	if t, ok := n.Get("type").Str(); ok && !strings.EqualFold(strings.TrimSpace(t), "stdio") && !strings.EqualFold(strings.TrimSpace(t), "local") {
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
	// Codex writes headers as http_headers, headers read from the environment
	// as env_http_headers (header name to variable name: always a reference),
	// and a bearer token's variable as bearer_token_env_var.
	hdr = append(hdr, mapCreds(c, n.Get("http_headers"), ptr+"/http_headers", model.PlaceHeaderLiteral, model.PlaceHeaderReference)...)
	hdr = append(hdr, refCreds(c, n.Get("env_http_headers"), ptr+"/env_http_headers")...)
	if v, ok := n.Get("bearer_token_env_var").Str(); ok && strings.TrimSpace(v) != "" {
		hdr = append(hdr, variableCred(c, ptr+"/bearer_token_env_var", "bearer_token_env_var", v, line))
	}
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
	case n.Has("oauth") || oauthAuth(n.Get("auth")):
		s.Auth = model.AuthOAuth
	case helper != nil || len(hdr) > 0 || hasAuthHeader(n.Get("headers")) || hasAuthHeader(n.Get("http_headers")):
		s.Auth = model.AuthHeader
	case (u.Scheme == "http" || u.Scheme == "ws") && !n.Has("auth") && !carriesSecret(raw):
		s.Auth = model.AuthNone
	default:
		// The tool may still negotiate OAuth when the server asks for it.
		s.Auth = model.AuthUnknown
	}
	return e
}

func carriesSecret(raw string) bool {
	_, ok := FindPlaceholder(raw)
	return ok || strings.ContainsAny(raw, "@$")
}

// oauthAuth reads an "auth" key: the word oauth, or Cursor's object that holds
// a static OAuth client (its id, secret and scopes).
func oauthAuth(a *parse.Node) bool {
	if a == nil {
		return false
	}
	if a.Kind == parse.Map {
		return len(a.Entries) > 0
	}
	return strings.EqualFold(strOf(a), "oauth")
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

// MapCreds reads a map whose members can hold secrets (env, envs, headers):
// every value that is a literal secret or a reference to one becomes a
// credential. Every value of a repeated key counts. A ${file:...} reference
// is a platform reference. A secret written as a key is found by the sweep
// every collector runs over the whole tree.
func MapCreds(c Ctx, m *parse.Node, base string, lit, ref model.Place) []*model.Credential {
	return mapCreds(c, m, base, lit, ref)
}

func mapCreds(c Ctx, m *parse.Node, base string, lit, ref model.Place) []*model.Credential {
	if m == nil || m.Kind != parse.Map {
		return nil
	}
	var out []*model.Credential
	for _, e := range m.Entries {
		v, ok := e.Value.Str()
		if !ok {
			if e.Value.Kind != parse.Number && e.Value.Kind != parse.Bool {
				continue
			}
			v = e.Value.Value // a number or flag under a secret-like key is still a value there
		}
		val, p := Classify(e.Key, v)
		out = appendValueCred(c, out, m, base, e, val, p, v, lit, ref)
	}
	return out
}

// SecretValueCreds reads a map in which every member is a secret whatever it
// is called (Continue's requestOptions.clientCertificate): each non-empty
// value is a literal or a reference.
func SecretValueCreds(c Ctx, m *parse.Node, base string) []*model.Credential {
	if m == nil || m.Kind != parse.Map {
		return nil
	}
	var out []*model.Credential
	for _, e := range m.Entries {
		v, ok := e.Value.Str()
		if !ok {
			if e.Value.Kind != parse.Number && e.Value.Kind != parse.Bool {
				continue
			}
			v = e.Value.Value
		}
		val, p := classify(true, e.Key, v)
		out = appendValueCred(c, out, m, base, e, val, p, v, model.PlaceConfigLiteral, model.PlaceEnvReference)
	}
	return out
}

func appendValueCred(c Ctx, out []*model.Credential, m *parse.Node, base string, e parse.Entry, val Value, p Placeholder, v string, lit, ref model.Place) []*model.Credential {
	place := lit
	switch val {
	case NotSecret:
		return out
	case Reference:
		place = ref
		if ReferenceKind(v) == RefFile {
			place = model.PlaceReference
		}
	}
	cr := cred(c, place, base+"/"+parse.EscapePointer(e.Key), e.Key, p, e.Line)
	cr.Ambiguous = m.Ambiguous(e.Key)
	return append(out, cr)
}

// refCreds reads a map whose values name environment variables: every entry is
// a reference to a secret, never a literal.
func refCreds(c Ctx, m *parse.Node, base string) []*model.Credential {
	if m == nil || m.Kind != parse.Map {
		return nil
	}
	var out []*model.Credential
	for _, e := range m.Entries {
		if e.Value == nil || e.Value.Kind != parse.String {
			continue
		}
		cr := variableCred(c, base+"/"+parse.EscapePointer(e.Key), e.Key, e.Value.Value, e.Line)
		cr.Ambiguous = m.Ambiguous(e.Key)
		out = append(out, cr)
	}
	return out
}

// KeyCreds are the secrets written as keys of the map m.
func KeyCreds(c Ctx, ptr string, m *parse.Node) []*model.Credential {
	if m.Kind != parse.Map {
		return nil
	}
	name := "the top level"
	if i := strings.LastIndexByte(ptr, '/'); i >= 0 {
		name = ptr[i+1:]
	}
	var out []*model.Credential
	for _, e := range m.Entries {
		if p, ok := FindPlaceholder(e.Key); ok {
			out = append(out, cred(c, model.PlaceConfigLiteral, ptr+"/"+parse.EscapePointer(e.Key), "key in "+name, p, e.Line))
		}
	}
	return out
}

// variableCred is a setting that names an environment variable, or a literal
// when a secret was written in its place.
func variableCred(c Ctx, ptr, key, value string, line int) *model.Credential {
	if p, ok := FindPlaceholder(value); ok {
		return cred(c, model.PlaceConfigLiteral, ptr, key, p, line)
	}
	return cred(c, model.PlaceHeaderReference, ptr, key, Placeholder{}, line)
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
