// Package claudedesktop reads Claude Desktop's configuration and the
// manifests of its installed extensions. Desktop has no projects: one agent
// per host and OS user, with one user context.
package claudedesktop

import (
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

const (
	// Name is the collector's name and the agent's tool.
	Name    = "claude-desktop"
	version = "1"

	KindConfig    = "claude-desktop/config"
	KindExtension = "claude-desktop/extension"
)

// knownManifest is the newest extension manifest version this collector
// was written against.
var knownManifest = [2]int{0, 3}

var configKeys = []string{"mcpServers", "preferences", "globalShortcut", "isUsingBuiltInNodeForMcp", "isDxtAutoUpdatesEnabled"}

var manifestKeys = []string{"$schema", "manifest_version", "dxt_version", "name", "display_name", "version", "description",
	"long_description", "author", "repository", "homepage", "documentation", "support", "icon", "icons", "screenshots",
	"server", "tools", "tools_generated", "prompts", "prompts_generated", "keywords", "license", "privacy_policies",
	"compatibility", "user_config", "localization"}

// Collector reads Claude Desktop files.
type Collector struct{}

func (Collector) Name() string    { return Name }
func (Collector) Version() string { return version }

func (Collector) Claims(f collect.File) bool { return f.Kind == KindConfig || f.Kind == KindExtension }

// Collect never fails: a file it cannot read becomes a Source and a note.
func (Collector) Collect(in collect.Input) collect.Result {
	var res collect.Result
	src := collect.SourceID(in)
	user := in.File.User.Raw()
	agentID := model.AgentID(in.Tenant, in.Host, Name, user, "user")
	ctxID := model.ContextID(in.Tenant, agentID, "")
	c := mcpconf.Ctx{Tenant: in.Tenant, Agent: agentID, Source: src, Path: in.File.Path, Catalog: in.Catalog}
	fileEv := []model.Evidence{{Source: src, Path: in.File.Path}}

	a := &model.Agent{Name: model.T("Claude Desktop"), AgentKind: model.DesktopAssistant, Tool: Name, Host: in.Host,
		OSUser: model.T(user), Contexts: []model.ID{ctxID},
		// Every tool call asks unless the person chose "allow always" in the app.
		Modes: map[string]model.Text{"user." + model.ModePermission: model.T("default")}}
	a.Common = model.Common{ID: agentID, Kind: model.KindAgent, Tenant: in.Tenant, Confidence: model.Declared, Evidence: fileEv}
	ctx := &model.Context{Agent: agentID}
	ctx.Common = model.Common{ID: ctxID, Kind: model.KindContext, Tenant: in.Tenant, Confidence: model.Declared, Evidence: fileEv}

	tree, refusal := collect.TreeOf(in, parse.JSON, parse.ConfigLimits(nil))
	if refusal != nil {
		res.Notes = append(res.Notes, *refusal)
	}
	res.Notes = append(res.Notes, collect.TreeNotes(in, tree)...)
	var root *parse.Node
	if tree != nil {
		root = tree.Root
		if root != nil && root.Kind != parse.Map {
			res.Notes = append(res.Notes, collect.ShapeNote(in, "", root.Line, "map"))
		}
	}
	var entries []mcpconf.Entry
	switch in.File.Kind {
	case KindConfig:
		for _, m := range root.All("mcpServers") {
			es, notes := mcpconf.Read(c, m, "/mcpServers")
			entries = append(entries, es...)
			res.Notes = append(res.Notes, notes...)
		}
		if root != nil {
			// The config lists every server it starts; extensions add theirs.
			a.Modes[model.ModeMcpState+"@"+string(ctxID)] = model.T("known")
			res.Notes = append(res.Notes, unknown(in, root, "", configKeys, "")...)
		}
		res.Notes = append(res.Notes, model.Note{Reason: collect.ReasonLimits, Source: src, Path: in.File.Path,
			Message: model.T("tools approved with \"allow always\" are kept by the app, not in a file: autonomy is read as ask")})
	case KindExtension:
		var shape []model.Note
		entries, res.Records, shape = extension(in, c, root, res.Records)
		res.Notes = append(res.Notes, shape...)
		if root != nil {
			rule := ""
			if newerManifest(manifestVersion(root)) {
				rule = "MS-901"
			}
			res.Notes = append(res.Notes, unknown(in, root, "", manifestKeys, rule)...)
		}
		res.Notes = append(res.Notes, model.Note{Reason: collect.ReasonLimits, Source: src, Path: in.File.Path,
			Message: model.T("an installed extension is counted as running: whether the person switched it off is kept by the app, not in this file")})
	}
	for _, e := range entries {
		e.Server.UsedBy = append(e.Server.UsedBy, ctxID)
		res.Records = append(res.Records, e.Server)
		for _, cr := range e.Creds {
			res.Records = append(res.Records, cr)
		}
		ctx.Servers = append(ctx.Servers, e.Server.ID)
		ctx.ActiveServers = append(ctx.ActiveServers, e.Server.ID)
	}
	if tree != nil {
		res.Records = append(res.Records, sweep(c, tree.Root, res.Records)...)
	}
	res.Records = append(res.Records, a, ctx, collect.Source(in, Name, version, parse.JSON, tree, refusal != nil))
	return res
}

// extension reads a .mcpb or .dxt manifest: the server it starts, pinned to
// the installed version, and the names of its settings; the ones marked
// sensitive are kept in the OS keychain. A manifest with no server block still
// has settings, so they are read whatever the server block holds.
func extension(in collect.Input, c mcpconf.Ctx, root *parse.Node, recs []model.Record) ([]mcpconf.Entry, []model.Record, []model.Note) {
	if root == nil || root.Kind != parse.Map {
		return nil, recs, nil
	}
	var notes []model.Note
	name := str(root.Get("name"))
	var entries []mcpconf.Entry
	if srv := root.Get("server"); srv != nil {
		if srv.Kind != parse.Map {
			notes = append(notes, collect.ShapeNote(in, "/server", srv.Line, "map"))
		} else {
			cfg := srv.Get("mcp_config")
			if cfg != nil && cfg.Kind != parse.Map {
				notes = append(notes, collect.ShapeNote(in, "/server/mcp_config", cfg.Line, "map"))
				cfg = nil
			}
			if cfg == nil {
				cfg = &parse.Node{Kind: parse.Map, Line: srv.Line, Entries: []parse.Entry{
					{Key: "command", Value: &parse.Node{Kind: parse.String, Value: str(srv.Get("entry_point"))}}}}
			}
			var capNotes []model.Note
			entries, capNotes = mcpconf.ReadOne(c, name, cfg, "/server/mcp_config", srv.Line)
			notes = append(notes, capNotes...)
			ver := str(root.Get("version"))
			for _, e := range entries {
				if e.Server.Transport == model.TransportStdio && name != "" {
					e.Server.Package = model.T("extension:" + name + "@" + ver)
					e.Server.Pin = model.PinNone
					if ver != "" {
						// An installed extension runs the files it was installed with.
						e.Server.Pin = model.PinExact
					}
				}
			}
		}
	}
	if uc := root.Get("user_config"); uc != nil {
		if uc.Kind != parse.Map {
			notes = append(notes, collect.ShapeNote(in, "/user_config", uc.Line, "map"))
		} else {
			for _, k := range uc.Entries {
				if on, _ := k.Value.Get("sensitive").Truth(); on {
					recs = append(recs, mcpconf.Cred(c, model.PlaceKeychainPresumed, "/user_config/"+parse.EscapePointer(k.Key), k.Key, mcpconf.Placeholder{}, k.Line))
				}
			}
		}
	}
	return entries, recs, notes
}

func manifestVersion(root *parse.Node) string {
	if v := str(root.Get("manifest_version")); v != "" {
		return v
	}
	return str(root.Get("dxt_version"))
}

func newerManifest(v string) bool {
	parts := strings.SplitN(strings.TrimSpace(v), ".", 3)
	if len(parts) < 2 {
		return false
	}
	maj, e1 := strconv.Atoi(parts[0])
	minor, e2 := strconv.Atoi(parts[1])
	if e1 != nil || e2 != nil {
		return false
	}
	return maj > knownManifest[0] || (maj == knownManifest[0] && minor > knownManifest[1])
}

func unknown(in collect.Input, m *parse.Node, ptr string, known []string, rule string) []model.Note {
	var ks []model.Text
	for _, k := range m.Keys() {
		found := false
		for _, kk := range known {
			if kk == k {
				found = true
			}
		}
		if !found {
			ks = append(ks, model.T(k))
		}
	}
	if len(ks) == 0 {
		return nil
	}
	return []model.Note{{Rule: rule, Reason: collect.ReasonUnknownKeys, Source: collect.SourceID(in), Path: in.File.Path,
		Line: m.Line, Pointer: model.T(ptr), Keys: ks}}
}

// sweep makes a credential of every placeholder no field claimed.
func sweep(c mcpconf.Ctx, root *parse.Node, recs []model.Record) []model.Record {
	covered := map[string]bool{}
	for _, r := range recs {
		if cr, ok := r.(*model.Credential); ok {
			for _, e := range cr.Evidence {
				covered[e.Pointer.Raw()] = true
			}
		}
	}
	var out []model.Record
	root.Walk(func(ptr string, n *parse.Node) bool {
		for _, cr := range mcpconf.KeyCreds(c, ptr, n) {
			out = append(out, cr)
		}
		if n.Kind == parse.String && !covered[ptr] {
			if p, ok := mcpconf.FindPlaceholder(n.Value); ok {
				key := ptr[strings.LastIndexByte(ptr, '/')+1:]
				out = append(out, mcpconf.Cred(c, model.PlaceConfigLiteral, ptr, key, p, n.Line))
			}
		}
		return true
	})
	return out
}

func str(n *parse.Node) string { s, _ := n.Str(); return s }
