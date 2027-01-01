package cline

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// rooSection is the part of an editor's settings Roo Code writes.
const rooSection = "roo-cline"

type setting struct {
	n    *parse.Node
	ptr  string
	name string
}

// rooSettings gives every value of each roo-cline setting, written dotted or nested.
func rooSettings(root *parse.Node) map[string][]setting {
	out := map[string][]setting{}
	if root == nil || root.Kind != parse.Map {
		return out
	}
	for _, e := range root.Entries {
		if key, ok := strings.CutPrefix(e.Key, rooSection+"."); ok {
			out[key] = append(out[key], setting{e.Value, "/" + parse.EscapePointer(e.Key), e.Key})
		}
		if e.Key == rooSection && e.Value.Kind == parse.Map {
			for _, m := range e.Value.Entries {
				out[m.Key] = append(out[m.Key], setting{m.Value, "/" + rooSection + "/" + parse.EscapePointer(m.Key), rooSection + "." + m.Key})
			}
		}
	}
	return out
}

// AddRooSettings adds to an editor's result what its settings file says about
// Roo Code. A file without such settings adds nothing.
func AddRooSettings(res *collect.Result, in collect.Input, root *parse.Node) {
	set := rooSettings(root)
	if len(set) == 0 {
		return
	}
	s := scaffold.NewFor(in, in.File.User.Raw(), rooTool, rooName, model.CodingAgent, "user")
	r := &reader{Sink: s, roo: true}
	c := r.approvalState()
	r.commandRules(c, set)
	r.importPath(c, set["autoImportSettingsPath"])
	for _, v := range set["customStoragePath"] {
		if v.n.Kind != parse.Null && !(v.n.Kind == parse.String && strings.TrimSpace(v.n.Value) == "") {
			r.note("MS-900", collect.ReasonElsewhere, "roo-cline.customStoragePath: Roo Code keeps its files in another folder, which is not read")
			break
		}
	}
	own := r.Result()
	// The editor's collector has the file's Source record.
	res.Records = append(res.Records, slices.DeleteFunc(own.Records, isSource)...)
	res.Notes = append(res.Notes, own.Notes...)
	if sc := r.Scope(); sc == model.ScopeProject || sc == model.ScopeLocal {
		res.Unproven = append(res.Unproven, r.Agent.ID)
	}
}

type commandRule struct {
	text, ptr string
	line      int
}

// commands reads a list of command prefixes. What cannot be read as one counts
// as every command in an allow list.
func (r *reader) commands(vs []setting, allow bool) []commandRule {
	var out []commandRule
	for _, v := range vs {
		every, bad := false, false
		switch v.n.Kind {
		case parse.Null:
		case parse.List:
			for i, it := range v.n.Items {
				s, ok := it.Str()
				switch {
				case !ok || len(s) > mcpconf.MaxString:
					every, bad = true, true
				case strings.TrimSpace(s) != "":
					out = append(out, commandRule{"Exec(" + s + ")", v.ptr + "/" + scaffold.Itoa(i), it.Line})
				}
			}
		default:
			every, bad = true, true
		}
		if bad {
			msg := v.name + " holds a value that cannot be read as a command prefix"
			if allow {
				msg += ": every command is taken as allowed"
			}
			r.note("MS-901", collect.ReasonShape, msg)
		}
		if every && allow {
			out = append(out, commandRule{"Exec(*)", v.ptr, v.n.Line})
		}
	}
	return out
}

func (r *reader) commandRules(c *model.Context, set map[string][]setting) {
	allow := r.commands(set["allowedCommands"], true)
	deny := r.commands(set["deniedCommands"], false)
	read, unread, unreadAllow := 0, 0, false
	for _, l := range []struct {
		d     model.Decision
		rules []commandRule
	}{{model.DecisionAllow, allow}, {model.DecisionDeny, deny}} {
		for _, x := range l.rules {
			if read >= maxRules {
				unread++
				unreadAllow = unreadAllow || l.d == model.DecisionAllow
				continue
			}
			read++
			r.Permission(c, l.d, x.text, "Exec", x.line, x.ptr)
		}
	}
	if unread > 0 {
		r.note("MS-900", collect.ReasonLimits, fmt.Sprintf("%d permission rules were not read", unread))
	}
	if unreadAllow {
		r.Permission(c, model.DecisionAllow, "Exec(*)", "Exec", 0, "")
	}
}

// importPath records the settings file Roo Code loads at start. It is a path
// the platform chose, so it is named and never opened.
func (r *reader) importPath(c *model.Context, vs []setting) {
	for _, v := range vs {
		s, ok := v.n.Str()
		if v.n.Kind == parse.Null || ok && strings.TrimSpace(s) == "" {
			continue
		}
		if !ok {
			r.Shape(v.n, v.ptr, "string")
		} else if !holdsPlaceholder(s) {
			r.Mode(c, r.Scope(), model.ModeAutoImportSettings, oneLine(s))
		}
		r.Add(mcpconf.Cred(r.Ctx, model.PlaceReference, v.ptr, rooSection+".autoImportSettingsPath", mcpconf.Placeholder{}, v.n.Line))
		r.note("MS-900", collect.ReasonElsewhere, "roo-cline.autoImportSettingsPath: Roo Code imports settings from a file that is not read")
		return
	}
}
