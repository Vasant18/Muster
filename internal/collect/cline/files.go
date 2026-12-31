package cline

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// settings reads global-settings.json: the names that look like approval
// switches, never their values.
func (r *reader) settings() {
	root := r.Parse(parse.JSON5)
	if root == nil {
		return
	}
	r.Unknown(root, "", []string{"telemetryOptOut", "autoUpdateEnabled"}, "")
	var names []string
	var walk func(n *parse.Node)
	walk = func(n *parse.Node) {
		for _, e := range n.Entries {
			k := strings.ToLower(e.Key)
			if (strings.Contains(k, "approv") || strings.Contains(k, "yolo")) && !holdsPlaceholder(e.Key) {
				names = append(names, oneLine(e.Key))
			}
			walk(e.Value)
		}
		for _, it := range n.Items {
			walk(it)
		}
	}
	walk(root)
	if len(names) == 0 {
		return
	}
	slices.Sort(names)
	names = slices.Compact(names)
	if len(names) > maxApprovalKeys {
		r.note("MS-900", collect.ReasonLimits, fmt.Sprintf("%d approval settings were not recorded", len(names)-maxApprovalKeys))
		names = names[:maxApprovalKeys]
	}
	r.Mode(r.FileContext(), r.Scope(), model.ModeApprovalKeys, strings.Join(names, "\n"))
}

// hook records a file of a hooks folder. Cline runs the one named after an
// event, so the name is all that is taken from it.
func (r *reader) hook() {
	path := r.In.File.Path.Raw()
	event := path[strings.LastIndexAny(path, `/\`)+1:]
	if i := len(event) - len(".ps1"); i > 0 && strings.EqualFold(event[i:], ".ps1") {
		event = event[:i]
	}
	if !eventName(event) {
		event = ""
		r.note("MS-901", collect.ReasonShape, "a file in a hooks folder is not named after an event")
	}
	r.Hook(r.FileContext(), r.Scope(), event, "", model.HandlerCommand, path, 0, "", false)
	r.script("hook file")
}

func eventName(s string) bool {
	if s == "" || len(s) > mcpconf.MaxString || s[0] < 'A' || s[0] > 'Z' {
		return false
	}
	lower := false
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z':
			lower = true
		case c < 'A' || c > 'Z':
			return false
		}
	}
	return lower
}

// plugin records a plugin file as a hook: it is code that runs inside Cline.
func (r *reader) plugin() {
	r.Hook(r.FileContext(), r.Scope(), "plugin", "", model.HandlerCommand, r.In.File.Path.Raw(), 0, "", false)
	r.script("plugin file")
}

// script scans a file of code: it is never parsed or run.
func (r *reader) script(what string) {
	for _, n := range instructions.Scan(r.In, r.In.Text) {
		r.Note(n)
	}
	if p, ok := mcpconf.FindPlaceholder(string(r.In.Text)); ok {
		r.Add(mcpconf.Cred(r.Ctx, model.PlaceConfigLiteral, "", what, p, 0))
	}
	r.Format = ""
}
