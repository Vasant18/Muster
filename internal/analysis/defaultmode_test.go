package analysis

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

// bash is what a Claude Code user context's Bash does under the given modes,
// and the explanation of its MS-030, if it has one.
func bash(t *testing.T, modes map[string]string) (model.Autonomy, string) {
	t.Helper()
	b := &bld{}
	_, c := plain(b, modes)
	r := b.run()
	var aut model.Autonomy
	for _, x := range r.Capabilities {
		if x.Context == c.ID && x.Class == model.ExecuteCode {
			aut = x.Autonomy
		}
	}
	why := ""
	for _, f := range r.Findings {
		if f.Rule == "MS-030" {
			why = f.Explanation.Raw()
		}
	}
	return aut, why
}

// Claude Code 2.1.284 and later start in auto mode when no mode is set.
func TestAnUnsetClaudeCodeModeIsAuto(t *testing.T) {
	off := map[string]string{"managed.disableAutoMode": "disable"}
	with := func(base map[string]string, k, v string) map[string]string {
		m := map[string]string{k: v}
		for a, b := range base {
			m[a] = b
		}
		return m
	}
	for name, x := range map[string]struct {
		modes map[string]string
		want  model.Autonomy
	}{
		"unset":                        {nil, model.Autonomous},
		"default":                      {map[string]string{"user.permission_mode": "default"}, model.Ask},
		"manual":                       {map[string]string{"user.permission_mode": "manual"}, model.Ask},
		"another case is not the mode": {map[string]string{"user.permission_mode": "Default"}, model.Autonomous},
		"a value nobody knows":         {map[string]string{"user.permission_mode": "careful"}, model.Autonomous},
		"empty":                        {map[string]string{"user.permission_mode": ""}, model.Autonomous},
		"a project's auto is ignored, and the start is auto anyway": {map[string]string{"project.permission_mode": "auto"}, model.Autonomous},
		"the user's default holds against a project's auto": {map[string]string{"user.permission_mode": "default",
			"project.permission_mode": "auto"}, model.Ask},
		"managed settings turn auto off":    {off, model.Ask},
		"and then a set auto starts manual": {with(off, "user.permission_mode", "auto"), model.Ask},
		"and a subagent's auto":             {with(off, "user.subagent_permission_mode", "auto"), model.Ask},
		"but not a bypass":                  {with(off, "user.permission_mode", "bypassPermissions"), model.Autonomous},
		"the user cannot be relied on to":   {map[string]string{"user.disableAutoMode": "disable"}, model.Autonomous},
		"nor a project":                     {map[string]string{"project.disableAutoMode": "disable"}, model.Autonomous},
		"a value that is not disable":       {map[string]string{"managed.disableAutoMode": "false"}, model.Autonomous},
		"nor one that only looks like it":   {map[string]string{"managed.disableAutoMode": "true"}, model.Autonomous},
	} {
		if got, _ := bash(t, x.modes); got != x.want {
			t.Errorf("%s: Bash is %q, want %q", name, got, x.want)
		}
	}
	_, why := bash(t, nil)
	if !strings.Contains(why, "no permission mode Claude Code knows is configured") {
		t.Errorf("MS-030 says %q", why)
	}
}

func TestOnlyClaudeCodeStartsInAuto(t *testing.T) {
	b := &bld{}
	a := b.agent("gemini", model.CodingAgent, "alice", nil)
	c := b.ctx(a, "", "")
	for _, x := range b.run().Capabilities {
		if x.Context == c.ID && x.Class == model.ExecuteCode && x.Autonomy != model.Ask {
			t.Errorf("gemini's shell is %q", x.Autonomy)
		}
	}
}

func TestDriftToAndFromAnUnsetMode(t *testing.T) {
	at := func(v string) *bld {
		b := &bld{}
		m := map[string]string{}
		if v != "unset" {
			m["user.permission_mode"] = v
		}
		plain(b, m)
		return b
	}
	for name, x := range map[string]struct {
		was, now string
		fires    bool
	}{
		"default removed":   {"default", "unset", true},
		"default written":   {"unset", "default", false},
		"auto written":      {"unset", "auto", false},
		"manual as default": {"default", "manual", false},
		"default to manual": {"manual", "default", false},
	} {
		cur := at(x.now)
		cur.prev = at(x.was)
		got := slices.ContainsFunc(cur.run().Findings, func(f model.Finding) bool { return f.Rule == "MS-110" })
		if got != x.fires {
			t.Errorf("%s: MS-110 %v", name, got)
		}
	}
}

// Two readings of the managed setting: auto counts as off only where both do.
func TestTwoReadingsOfDisableAutoModeTakeTheLooser(t *testing.T) {
	for _, pair := range [][2]string{{"disable", "no"}, {"no", "disable"}, {"disable", "true"}, {"true", "disable"}} {
		m := LooserModes(map[string]model.Text{"managed.disableAutoMode": model.T(pair[0])},
			map[string]model.Text{"managed.disableAutoMode": model.T(pair[1])})
		if got := m["managed.disableAutoMode"].Raw(); got == "disable" {
			t.Errorf("%q with %q kept %q", pair[0], pair[1], got)
		}
	}
}

// merged is Claude Code's Bash and Write when two files give the permission
// mode differently, in the order given.
func merged(t *testing.T, first, second string, noAuto bool) (bash, write model.Autonomy) {
	t.Helper()
	m := LooserModes(map[string]model.Text{"user.permission_mode": model.T(first)},
		map[string]model.Text{"user.permission_mode": model.T(second)})
	modes := map[string]string{}
	for k, v := range m {
		modes[k] = v.Raw()
	}
	if noAuto {
		modes["managed.disableAutoMode"] = "disable"
	}
	b := &bld{}
	_, c := plain(b, modes)
	for _, x := range b.run().Capabilities {
		switch {
		case x.Context == c.ID && x.Class == model.ExecuteCode:
			bash = x.Autonomy
		case x.Context == c.ID && x.Class == model.WriteData:
			write = x.Autonomy
		}
	}
	return bash, write
}

// An unknown reading must not hide a looser known one, nor be hidden by a
// stricter one, in either order.
func TestTwoReadingsOfTheModeTakeTheLoosestEffect(t *testing.T) {
	const ask, run = model.Ask, model.Autonomous
	for _, x := range []struct {
		a, b        string
		noAuto      bool
		bash, write model.Autonomy
	}{
		{"careful", "bypassPermissions", true, run, run},
		{"careful", "bypassPermissions", false, run, run},
		{"careful", "acceptEdits", true, ask, run},
		{"careful", "acceptEdits", false, run, run},
		{"careful", "default", true, ask, ask},
		{"careful", "default", false, run, run},
		{"careful", "plan", false, run, run},
		{"careful", "dontAsk", true, ask, ask},
		{"dontAsk", "acceptEdits", true, ask, run},
		{"dontAsk", "default", true, ask, ask},
		{"plan", "default", true, ask, ask},
		{"yolo", "acceptEdits", true, ask, run},
		{"auto_edit", "dontAsk", true, ask, ask},
	} {
		for _, o := range [][2]string{{x.a, x.b}, {x.b, x.a}} {
			bash, write := merged(t, o[0], o[1], x.noAuto)
			if bash != x.bash || write != x.write {
				t.Errorf("%q then %q (auto off %v): Bash %q Write %q, want %q %q", o[0], o[1], x.noAuto, bash, write, x.bash, x.write)
			}
		}
	}
}

// Only Claude Code's own spellings count; a loose one is read in any case.
func TestOnlyClaudeCodesSpellingsAreModes(t *testing.T) {
	for value, want := range map[string]struct{ bash, write model.Autonomy }{
		"default": {model.Ask, model.Ask}, "manual": {model.Ask, model.Ask}, "acceptEdits": {model.Ask, model.Autonomous},
		"Default": {model.Ask, model.Ask}, "Manual": {model.Ask, model.Ask}, "acceptedits": {model.Ask, model.Ask},
		"Plan": {model.Ask, model.Ask}, "dontask": {model.Ask, model.Ask}, "auto_edit": {model.Ask, model.Ask},
		"yolo": {model.Ask, model.Ask}, "BYPASSPERMISSIONS": {model.Autonomous, model.Autonomous},
	} {
		// With auto off, a value that is not a mode asks, as Manual does.
		bash, write := merged(t, value, value, true)
		if bash != want.bash || write != want.write {
			t.Errorf("%q with auto off: Bash %q Write %q", value, bash, write)
		}
	}
	for _, value := range []string{"Default", "Manual", "acceptedits", "Plan", "dontask", "auto_edit", "yolo", "AUTO"} {
		if bash, _ := merged(t, value, value, false); bash != model.Autonomous {
			t.Errorf("%q: Bash %q, want the auto fallback", value, bash)
		}
	}
}

// A setting with its own order keeps its loosest known value over an unknown
// one, and an unknown one over the rest.
func TestAnUnknownValueHidesNoLooserSetting(t *testing.T) {
	for _, x := range []struct{ name, a, b, want string }{
		{model.ModeApproval, "careful", "never", "never"},
		{model.ModeApproval, "careful", "untrusted", "careful"},
		{model.ModeSandbox, "careful", "danger-full-access", "danger-full-access"},
		{model.ModeSandbox, "careful", "read-only", "careful"},
		{model.ModeSandboxAutoAllow, "careful", "true", "true"},
		{model.ModeSandboxAutoAllow, "careful", "false", "careful"},
		{model.ModeDisableAuto, "careful", "disable", "careful"},
	} {
		for _, o := range [][2]string{{x.a, x.b}, {x.b, x.a}} {
			k := "user." + x.name
			m := LooserModes(map[string]model.Text{k: model.T(o[0])}, map[string]model.Text{k: model.T(o[1])})
			if got := m[k].Raw(); got != x.want {
				t.Errorf("%s: %q then %q kept %q", x.name, o[0], o[1], got)
			}
		}
	}
}

// A project file's loosening mode is reported whichever reading the merge
// shows first.
func TestAProjectModeIsReportedFromEveryReading(t *testing.T) {
	for _, pair := range [][2]string{{"auto", "acceptEdits"}, {"dontAsk", "acceptEdits"}, {"bypassPermissions", "acceptEdits"}} {
		for _, o := range [][2]string{pair, {pair[1], pair[0]}} {
			b := &bld{}
			a, _ := plain(b, nil)
			c := project(b, a)
			k := "project.permission_mode@" + string(c.ID)
			for key, v := range LooserModes(map[string]model.Text{k: model.T(o[0])}, map[string]model.Text{k: model.T(o[1])}) {
				a.Modes[key] = v
			}
			if !slices.ContainsFunc(b.run().Findings, func(f model.Finding) bool { return f.Rule == "MS-033" && f.Severity == model.High }) {
				t.Errorf("%q then %q: no high MS-033", o[0], o[1])
			}
		}
	}
}

// Records that already hold several readings keep them all when merged again.
func TestReadingsOfMergedRecordsAreAllKept(t *testing.T) {
	const k = "user.permission_mode"
	two := func(a, b string) map[string]model.Text {
		return LooserModes(map[string]model.Text{k: model.T(a)}, map[string]model.Text{k: model.T(b)})
	}
	for name, m := range map[string]map[string]model.Text{
		"equal first readings": LooserModes(two("bypassPermissions", "acceptEdits"), two("default", "bypassPermissions")),
		"the other order":      LooserModes(two("default", "bypassPermissions"), two("bypassPermissions", "acceptEdits")),
		"a third value":        LooserModes(two("bypassPermissions", "acceptEdits"), map[string]model.Text{k: model.T("default")}),
		"added to a single":    LooserModes(map[string]model.Text{k: model.T("default")}, two("bypassPermissions", "acceptEdits")),
	} {
		want := "acceptEdits\nbypassPermissions\ndefault"
		if got := m["user.permission_mode_readings"].Raw(); got != want {
			t.Errorf("%s: readings %q", name, got)
		}
	}
}
