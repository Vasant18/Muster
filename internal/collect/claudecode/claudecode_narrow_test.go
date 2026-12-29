package claudecode_test

import (
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func TestSettingsThatKeepReadingInTheProject(t *testing.T) {
	const docs = `{"permissions":{"defaultMode":"default","allow":["Read(./docs/**)"],"deny":["Read","Bash"]}}`
	for name, tc := range map[string]struct {
		files []file
		want  model.LegState
	}{
		"docs only":          {[]file{projectSettings(docs)}, model.LegNo},
		"refusing mode":      {[]file{projectSettings(`{"permissions":{"defaultMode":"dontAsk","allow":["Read(./docs/**)"],"deny":["Bash"]}}`)}, model.LegNo},
		"user allows home":   {[]file{userSettings(`{"permissions":{"allow":["Read(~/**)"]}}`), projectSettings(docs)}, model.LegYes},
		"user adds a folder": {[]file{userSettings(`{"permissions":{"additionalDirectories":["/srv/data"]}}`), projectSettings(docs)}, model.LegYes},
		"a hook":             {[]file{userSettings(hookDoc), projectSettings(docs)}, model.LegYes},
		"a broken file":      {[]file{userSettings(`{`), projectSettings(docs)}, model.LegYes},
	} {
		a := analyse(t, tc.files...)
		if got := a.context(t, projKey).Legs.P.State; got != tc.want {
			t.Errorf("%s: private data leg %q, want %q", name, got, tc.want)
		}
	}
}

func TestDisableAutoModeIsReadFromPermissions(t *testing.T) {
	if got := analyse(t, userSettings(`{}`)).autonomy(t, "", model.ExecuteCode); got != model.Autonomous {
		t.Errorf("with no mode set Claude Code starts in auto: %s", got)
	}
	for _, doc := range []string{`{"permissions":{"disableAutoMode":"disable"}}`, `{"disableAutoMode":"disable"}`} {
		a := analyse(t, managedSettings(doc), userSettings(`{}`))
		if got := a.autonomy(t, "", model.ExecuteCode); got != model.Ask {
			t.Errorf("%s: %s", doc, got)
		}
		if len(a.findings("MS-901")) != 0 {
			t.Errorf("%s: the key is reported as unknown", doc)
		}
	}
	a := analyse(t, managedSettings(`{"permissions":{"disableAutoMode":{}}}`), userSettings(`{}`))
	if a.autonomy(t, "", model.ExecuteCode) != model.Autonomous || len(a.findings("MS-901")) == 0 {
		t.Error("a value of the wrong kind turns nothing off, and is said")
	}
}
