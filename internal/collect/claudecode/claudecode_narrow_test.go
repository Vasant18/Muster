package claudecode_test

import (
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func TestSettingsThatKeepReadingInTheProject(t *testing.T) {
	const docs = `{"permissions":{"allow":["Read(./docs/**)"],"deny":["Read","Bash"]}}`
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
