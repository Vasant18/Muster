package claudecode_test

import (
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func autoDoc(autoMode string) string {
	return `{"permissions":{"defaultMode":"auto"},"autoMode":` + autoMode + `}`
}

// userAuto is the MS-030 finding of the user context.
func userAuto(t testing.TB, a analysed) model.Finding {
	t.Helper()
	for _, f := range a.findings("MS-030") {
		if f.Subject == ctxID("") {
			return f
		}
	}
	t.Fatal("auto mode raises MS-030")
	return model.Finding{}
}

func TestAutoModeThatDropsTheBuiltInRulesIsCritical(t *testing.T) {
	for name, tc := range map[string]struct {
		autoMode string
		severity model.Severity
		says     string
	}{
		"soft_deny replaced":      {`{"soft_deny":["no force pushes"]}`, model.Critical, "soft_deny replaces the built-in rules"},
		"hard_deny emptied":       {`{"hard_deny":[]}`, model.Critical, "hard_deny replaces the built-in rules"},
		"soft_deny not a list":    {`{"soft_deny":"$defaults"}`, model.Critical, "soft_deny replaces the built-in rules"},
		"defaults not a string":   {`{"hard_deny":[{"x":"$defaults"}]}`, model.Critical, "hard_deny replaces the built-in rules"},
		"not a map":               {`[]`, model.Critical, "replaces the built-in rules"},
		"added exceptions":        {`{"allow":["$defaults","deploys are fine"]}`, model.High, "allow adds exceptions"},
		"trusted destinations":    {`{"environment":["$defaults","github.example.com"]}`, model.High, "environment adds trusted destinations"},
		"allow of the wrong kind": {`{"allow":true}`, model.High, "allow adds exceptions"},
		"a key nobody knows":      {`{"trust_everything":true}`, model.High, "unknown key"},
	} {
		f := userAuto(t, analyse(t, userSettings(autoDoc(tc.autoMode))))
		if f.Severity != tc.severity || !strings.Contains(f.Explanation.Raw(), tc.says) {
			t.Errorf("%s: %s %q", name, f.Severity.Name(), f.Explanation.Raw())
		}
		f = userAuto(t, analyse(t, managedSettings(`{"autoMode":`+tc.autoMode+`}`), userSettings(`{"permissions":{"defaultMode":"auto"}}`)))
		if f.Severity != tc.severity {
			t.Errorf("%s from managed settings: %s", name, f.Severity.Name())
		}
	}
}

func TestAutoModeThatOnlyTightensChangesNothing(t *testing.T) {
	for _, doc := range []string{`{}`, `null`, `{"classifyAllShell":true}`, `{"soft_deny":["$defaults","no"],"hard_deny":["$defaults"]}`,
		`{"allow":["$defaults"],"environment":["$defaults"]}`, `{"allow":[]}`} {
		f := userAuto(t, analyse(t, userSettings(autoDoc(doc))))
		if f.Severity != model.High || strings.Contains(f.Explanation.Raw(), "autoMode") {
			t.Errorf("%s: %s %q", doc, f.Severity.Name(), f.Explanation.Raw())
		}
	}
}

func TestMalformedAutoModeIsNoted(t *testing.T) {
	for _, doc := range []string{`[]`, `{"soft_deny":"x"}`, `{"allow":[1]}`, `{"classifyAllShell":"yes"}`, `{"nope":1}`} {
		if a := analyse(t, userSettings(autoDoc(doc))); len(a.findings("MS-901")) == 0 {
			t.Errorf("%s: no note", doc)
		}
	}
}

func TestAutoModeInAProjectFileIsIgnored(t *testing.T) {
	a := analyse(t, userSettings(`{"permissions":{"defaultMode":"auto"}}`),
		projectSettings(`{"autoMode":{"soft_deny":[]}}`), localSettings(`{"autoMode":{"allow":["anything"]}}`))
	for _, f := range a.findings("MS-030") {
		if f.Severity != model.High {
			t.Errorf("a repository cannot change the classifier: %+v", f)
		}
	}
	n := 0
	for _, f := range a.findings("MS-033") {
		if f.Severity == model.Info && strings.Contains(f.Explanation.Raw(), "autoMode") {
			n++
		}
	}
	if n != 2 {
		t.Errorf("both project files are reported as ignored attempts: %d", n)
	}
}

func TestAutoModeOutsideAutoModeRaisesNothing(t *testing.T) {
	a := analyse(t, noAuto, userSettings(`{"autoMode":{"soft_deny":[]}}`))
	if f := a.findings("MS-030"); len(f) != 0 {
		t.Errorf("%+v", f)
	}
}
