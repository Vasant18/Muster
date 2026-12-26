package scrub

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

// Secrets no token shape knows: only the name beside them marks them.
func TestNamedSecretsAreFound(t *testing.T) {
	pw := "Zq7" + tokens.Fill(20, tokens.Alpha, 9)
	escaped := pw + "&" + pw
	for name, c := range map[string]struct{ format, src, secret string }{
		"plist value":        {"plist", "<plist><dict><key>DB_PASSWORD</key><string>" + pw + "</string></dict></plist>", pw},
		"plist on lines":     {"plist", "<dict>\n<key>API_KEY</key>\n<string>" + pw + "</string>\n</dict>", pw},
		"plist argument":     {"plist", "<dict><key>ProgramArguments</key><array><string>x</string><string>--api-key</string><string>" + pw + "</string></array></dict>", pw},
		"plist joined":       {"plist", "<array><string>--api-key=" + pw + "</string></array>", pw},
		"plist entity":       {"plist", "<dict><key>API_KEY</key><string>" + pw + "&amp;" + pw + "</string></dict>", pw},
		"unit environment":   {"systemd", "[Service]\nEnvironment=DB_PASSWORD=" + pw + "\n", pw},
		"unit quoted value":  {"systemd", "[Service]\nEnvironment=A=1 DB_PASSWORD=\"" + pw + " two\"\n", pw},
		"unit argument":      {"systemd", "[Service]\nExecStart=/usr/bin/x --password " + pw + "\n", pw},
		"unit continued":     {"systemd", "[Service]\nExecStart=/usr/bin/x --password \\\n  " + pw + "\n", pw},
		"unit shell":         {"systemd", "[Service]\nExecStart=/bin/sh -c \"x --token " + pw + "\"\n", pw},
		"unit credential":    {"systemd", "[Service]\nSetCredential=db:" + pw + "\n", pw},
		"json argument":      {"json", `{"a":{"args":["--api-key","` + pw + `"]}}`, pw},
		"json command":       {"json", `{"command":"x --api-key ` + pw + ` --verbose"}`, pw},
		"json shell in list": {"json", `{"command":"sh","args":["-c","x --token ` + pw + `"]}`, pw},
		"yaml command":       {"yaml", "services:\n  a:\n    command: x --auth-token " + pw + "\n", pw},
		"yaml list":          {"yaml", "services:\n  a:\n    command:\n      - x\n      - --client-secret\n      - " + pw + "\n", pw},
		"entity twice":       {"plist", "<dict><key>TOKEN</key><string>" + pw + "&amp;" + pw + "</string></dict>", escaped},
	} {
		out := File(engine(t), []byte(c.src), c.format, key(t), parse.ConfigLimits(nil))
		if out.Drop != "" || bytes.Contains(out.Text, []byte(c.secret)) || bytes.Contains(out.Text, []byte(pw)) {
			t.Errorf("%s: survived or dropped %q: %q", name, out.Drop, out.Text)
		}
	}
}

// Only the parsed value shows a token written in base64.
func TestEncodedTokenInUnitIsFound(t *testing.T) {
	wrapped := base64.StdEncoding.EncodeToString([]byte("x " + "ghp_" + strings.Repeat("X", 36)))
	for _, line := range []string{"Environment=" + wrapped, "PassEnvironment=" + wrapped} {
		out := File(engine(t), []byte("[Service]\n"+line+"\n"), "systemd", key(t), parse.ConfigLimits(nil))
		if bytes.Contains(out.Text, []byte(wrapped)) {
			t.Errorf("survived: %q", out.Text)
		}
	}
}

func TestOrdinaryWordsAreLeftAlone(t *testing.T) {
	for name, c := range map[string]struct{ format, src string }{
		"reference":      {"json", `{"args":["--api-key","${API_KEY}"]}`},
		"next flag":      {"json", `{"args":["--password","--stdin-flag"]}`},
		"plain flag":     {"json", `{"args":["--output","results"]}`},
		"prose":          {"front-matter", "---\ndescription: Pass the --token option before running\n---\nbody\n"},
		"unit reference": {"systemd", "[Service]\nExecStart=/usr/bin/x --password ${PW_FROM_FILE}\n"},
		"unit settings":  {"systemd", "[Unit]\nDescription=Rotate the --token nightly\n[Service]\nLoadCredential=db:/etc/x/db\n"},
		"joined flag":    {"json", `{"args":["--token=${TOKEN}","results"]}`},
		"flag with path": {"json", `{"args":["--config=/etc/x/auth-token","results"]}`},
		"number":         {"json", `{"args":["--token",1234567890123456]}`},
		"plist label":    {"plist", "<dict><key>Label</key><string>com.example.agent</string></dict>"},
	} {
		out := File(engine(t), []byte(c.src), c.format, key(t), parse.ConfigLimits(nil))
		if out.Drop != "" || string(out.Text) != c.src {
			t.Errorf("%s: changed: %q %s", name, out.Text, out.Drop)
		}
	}
}

func TestStructuralReadsUnitsAndPlists(t *testing.T) {
	for format, src := range map[string]string{
		"plist":   "<dict><key>Label</key><string>a</string></dict>",
		"systemd": "[Service]\nExecStart=/bin/true\n",
	} {
		if out := File(engine(t), []byte(src), format, key(t), parse.ConfigLimits(nil)); !out.Parsed {
			t.Errorf("%s: not parsed", format)
		}
	}
}

// Nothing but the plist reader can see a name in a plist, so one it cannot
// read is not kept.
func TestUnreadablePlistIsDropped(t *testing.T) {
	src := "<dict><key>DB_PASSWORD</key><string>" + tokens.Fill(20, tokens.Alpha, 9) + "</string>"
	out := File(engine(t), []byte(src), "plist", key(t), parse.ConfigLimits(nil))
	if out.Drop != DropUnparsed || out.Text != nil {
		t.Fatalf("drop %q text %q", out.Drop, out.Text)
	}
}
