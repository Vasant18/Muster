package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

func TestImportRedactsServiceFiles(t *testing.T) {
	pw := "Zq7" + tokens.Fill(20, tokens.Alpha, 11)
	entry := "<dict><key>DB_PASSWORD</key><string>" + pw + "</string>"
	for name, c := range map[string]struct {
		path, kind, content string
		secret              bool // MS-903 is raised
	}{
		"plist":        {"~bob/Library/LaunchAgents/a.plist", "services/launchd", entry + "</dict>", true},
		"broken plist": {"~bob/Library/LaunchAgents/a.plist", "services/launchd", entry, false},
		"unit":         {"/etc/systemd/system/a.service", "services/systemd", "[Service]\nEnvironment=DB_PASSWORD=" + pw + "\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			ta := newTestApp(t)
			if code := ta.do("tenant", "init", "acme", "--name", "Acme Example"); code != exitOK {
				t.Fatalf("init %d %s", code, ta.err.String())
			}
			if code := ta.do("import", scriptBundleOf(t, ta, c.path, c.kind, c.content)); code != exitOK {
				t.Fatalf("import %d %s", code, ta.err.String())
			}
			if got := strings.Contains(ta.err.String(), "MS-903"); got != c.secret {
				t.Errorf("MS-903 %v: %s", got, ta.err.String())
			}
			stored, _ := filepath.Glob(filepath.Join(ta.env["MUSTER_HOME"], "tenants", "acme", "bundles", "hst_*", "*.muster.tgz"))
			if len(stored) != 1 {
				t.Fatalf("stored %v", stored)
			}
			b, checked, err := bundle.ReadFile(stored[0], bundle.DefaultLimits())
			if err != nil || !checked {
				t.Fatal(err, checked)
			}
			if bytes.Contains(b.Files[0], []byte(pw)) {
				t.Errorf("the stored copy holds the secret: %q", b.Files[0])
			}
			if !c.secret && len(b.Manifest.Skipped) != 1 {
				t.Errorf("skipped %v", b.Manifest.Skipped)
			}
		})
	}
}

func TestImportPicksFormatByExtension(t *testing.T) {
	for name, want := range map[string]string{"a.plist": "plist", "a.service": "systemd"} {
		if got := formatOf(nil, "unknown/kind", name); got != want {
			t.Errorf("%s: %s", name, got)
		}
	}
}
