package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/bundle"
)

// collectors is the binary and every script.
func collectors(t testing.TB) []twin {
	return append([]twin{{"muster", []string{musterBinary(t), "collect"}}}, bundleTwins(t)...)
}

func bare(t testing.TB) *world {
	t.Helper()
	root := t.TempDir()
	w := &world{root: root, home: filepath.Join(root, "alice"), key: filepath.Join(root, "collect.key")}
	put(t, w.key, strings.Repeat("k", 32))
	return w
}

// state is a .claude.json that names the folders as projects.
func state(folders ...string) string {
	var names []string
	for _, f := range folders {
		names = append(names, `"`+filepath.ToSlash(f)+`": {}`)
	}
	return `{"projects": {` + strings.Join(names, ", ") + "}}\n"
}

// read lists each collected file as "user content".
func read(b *bundle.Bundle) []string {
	var out []string
	for i, f := range b.Manifest.Files {
		out = append(out, f.User.Raw()+" "+strings.TrimSpace(string(b.Files[i])))
	}
	return out
}

// giveAway makes another account the owner: uid on Unix, which takes root, and
// SYSTEM on Windows, which takes an elevated shell.
func giveAway(t testing.TB, uid int, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if runtime.GOOS == "windows" {
			setOwner(t, p, "S-1-5-18")
		} else if err := os.Chown(p, uid, uid); err != nil {
			t.Fatal(err)
		}
	}
}

func setOwner(t testing.TB, path, sid string) {
	t.Helper()
	out, err := exec.Command("icacls", path, "/setowner", "*"+sid).CombinedOutput()
	switch {
	case err == nil:
	case os.Getenv("GITHUB_ACTIONS") != "":
		t.Fatalf("icacls %s: %v\n%s", path, err, out)
	default:
		t.Skipf("needs an elevated shell: %s", out)
	}
}

// Run as root or elevated, a collector reads a file in a home, or in a project
// the home names, only where the home's own user owns it.
func TestScriptBundleRefusesAnotherOwnersFile(t *testing.T) {
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		t.Skip("needs root to give a file another owner")
	}
	w := bare(t)
	project := filepath.Join(w.root, "work")
	claude := filepath.Join(w.home, ".claude.json")
	mine := filepath.Join(w.home, ".claude", "CLAUDE.md")
	theirs := filepath.Join(w.home, ".claude", "settings.json")
	auth := filepath.Join(w.home, ".codex", "auth.json")
	ours := filepath.Join(project, "AGENTS.md")
	planted := filepath.Join(project, "CLAUDE.md")
	put(t, claude, state(project))
	put(t, mine, "Mine.\n")
	put(t, theirs, "{\"theirs\": true}\n")
	put(t, auth, `{"OPENAI_API_KEY": null}`+"\n")
	put(t, ours, "Ours.\n")
	put(t, planted, "Planted.\n")
	if runtime.GOOS != "windows" {
		giveAway(t, 1000, w.home, claude, mine, ours)
	}
	giveAway(t, 1001, theirs, auth, planted)

	var want *bundle.Bundle
	for _, tw := range collectors(t) {
		t.Run(tw.name, func(t *testing.T) {
			b, _, _ := w.collect(t, tw, "--home", w.home)
			n, got := b.Notes.Raw(), strings.Join(read(b), "\n")
			for _, keep := range []string{"alice Mine.", "alice Ours."} {
				if !strings.Contains(got, keep) {
					t.Errorf("not collected: %s\n%s\n%s", keep, got, n)
				}
			}
			for _, refused := range []string{"~alice/.claude/settings.json", filepath.ToSlash(planted)} {
				if !strings.Contains(n, "skipped "+refused+": foreign-owner\n") {
					t.Errorf("%s was not refused\n%s", refused, n)
				}
			}
			if strings.Contains(got, `"theirs"`) || strings.Contains(got, "Planted.") {
				t.Errorf("another owner's file was collected\n%s", got)
			}
			for _, c := range b.Manifest.CredentialFiles {
				if len(c.JSONKeys) != 0 {
					t.Errorf("%s was opened", c.Path.Raw())
				}
			}
			if want == nil {
				want = b
			} else {
				sameBundle(t, tw.name, b, want)
			}
		})
	}
}

// One user's state file must not bring another user's folder into the bundle.
func TestScriptBundleRefusesAProjectInAnotherHome(t *testing.T) {
	w := bare(t)
	alice, bob := w.home, filepath.Join(w.root, "bob")
	work, shared := filepath.Join(alice, "work"), filepath.Join(w.root, "shared")
	secret := filepath.Join(bob, "secret")
	put(t, filepath.Join(work, "CLAUDE.md"), "Alice works here.\n")
	put(t, filepath.Join(shared, "CLAUDE.md"), "Nobody's home.\n")
	put(t, filepath.Join(secret, "CLAUDE.md"), "Bob's own.\n")
	put(t, filepath.Join(bob, "AGENTS.md"), "At the top of Bob's home.\n")
	put(t, filepath.Join(bob, "private", "inner", "CLAUDE.md"), "Behind a link.\n")

	// Ways in: by name, the home itself, through a link, and by another case.
	refused := []string{secret, bob}
	link := filepath.Join(alice, "link")
	if err := os.Symlink(filepath.Join(bob, "private"), link); err == nil {
		refused = append(refused, filepath.Join(link, "inner"))
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	// A link that leads to no one's home is followed.
	common, shortcut := filepath.Join(w.root, "common"), filepath.Join(alice, "shortcut")
	put(t, filepath.Join(common, "inner", "CLAUDE.md"), "By a shortcut.\n")
	named := []string{work, shared, filepath.Join(shortcut, "inner")}
	keeps := []string{"alice Alice works here.", "alice Nobody's home.", "bob Bob's own.", "alice By a shortcut."}
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", shortcut, common).CombinedOutput(); err != nil {
			t.Fatalf("mklink: %v\n%s", err, out)
		}
	} else if err := os.Symlink(common, shortcut); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		junction := filepath.Join(alice, "junction")
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, filepath.Join(bob, "private")).CombinedOutput(); err != nil {
			t.Fatalf("mklink: %v\n%s", err, out)
		}
		refused = append(refused, filepath.Join(junction, "inner"))
		refused = append(refused, filepath.ToSlash(w.root)+"/bob/private::$INDEX_ALLOCATION")
		// Windows drops a trailing dot from a name.
		refused = append(refused, filepath.ToSlash(w.root)+"/bob./private")
		put(t, filepath.Join(bob, "private", "AGENTS.md"), "By a trailing dot.\n")
	}
	if other := filepath.Join(w.root, "BOB", "private"); exists(other) {
		refused = append(refused, other)
		put(t, filepath.Join(bob, "private", "CLAUDE.md"), "By another case.\n")
	}
	put(t, filepath.Join(alice, ".claude.json"), state(append(named, refused...)...))
	put(t, filepath.Join(bob, ".claude.json"), state(secret))

	var want *bundle.Bundle
	for _, tw := range collectors(t) {
		t.Run(tw.name, func(t *testing.T) {
			b, _, _ := w.collect(t, tw, "--home", alice, "--home", bob)
			n, got := b.Notes.Raw(), read(b)
			for _, keep := range keeps {
				if !slices.Contains(got, keep) {
					t.Errorf("not collected: %s\n%q\n%s", keep, got, n)
				}
			}
			for _, leaked := range []string{"Bob's own.", "At the top of Bob's home.", "Behind a link.", "By another case.", "By a trailing dot."} {
				if slices.Contains(got, "alice "+leaked) {
					t.Errorf("alice's state read %q", leaked)
				}
			}
			for _, p := range refused {
				if !strings.Contains(n, "skipped "+filepath.ToSlash(p)+": other-home\n") {
					t.Errorf("%s was not refused\n%s", p, n)
				}
			}
			if want == nil {
				want = b
			} else {
				sameBundle(t, tw.name, b, want)
			}
		})
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// A home that is not being collected is another user's all the same. The test
// makes one, so it runs only on a machine that is thrown away afterwards.
func TestScriptBundleRefusesAProjectInAHomeNotCollected(t *testing.T) {
	if os.Getenv("MUSTER_THROWAWAY_HOST") == "" {
		t.Skip("makes a user folder: only with MUSTER_THROWAWAY_HOST set")
	}
	base := "/home"
	switch runtime.GOOS {
	case "darwin":
		base = "/Users"
	case "windows":
		base = `C:\Users`
	}
	other, err := os.MkdirTemp(base, "muster-other-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(other) })
	w := bare(t)
	put(t, filepath.Join(other, "code", "CLAUDE.md"), "Not for this bundle.\n")
	put(t, filepath.Join(w.home, ".claude.json"), state(filepath.Join(other, "code")))
	for _, tw := range collectors(t) {
		t.Run(tw.name, func(t *testing.T) {
			b, _, _ := w.collect(t, tw, "--home", w.home)
			n := b.Notes.Raw()
			if got := strings.Join(read(b), "\n"); strings.Contains(got, "Not for this bundle") ||
				!strings.Contains(n, "skipped "+filepath.ToSlash(filepath.Join(other, "code"))+": other-home\n") {
				t.Errorf("%s\n%s", got, n)
			}
		})
	}
}

// A real profile folder is owned by SYSTEM; Windows says whose it is in the
// profile list. The test writes there, so it runs only on a CI runner.
func TestScriptBundleTakesTheOwnerFromTheProfileList(t *testing.T) {
	if runtime.GOOS != "windows" || os.Getenv("GITHUB_ACTIONS") == "" {
		t.Skip("writes to the profile list: only on a throwaway Windows runner")
	}
	const guests = "S-1-5-32-546"
	w := bare(t)
	theirs := filepath.Join(w.home, ".claude", "CLAUDE.md")
	other := filepath.Join(w.home, ".codex", "AGENTS.md")
	put(t, theirs, "The profile's user wrote this.\n")
	put(t, other, "Someone else wrote this.\n")
	setOwner(t, theirs, guests)
	key := `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\` + guests
	if out, err := exec.Command("reg", "add", key, "/v", "ProfileImagePath", "/t", "REG_EXPAND_SZ", "/d", w.home, "/f").CombinedOutput(); err != nil {
		t.Fatalf("reg add: %v\n%s", err, out)
	}
	t.Cleanup(func() { exec.Command("reg", "delete", key, "/f").Run() })
	for _, tw := range collectors(t) {
		t.Run(tw.name, func(t *testing.T) {
			b, _, _ := w.collect(t, tw, "--home", w.home)
			got, n := read(b), b.Notes.Raw()
			if !slices.Contains(got, "alice The profile's user wrote this.") || slices.Contains(got, "alice Someone else wrote this.") ||
				!strings.Contains(n, "skipped ~alice/.codex/AGENTS.md: foreign-owner\n") {
				t.Errorf("%q\n%s", got, n)
			}
		})
	}
}
