package scripts

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// takeIn imports the one bundle in a folder into a copy of the tenant and takes
// a census of it, with the binary.
func takeIn(t *testing.T, w *world, tenantHome, bin, out, who string) {
	t.Helper()
	env := w.env("MUSTER_HOME=" + cloneHome(t, tenantHome))
	for _, args := range [][]string{{"import", "--tenant", "acme", onlyBundle(t, out)}, {"census", "--tenant", "acme"}} {
		r := runIn(t, env, append([]string{bin}, args...)...)
		if r.code != 0 && !(args[0] == "census" && r.code == 1) {
			t.Fatalf("%s: %s: exit %d: %s", who, args[0], r.code, r.stderr[max(0, len(r.stderr)-600):])
		}
	}
}

// The worst trees a collector meets: very long names, content that packs a
// thousand to one and many links. Import takes what each collector writes.
func TestImportAcceptsWhatEveryCollectorWrites(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the names are longer than Windows takes")
	}
	w := newWorld(t)
	bin := musterBinary(t)
	tenantHome, key := acme(t, w, bin)
	w.key = key
	root := t.TempDir()
	home, project := filepath.Join(root, "alice"), filepath.Join(root, strings.Repeat("a", 200), strings.Repeat("a", 200), "p")
	put(t, filepath.Join(home, ".claude", "CLAUDE.md"), "x\n")
	alike := strings.Repeat("aaaaaaaaaaaaaaa\n", 4096)
	for i := range 40 {
		put(t, filepath.Join(project, ".cursor", "rules", fmt.Sprintf("%s%02d.mdc", strings.Repeat("a", 150), i)), alike)
	}
	odd := filepath.Join(root, strings.Repeat("\x01", 200), strings.Repeat("\x01", 200), "p")
	if err := os.MkdirAll(filepath.Join(odd, ".claude", "agents"), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range 150 {
		if err := os.Symlink("nowhere", filepath.Join(odd, ".claude", "agents", fmt.Sprintf("l%03d.md", i))); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct{ name, project string }{{"content", project}, {"links", odd}} {
		args := []string{"--home", home, "--projects", c.project}
		t.Run(c.name+"/binary", func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "out")
			if r := runIn(t, w.env("MUSTER_COLLECT_KEY="+w.key), append([]string{bin, "collect", "--tenant", "acme", "--out", out}, args...)...); r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.stderr)
			}
			takeIn(t, w, tenantHome, bin, out, "binary")
		})
		for _, tw := range bundleTwins(t) {
			t.Run(c.name+"/"+tw.name, func(t *testing.T) {
				_, out, _ := w.collect(t, tw, args...)
				takeIn(t, w, tenantHome, bin, out, tw.name)
			})
		}
	}
}

// Each limit of a bundle holds in a script too, and says so.
func TestScriptBundleStaysUnderTheLimitsOfImport(t *testing.T) {
	w := newWorld(t)
	bin := musterBinary(t)
	tenantHome, key := acme(t, w, bin)
	w.key = key
	home := filepath.Join(t.TempDir(), "alice")
	put(t, filepath.Join(home, ".claude", "CLAUDE.md"), strings.Repeat("x", 250)+"\n")
	put(t, filepath.Join(home, ".claude", "settings.json"), `{"env":{"A_TOKEN":"abcdefgh"}}`+"\n")
	for i := range 5 {
		put(t, filepath.Join(home, ".claude", "skills", fmt.Sprint(i), "SKILL.md"), strings.Repeat("y", 100)+"\n")
		put(t, filepath.Join(home, ".claude", "agents", fmt.Sprintf("a%d.md", i)), "x\n")
	}
	if runtime.GOOS != "windows" {
		for i := range 5 {
			if err := os.Symlink("nowhere", filepath.Join(home, ".claude", "agents", fmt.Sprintf("l%d.md", i))); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i, tw := range bundleTwins(t) {
		if i != 0 && !isPowerShell(tw) {
			continue
		}
		for _, c := range []struct {
			limit string
			value int
			note  string
		}{
			{"mu_max_content", 300, "note the bundle holds at most 300 bytes of files; the rest were not read\n"},
			{"mu_max_file_bytes", 900, "note the bundle holds at most 900 bytes of file entries; the rest were not read\n"},
			{"mu_max_skipped_bytes", 200, "note too-many skipped paths to list: "},
			{"mu_max_member", 31, "skipped ~alice/.claude/settings.json: too-large\n"},
			{"mu_max_path", 20, "skipped ~alice/.claude/settings.json: path-too-long\n"},
		} {
			if c.limit == "mu_max_skipped_bytes" && runtime.GOOS == "windows" {
				continue
			}
			t.Run(tw.name+"/"+c.limit, func(t *testing.T) {
				b, out, _ := w.collect(t, lowered(t, tw, c.limit, c.value), "--home", home)
				if !strings.Contains(b.Notes.Raw(), c.note) {
					t.Errorf("no %q\n%s", c.note, b.Notes.Raw())
				}
				takeIn(t, w, tenantHome, bin, out, tw.name)
			})
		}
	}
}

// Past a number of files left out, a full place is not searched any further.
func TestScriptsStopTheSearchForFilesLeftOut(t *testing.T) {
	w := newWorld(t)
	root := t.TempDir()
	home, a, z := filepath.Join(root, "alice"), filepath.Join(root, "a"), filepath.Join(root, "z")
	put(t, filepath.Join(home, ".claude", "CLAUDE.md"), "x\n")
	for _, p := range []string{a, z} {
		for i := range 12 {
			put(t, filepath.Join(p, ".cursor", "rules", fmt.Sprintf("r%02d.mdc", i)), "x\n")
			put(t, filepath.Join(p, "app", ".cursor", "rules", fmt.Sprintf("r%02d.mdc", i)), "x\n")
		}
		put(t, filepath.Join(p, ".windsurf", "rules", "w.md"), "x\n")
		put(t, filepath.Join(p, ".mcp.json"), "{}\n")
	}
	for _, tw := range bundleTwins(t) {
		t.Run(tw.name, func(t *testing.T) {
			low := lowered(t, lowered(t, tw, "mu_max_rule_files", 2), "mu_max_cut", 5)
			b, _, _ := w.collect(t, low, "--home", home, "--projects", a, "--projects", z)
			looked := 0
			for _, s := range b.Manifest.Skipped {
				if s.Reason.Raw() == "rule-file-limit" {
					looked++
				}
			}
			if looked != 6 {
				t.Errorf("%d files left out were looked at", looked)
			}
			var files []string
			for _, f := range b.Manifest.Files {
				files = append(files, f.Path.Raw())
			}
			for p, left := range map[string]int{a: 5, z: 1} {
				p = filepath.ToSlash(p)
				want := fmt.Sprintf("note too-many rule or instruction files of cursor under %s: only the first 2 were read; left out: at least %d\n", p, left)
				if !strings.Contains(b.Notes.Raw(), want) {
					t.Errorf("no %q\n%s", want, b.Notes.Raw())
				}
				for _, other := range []string{"/.windsurf/rules/w.md", "/.mcp.json"} {
					if !slices.Contains(files, p+other) {
						t.Errorf("%s was not read", p+other)
					}
				}
			}
		})
	}
}

// A state file can name a million projects; the scripts stop counting them.
func TestScriptsStopTheCountOfProjectsLeftOut(t *testing.T) {
	w := newWorld(t)
	home := filepath.Join(t.TempDir(), "alice")
	put(t, filepath.Join(home, ".claude.json"), `{"projects": {"/1":{},"/2":{},"/3":{},"/4":{},"/5":{},"/6":{},"/7":{}}}`)
	for _, tw := range bundleTwins(t) {
		t.Run(tw.name, func(t *testing.T) {
			for cut, left := range map[int]string{3: "at least 3", 9: "5"} {
				low := lowered(t, lowered(t, tw, "mu_max_projects", 2), "mu_max_cut", cut)
				b, _, _ := w.collect(t, low, "--home", home)
				want := "note too-many projects in ~alice/.claude.json: only the first 2 were read; left out: " + left + "\n"
				if !strings.Contains(b.Notes.Raw(), want) {
					t.Errorf("no %q\n%s", want, b.Notes.Raw())
				}
			}
		})
	}
}

// A path is measured in bytes, as import measures it.
func TestScriptsMeasureAPathInBytes(t *testing.T) {
	w := newWorld(t)
	home := filepath.Join(t.TempDir(), "alice")
	wide := strings.Repeat("é", 10) // 10 characters in 20 bytes
	put(t, filepath.Join(home, ".claude", "agents", wide+".md"), "x\n")
	put(t, filepath.Join(home, ".claude", "agents", strings.Repeat("e", 10)+".md"), "x\n")
	shown := "~alice/.claude/agents/" + wide + ".md"
	for _, tw := range bundleTwins(t) {
		t.Run(tw.name, func(t *testing.T) {
			b, _, _ := w.collect(t, lowered(t, tw, "mu_max_path", len(shown)-1), "--home", home)
			var files []string
			for _, f := range b.Manifest.Files {
				files = append(files, f.Path.Raw())
			}
			if slices.Contains(files, shown) || !slices.Contains(files, "~alice/.claude/agents/eeeeeeeeee.md") {
				t.Errorf("files: %q", files)
			}
			if !strings.Contains(b.Notes.Raw(), "skipped "+shown+": path-too-long\n") {
				t.Errorf("notes: %s", b.Notes.Raw())
			}
		})
	}
}

// The scripts, as the binary does, read a project whose entry grants something
// however late it is listed, and name the ones left out.
func TestScriptsReadGrantingProjectsPastTheLimit(t *testing.T) {
	w := newWorld(t)
	base := t.TempDir()
	home := filepath.Join(base, "alice")
	dir := func(name string) string { return filepath.ToSlash(filepath.Join(base, name)) }
	var list []string
	for _, p := range []string{"quiet1", "quiet2", "granting", "quiet3", "asked", "unasked"} {
		entry := `{}`
		if p == "granting" {
			entry = `{"x": 1, "enabledMcpjsonServers": [], "allowedTools": ["Bash(*)"]}`
		}
		if p == "quiet2" {
			entry = `{"allowedTools": [], "mcpServers": {}, "enabledMcpjsonServers": null, "other": {"mcpServers": {"x": {}}}}`
		}
		list = append(list, strconv.Quote(dir(p))+": "+entry)
		put(t, filepath.Join(base, p, ".claude", "settings.local.json"), "{}\n")
	}
	put(t, filepath.Join(home, ".claude.json"), `{"projects": {`+strings.Join(list, ", ")+`}}`)
	for _, tw := range bundleTwins(t) {
		t.Run(tw.name, func(t *testing.T) {
			low := lowered(t, lowered(t, tw, "mu_max_projects", 2), "mu_max_named_projects", 3)
			b, _, _ := w.collect(t, low, "--home", home, "--projects", dir("asked"))
			var read, named []string
			for _, f := range b.Manifest.Files {
				if p, ok := strings.CutSuffix(f.Path.Raw(), "/.claude/settings.local.json"); ok {
					read = append(read, filepath.Base(p))
				}
			}
			for _, s := range b.Manifest.Skipped {
				if s.Reason.Raw() == "project-left-out" {
					named = append(named, filepath.Base(s.Path.Raw()))
				}
			}
			slices.Sort(read)
			slices.Sort(named)
			if !slices.Equal(read, []string{"asked", "granting", "quiet1"}) || !slices.Equal(named, []string{"quiet2", "quiet3", "unasked"}) {
				t.Errorf("read %v, named %v", read, named)
			}
		})
	}
}

// The limit on the projects whose files the scripts read holds however many
// grant something.
func TestScriptsHoldGrantingProjectsToTheLimit(t *testing.T) {
	w := newWorld(t)
	base := t.TempDir()
	home := filepath.Join(base, "alice")
	var list []string
	for _, p := range []string{"quiet", "g1", "g2", "g3", "g4"} {
		entry := `{}`
		if p != "quiet" {
			entry = `{"allowedTools": ["Bash(*)"]}`
		}
		list = append(list, strconv.Quote(filepath.ToSlash(filepath.Join(base, p)))+": "+entry)
		put(t, filepath.Join(base, p, ".claude", "settings.local.json"), "{}\n")
	}
	put(t, filepath.Join(home, ".claude.json"), `{"projects": {`+strings.Join(list, ", ")+`}}`)
	for _, tw := range bundleTwins(t) {
		t.Run(tw.name, func(t *testing.T) {
			b, _, _ := w.collect(t, lowered(t, tw, "mu_max_projects", 2), "--home", home)
			var read, named []string
			for _, f := range b.Manifest.Files {
				if p, ok := strings.CutSuffix(f.Path.Raw(), "/.claude/settings.local.json"); ok {
					read = append(read, filepath.Base(p))
				}
			}
			for _, s := range b.Manifest.Skipped {
				if s.Reason.Raw() == "project-left-out" {
					named = append(named, filepath.Base(s.Path.Raw()))
				}
			}
			slices.Sort(read)
			slices.Sort(named)
			if !slices.Equal(read, []string{"g1", "g2"}) || !slices.Equal(named, []string{"g3", "g4", "quiet"}) {
				t.Errorf("read %v, named %v", read, named)
			}
			want := "note too-many projects in ~alice/.claude.json: only the first 2 were read; left out: 3\n"
			if !strings.Contains(b.Notes.Raw(), want) {
				t.Errorf("no %q in %s", want, b.Notes.Raw())
			}
		})
	}
}

// A project that switches on every server of its .mcp.json grants something.
func TestScriptsTakeAProjectThatEnablesEveryServerFirst(t *testing.T) {
	w := newWorld(t)
	base := t.TempDir()
	home := filepath.Join(base, "alice")
	var list []string
	for _, p := range [][2]string{{"q1", `false`}, {"q2", `"no"`}, {"q3", `{"x": true}`}, {"g1", `true`}, {"g2", `" Yes"`}} {
		list = append(list, strconv.Quote(filepath.ToSlash(filepath.Join(base, p[0])))+`: {"enableAllProjectMcpServers": `+p[1]+`, "x": "true"}`)
		put(t, filepath.Join(base, p[0], ".claude", "settings.local.json"), "{}\n")
	}
	put(t, filepath.Join(home, ".claude.json"), `{"projects": {`+strings.Join(list, ", ")+`}}`)
	for _, tw := range bundleTwins(t) {
		t.Run(tw.name, func(t *testing.T) {
			b, _, _ := w.collect(t, lowered(t, tw, "mu_max_projects", 2), "--home", home)
			var read []string
			for _, f := range b.Manifest.Files {
				if p, ok := strings.CutSuffix(f.Path.Raw(), "/.claude/settings.local.json"); ok {
					read = append(read, filepath.Base(p))
				}
			}
			slices.Sort(read)
			if !slices.Equal(read, []string{"g1", "g2"}) {
				t.Errorf("read %v", read)
			}
		})
	}
}

// Of a name given twice the last counts, with what it grants and nothing of the
// first.
func TestScriptsForgetTheGrantsOfAnEarlierProjectsMember(t *testing.T) {
	w := newWorld(t)
	base := t.TempDir()
	home := filepath.Join(base, "alice")
	entry := func(name, body string) string {
		put(t, filepath.Join(base, name, ".claude", "settings.local.json"), "{}\n")
		return strconv.Quote(filepath.ToSlash(filepath.Join(base, name))) + ": " + body
	}
	const grant = `{"allowedTools": ["Bash(*)"]}`
	put(t, filepath.Join(home, ".claude.json"), `{"projects": {`+entry("earlier", grant)+`}, "projects": {`+
		entry("quiet", `{}`)+`, `+entry("granting", grant)+`}}`)
	for _, tw := range bundleTwins(t) {
		t.Run(tw.name, func(t *testing.T) {
			b, _, _ := w.collect(t, lowered(t, tw, "mu_max_projects", 1), "--home", home)
			var read []string
			for _, f := range b.Manifest.Files {
				if p, ok := strings.CutSuffix(f.Path.Raw(), "/.claude/settings.local.json"); ok {
					read = append(read, filepath.Base(p))
				}
			}
			if !slices.Equal(read, []string{"granting"}) {
				t.Errorf("read %v", read)
			}
		})
	}
}
