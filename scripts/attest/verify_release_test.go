package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A throwaway repository with the real release tooling and a tiny program.
// It is made with its own configuration: no signing, no tags except the one
// a test makes with `git tag`, and nothing from the machine's git settings.
func releaseRepo(t *testing.T) (repo, commit string) {
	t.Helper()
	repo = t.TempDir()
	for n, c := range tinyFiles() {
		put(t, filepath.Join(repo, n), c)
	}
	for _, n := range []string{"Makefile", "scripts/verify-release.sh", "scripts/dist/main.go", "internal/model", "internal/safeout", "scripts/attest"} {
		copyGo(t, filepath.Join("..", "..", n), filepath.Join(repo, n))
	}
	put(t, filepath.Join(repo, ".gitignore"), "/dist/\n/bin/\n")
	g := func(args ...string) string { return gitIn(t, repo, args...) }
	g("init", "--quiet", "--initial-branch=main")
	g("add", "-A")
	g("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "fixture")
	return repo, strings.TrimSpace(g("rev-parse", "HEAD"))
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", args...)
	c.Dir = dir
	c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// copyGo copies a file, or a folder without its tests and test data.
func copyGo(t *testing.T, from, to string) {
	t.Helper()
	fi, err := os.Stat(from)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.IsDir() {
		b := readFile(t, from)
		put(t, to, string(b))
		if err := os.Chmod(to, fi.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
		return
	}
	entries, err := os.ReadDir(from)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		put(t, filepath.Join(to, e.Name()), string(readFile(t, filepath.Join(from, e.Name()))))
	}
}

type verifier struct {
	repo, cache string
}

func (v verifier) run(t *testing.T, ref, release string) (string, error) {
	t.Helper()
	c := exec.Command("sh", filepath.Join(v.repo, "scripts", "verify-release.sh"), ref, release)
	c.Dir = v.repo
	c.Env = append(os.Environ(), "VERIFY_GOCACHE="+v.cache, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := c.CombinedOutput()
	return string(out), err
}

func (v verifier) build(t *testing.T, extra ...string) string {
	t.Helper()
	dist := t.TempDir()
	c := exec.Command("make", append([]string{"dist", "DIST=" + dist, "VERSION=v0.1.0"}, extra...)...)
	c.Dir = v.repo
	c.Env = append(os.Environ(), "GOCACHE="+v.cache, "GOPROXY=off")
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("make dist: %v\n%s", err, out)
	}
	return dist
}

func TestVerifyReleaseScript(t *testing.T) {
	if testing.Short() {
		t.Skip("rebuilds a release for six platforms")
	}
	for _, tool := range []string{"git", "make", "sh"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool, "is not installed")
		}
	}
	repo, commit := releaseRepo(t)
	v := verifier{repo: repo, cache: t.TempDir()}
	release := v.build(t)

	t.Run("a release built from a commit verifies", func(t *testing.T) {
		if out, err := v.run(t, commit, release); err != nil || !strings.Contains(out, "verified") {
			t.Fatalf("%v\n%s", err, out)
		}
	})
	t.Run("the release carries an SBOM per archive and the provenance", func(t *testing.T) {
		for _, p := range allPlatforms {
			if _, err := os.Stat(filepath.Join(release, "muster-v0.1.0-"+p[0]+"-"+p[1]+".cdx.json")); err != nil {
				t.Error(err)
			}
		}
		if _, err := os.Stat(filepath.Join(release, "muster-v0.1.0.intoto.json")); err != nil {
			t.Error(err)
		}
	})
	t.Run("the reference must be the commit the provenance names", func(t *testing.T) {
		if err := os.WriteFile(filepath.Join(repo, "later.txt"), []byte("later"), 0o644); err != nil {
			t.Fatal(err)
		}
		gitIn(t, repo, "add", "later.txt")
		gitIn(t, repo, "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "later")
		defer gitIn(t, repo, "reset", "--quiet", "--hard", commit)
		later := strings.TrimSpace(gitIn(t, repo, "rev-parse", "HEAD"))
		if out, err := v.run(t, later, release); err == nil {
			t.Errorf("accepted another commit:\n%s", out)
		}
	})
	t.Run("a bad reference", func(t *testing.T) {
		for _, ref := range []string{"--help", "no-such-ref", "v1 ; echo", "$(id)"} {
			if out, err := v.run(t, ref, release); err == nil {
				t.Errorf("accepted %q:\n%s", ref, out)
			}
		}
	})
	t.Run("a tag needs a release that names the tag", func(t *testing.T) {
		gitIn(t, repo, "tag", "v0.1.0")
		defer gitIn(t, repo, "tag", "-d", "v0.1.0")
		if out, err := v.run(t, "v0.1.0", release); err == nil {
			t.Errorf("a release without a tag verified against a tag:\n%s", out)
		}
		tagged := v.build(t, "TAG=v0.1.0")
		if out, err := v.run(t, "v0.1.0", tagged); err != nil || !strings.Contains(out, "verified") {
			t.Fatalf("%v\n%s", err, out)
		}
		if out, err := v.run(t, commit, tagged); err == nil {
			t.Errorf("a release that names a tag verified by commit:\n%s", out)
		}
	})

	tampered := map[string]func(t *testing.T, dir string){
		"an archive": func(t *testing.T, dir string) {
			edit(t, firstMatch(t, dir, "linux-amd64.tar.gz"), func(b []byte) []byte { b[len(b)/2] ^= 1; return b })
		},
		"an archive with its checksum, SBOMs and provenance made to agree": func(t *testing.T, dir string) {
			a := filepath.Join(dir, "muster-v0.1.0-linux-amd64.tar.gz")
			data := readFile(t, a)
			changed := replaceInArchive(t, data, "muster-v0.1.0-linux-amd64/README.md", "a README that the commit does not have")
			if err := os.WriteFile(a, changed, 0o644); err != nil {
				t.Fatal(err)
			}
			edit(t, filepath.Join(dir, "SHA256SUMS"), func(b []byte) []byte {
				return replaceLine(b, "muster-v0.1.0-linux-amd64.tar.gz", sum(changed))
			})
			p, err := paramsOf(dir)
			if err != nil {
				t.Fatal(err)
			}
			files, err := generate(repo, dir, p)
			if err != nil {
				t.Fatal(err)
			}
			if err := writeAll(dir, files); err != nil {
				t.Fatal(err)
			}
			if err := verify(repo, dir); err != nil {
				t.Fatalf("the altered release is meant to be consistent: %v", err)
			}
		},
		"an SBOM": func(t *testing.T, dir string) {
			edit(t, firstMatch(t, dir, ".cdx.json"), func(b []byte) []byte { return bytes.Replace(b, []byte("CycloneDX"), []byte("SPDX"), 1) })
		},
		"the provenance": func(t *testing.T, dir string) {
			edit(t, firstMatch(t, dir, ".intoto.json"), func(b []byte) []byte {
				return bytes.Replace(b, []byte(`"command": "make dist"`), []byte(`"command": "make"`), 1)
			})
		},
		"SCRIPT-DIGESTS": func(t *testing.T, dir string) {
			edit(t, filepath.Join(dir, "SCRIPT-DIGESTS"), func(b []byte) []byte { b[0] ^= 1; return b })
		},
		"a missing SBOM": func(t *testing.T, dir string) {
			if err := os.Remove(firstMatch(t, dir, ".cdx.json")); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, f := range tampered {
		t.Run("altered "+name+" fails", func(t *testing.T) {
			dir := copyDir(t, release)
			f(t, dir)
			if out, err := v.run(t, commit, dir); err == nil {
				t.Errorf("verified a release with %s altered:\n%s", name, out)
			}
		})
	}
}

func replaceLine(sums []byte, name, digest string) []byte {
	var out []string
	for _, l := range strings.Split(strings.TrimSuffix(string(sums), "\n"), "\n") {
		if strings.HasSuffix(l, "  "+name) {
			l = digest + "  " + name
		}
		out = append(out, l)
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

func replaceInArchive(t *testing.T, data []byte, name, content string) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	found := false
	for tr := tar.NewReader(zr); ; {
		h, err := tr.Next()
		if err != nil {
			break
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if h.Name == name {
			b, h.Size, found = []byte(content), int64(len(content)), true
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		tw.Write(b)
	}
	if !found {
		t.Fatalf("%s is not in the archive", name)
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}
