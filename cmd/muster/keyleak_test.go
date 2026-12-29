package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCollectionKeyStaysOutOfBundlesAndReports follows one tenant from kit to
// report and looks for the collection key, as bytes, hex and base64, in every
// file Muster wrote and in every message. The key may be in the kit and in the
// tenant's keys folder, and nowhere else.
func TestCollectionKeyStaysOutOfBundlesAndReports(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	if c := ta.do("tenant", "init", "acme", "--name", "Acme Example"); c != exitOK {
		t.Fatalf("init %d %s", c, ta.err.String())
	}
	kits := filepath.Join(ta.dir, "kits")
	if c := ta.do("tenant", "kit", "--out", kits); c != exitOK {
		t.Fatalf("kit %d %s", c, ta.err.String())
	}
	kit, _ := filepath.Glob(filepath.Join(kits, "kit-acme-*"))
	key, err := os.ReadFile(filepath.Join(kit[0], "collect.key"))
	if err != nil || len(key) != 32 {
		t.Fatalf("key %d bytes, %v", len(key), err)
	}
	out := filepath.Join(ta.dir, "out")
	run := func(args ...string) {
		t.Helper()
		if c := ta.do(args...); c != exitOK && c != exitFindings {
			t.Fatalf("%v: exit %d %s", args, c, ta.err.String())
		}
	}
	run("collect", "--home", home, "--out", out, "--key", filepath.Join(kit[0], "collect.key"))
	run("import", onlyBundle(t, out))
	run("census")
	run("report", "--format", "html,md,json,csv,client")
	run("export", "siem-jsonl")
	probes := [][]byte{key, []byte(hex.EncodeToString(key)), []byte(base64.StdEncoding.EncodeToString(key)),
		[]byte(base64.RawStdEncoding.EncodeToString(key)), []byte(base64.URLEncoding.EncodeToString(key)),
		[]byte(base64.RawURLEncoding.EncodeToString(key))}
	holds := func(blob []byte) bool {
		for _, pr := range probes {
			if bytes.Contains(blob, pr) {
				return true
			}
		}
		return false
	}
	keys := filepath.Join(ta.env["MUSTER_HOME"], "tenants", "acme", "keys")
	scanned := 0
	filepath.WalkDir(ta.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(path, kits) || strings.HasPrefix(path, keys) ||
			strings.HasPrefix(path, filepath.Join(ta.dir, "home")) || strings.HasPrefix(path, filepath.Join(ta.dir, "src")) {
			return nil
		}
		b, _ := os.ReadFile(path)
		blobs := [][]byte{b}
		if strings.HasSuffix(path, ".tgz") {
			blobs = append(blobs, tgzMembers(t, b)...)
		}
		if strings.HasSuffix(path, ".json.gz") {
			if zr, err := gzip.NewReader(bytes.NewReader(b)); err == nil {
				inner, _ := io.ReadAll(zr)
				blobs = append(blobs, inner)
			}
		}
		for _, blob := range blobs {
			scanned++
			if holds(blob) {
				t.Errorf("the collection key is in %s", path)
			}
		}
		return nil
	})
	if scanned < 10 {
		t.Fatalf("only %d blobs scanned", scanned)
	}
	if holds(ta.out.Bytes()) || holds(ta.err.Bytes()) {
		t.Error("the collection key is on stdout or stderr")
	}
}
