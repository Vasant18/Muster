package watch

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// world is a MUSTER_HOME with two tenants and an output folder beside it.
type world struct {
	root, home, out string
}

func newWorld(t *testing.T) world {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("modes and links are checked on macOS and Linux")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w := world{root: root, home: filepath.Join(root, "home"), out: filepath.Join(root, "out")}
	for _, slug := range []string{"acme", "beta"} {
		for _, d := range []string{"keys", "snapshots", "reports", "bundles"} {
			if err := os.MkdirAll(filepath.Join(w.home, "tenants", slug, d), 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	return w
}

func (w world) open(t *testing.T, dir string) (*Outbox, error) {
	t.Helper()
	return OpenOutbox(dir, w.home, "acme")
}

func refusedWith(t *testing.T, err error, reason string) {
	t.Helper()
	var re *RefusedError
	if !errors.As(err, &re) || !errors.Is(err, ErrRefused) || re.Reason != reason {
		t.Errorf("want refused %s, got %v", reason, err)
	}
}

func TestOutboxCreatesAPrivateFolder(t *testing.T) {
	w := newWorld(t)
	ob, err := w.open(t, w.out)
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()
	fi, err := os.Lstat(w.out)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("%v %v", fi, err)
	}
	if _, err := w.open(t, w.out); err != nil {
		t.Errorf("an existing private folder: %v", err)
	}
}

func TestOutboxRefusesBadFolders(t *testing.T) {
	w := newWorld(t)
	target := filepath.Join(w.root, "real")
	os.Mkdir(target, 0o700)
	link := filepath.Join(w.root, "link")
	os.Symlink(target, link)
	file := filepath.Join(w.root, "file")
	os.WriteFile(file, nil, 0o600)
	loose := filepath.Join(w.root, "loose")
	os.Mkdir(loose, 0o755)
	os.Chmod(loose, 0o755)
	groupWritable := filepath.Join(w.root, "gw")
	os.Mkdir(groupWritable, 0o700)
	os.Chmod(groupWritable, 0o770)
	dangling := filepath.Join(w.root, "dangling")
	os.Symlink(filepath.Join(w.root, "nowhere"), dangling)

	for name, c := range map[string]struct{ dir, reason string }{
		"a link to a folder":     {link, ReasonFolderLink},
		"a dangling link":        {dangling, ReasonFolderLink},
		"a file":                 {file, ReasonFolderNotDir},
		"group and others read":  {loose, ReasonFolderLoose},
		"group can write":        {groupWritable, ReasonFolderLoose},
		"a file inside a file":   {filepath.Join(file, "x"), ""},
		"a missing parent":       {filepath.Join(w.root, "no", "such", "out"), ""},
		"an empty path":          {"", ReasonFolderNotDir},
		"a path with a NUL byte": {w.out + "\x00x", ""},
	} {
		ob, err := w.open(t, c.dir)
		if err == nil {
			ob.Close()
			t.Errorf("%s: accepted", name)
			continue
		}
		if c.reason != "" {
			refusedWith(t, err, c.reason)
		}
	}
	if _, err := os.Lstat(filepath.Join(w.root, "no")); err == nil {
		t.Error("a missing parent was created")
	}
}

func TestOutboxFolderThroughALinkedParentIsResolved(t *testing.T) {
	w := newWorld(t)
	// A link above the folder is followed once, to find out where the folder is.
	parent := filepath.Join(w.root, "parent")
	os.Mkdir(parent, 0o700)
	via := filepath.Join(w.root, "via")
	os.Symlink(parent, via)
	ob, err := w.open(t, filepath.Join(via, "out"))
	if err != nil {
		t.Fatal(err)
	}
	ob.Close()
	if _, err := os.Lstat(filepath.Join(parent, "out")); err != nil {
		t.Error("the folder is not where the link leads")
	}
	// The same link that leads into another tenant's data is refused.
	os.Symlink(filepath.Join(w.home, "tenants", "beta", "reports"), filepath.Join(w.root, "intobeta"))
	_, err = w.open(t, filepath.Join(w.root, "intobeta", "out"))
	refusedWith(t, err, ReasonOtherTenant)
	if _, err := os.Lstat(filepath.Join(w.home, "tenants", "beta", "reports", "out")); err == nil {
		t.Error("a folder was made in another tenant's data")
	}
}

func TestOutboxRefusesTenantData(t *testing.T) {
	w := newWorld(t)
	tn := func(parts ...string) string { return filepath.Join(append([]string{w.home, "tenants"}, parts...)...) }
	for name, c := range map[string]struct{ dir, reason string }{
		"another tenant's folder":            {tn("beta"), ReasonOtherTenant},
		"another tenant's reports":           {tn("beta", "reports"), ReasonOtherTenant},
		"a new folder in another tenant":     {tn("beta", "reports", "x"), ReasonOtherTenant},
		"the tenants folder":                 {tn(), ReasonTenantData},
		"the tenant's own folder":            {tn("acme"), ReasonTenantData},
		"the tenant's keys":                  {tn("acme", "keys"), ReasonTenantData},
		"the tenant's snapshots":             {tn("acme", "snapshots"), ReasonTenantData},
		"the tenant's bundles":               {tn("acme", "bundles", "x"), ReasonTenantData},
		"a dotted way into another tenant":   {filepath.Join(tn("acme", "reports"), "..", "..", "beta", "reports"), ReasonOtherTenant},
		"a tenant that is not in the layout": {tn("gamma", "x"), ReasonOtherTenant},
	} {
		os.MkdirAll(filepath.Dir(c.dir), 0o700)
		if strings.Contains(name, "gamma") {
			os.MkdirAll(tn("gamma"), 0o700)
		}
		ob, err := w.open(t, c.dir)
		if err == nil {
			ob.Close()
			t.Errorf("%s: accepted", name)
			continue
		}
		refusedWith(t, err, c.reason)
	}
	// The tenant's own reports folder, and a folder below it, is allowed.
	for _, dir := range []string{tn("acme", "reports"), tn("acme", "reports", "watch")} {
		ob, err := w.open(t, dir)
		if err != nil {
			t.Errorf("%s: %v", dir, err)
			continue
		}
		ob.Close()
	}
	// Anything outside the tenants is allowed, even inside the home.
	for _, dir := range []string{w.out, filepath.Join(w.home, "elsewhere")} {
		ob, err := w.open(t, dir)
		if err != nil {
			t.Errorf("%s: %v", dir, err)
			continue
		}
		ob.Close()
	}
}

func TestOutboxTenantCheckFollowsTheFileNotTheSpelling(t *testing.T) {
	w := newWorld(t)
	upper := filepath.Join(w.home, "TENANTS", "BETA", "reports")
	if _, err := os.Stat(upper); err != nil {
		t.Skip("this file system tells upper and lower case apart")
	}
	_, err := w.open(t, upper)
	refusedWith(t, err, ReasonOtherTenant)
	_, err = w.open(t, filepath.Join(w.home, "Tenants", "ACME", "keys"))
	refusedWith(t, err, ReasonTenantData)
}

func TestOutboxWriteOnce(t *testing.T) {
	w := newWorld(t)
	ob, err := w.open(t, w.out)
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()
	name := FileName("acme", "diff", t1, []byte("first"), "md")
	wrote, err := ob.WriteOnce(name, []byte("first"))
	if err != nil || !wrote {
		t.Fatalf("%v %v", wrote, err)
	}
	fi, err := os.Lstat(filepath.Join(w.out, name))
	if err != nil || fi.Mode().Perm() != 0o600 || !fi.Mode().IsRegular() {
		t.Fatalf("%v %v", fi, err)
	}
	// Again with the same content: nothing new.
	wrote, err = ob.WriteOnce(name, []byte("first"))
	if err != nil || wrote {
		t.Errorf("a second write: %v %v", wrote, err)
	}
	// The same name with other content is refused and the file is kept.
	wrote, err = ob.WriteOnce(name, []byte("other"))
	refusedWith(t, err, ReasonExistsDifferent)
	if wrote {
		t.Error("wrote over a file")
	}
	if got, _ := os.ReadFile(filepath.Join(w.out, name)); string(got) != "first" {
		t.Errorf("the file now holds %q", got)
	}
	if entries, _ := os.ReadDir(w.out); len(entries) != 1 {
		t.Errorf("stray files: %v", entries)
	}
}

func TestOutboxWriteOnceNeverFollowsOrReplaces(t *testing.T) {
	w := newWorld(t)
	ob, err := w.open(t, w.out)
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()
	secret := filepath.Join(w.root, "elsewhere.txt")
	os.WriteFile(secret, []byte("keep me"), 0o600)

	linkName := FileName("acme", "diff", t1, []byte("a"), "md")
	os.Symlink(secret, filepath.Join(w.out, linkName))
	_, err = ob.WriteOnce(linkName, []byte("a"))
	refusedWith(t, err, ReasonNotRegular)

	dirName := FileName("acme", "diff", t1, []byte("b"), "md")
	os.Mkdir(filepath.Join(w.out, dirName), 0o700)
	_, err = ob.WriteOnce(dirName, []byte("b"))
	refusedWith(t, err, ReasonNotRegular)

	danglingName := FileName("acme", "diff", t1, []byte("c"), "md")
	os.Symlink(filepath.Join(w.root, "nowhere"), filepath.Join(w.out, danglingName))
	_, err = ob.WriteOnce(danglingName, []byte("c"))
	refusedWith(t, err, ReasonNotRegular)
	if _, err := os.Lstat(filepath.Join(w.root, "nowhere")); err == nil {
		t.Error("a dangling link was followed and its target created")
	}

	hardName := FileName("acme", "diff", t1, []byte("d"), "md")
	if err := os.Link(secret, filepath.Join(w.out, hardName)); err != nil {
		t.Fatal(err)
	}
	_, err = ob.WriteOnce(hardName, []byte("d"))
	refusedWith(t, err, ReasonExistsDifferent)

	if got, _ := os.ReadFile(secret); string(got) != "keep me" {
		t.Errorf("a file behind a link now holds %q", got)
	}
	for _, e := range mustList(t, w.out) {
		if strings.HasPrefix(e, ".") {
			t.Errorf("a temporary file is left: %s", e)
		}
	}
}

func mustList(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func TestOutboxWriteOnceBounds(t *testing.T) {
	w := newWorld(t)
	ob, err := w.open(t, w.out)
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()
	big := bytes.Repeat([]byte("x"), MaxFile+1)
	_, err = ob.WriteOnce(FileName("acme", "diff", t1, big, "md"), big)
	refusedWith(t, err, ReasonTooLarge)
	for _, bad := range []string{"", "../x-diff-20270109T091244Z-0123456789ab.md", "plain.md", ".tmp", "a/b"} {
		_, err = ob.WriteOnce(bad, []byte("x"))
		refusedWith(t, err, ReasonBadName)
	}
	if got := mustList(t, w.out); len(got) != 0 {
		t.Errorf("a refused write left %v", got)
	}
}

func TestOutboxFolderReplacedAfterTheCheck(t *testing.T) {
	w := newWorld(t)
	ob, err := w.open(t, w.out)
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()
	// The open folder is the one that was checked, even if its name is moved
	// to a link afterwards.
	moved := filepath.Join(w.root, "moved")
	os.Rename(w.out, moved)
	elsewhere := filepath.Join(w.root, "elsewhere")
	os.Mkdir(elsewhere, 0o700)
	os.Symlink(elsewhere, w.out)
	name := FileName("acme", "diff", t1, []byte("x"), "md")
	if _, err := ob.WriteOnce(name, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(elsewhere, name)); err == nil {
		t.Error("the file went through the new link")
	}
	if _, err := os.Lstat(filepath.Join(moved, name)); err != nil {
		t.Errorf("the file is not in the checked folder: %v", err)
	}
}

func TestOutboxNeverReplacesAFileThatAppearsBeforeTheLink(t *testing.T) {
	w := newWorld(t)
	ob, err := w.open(t, w.out)
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()
	defer func() { hooks.beforeLink = nil }()
	secret := filepath.Join(w.root, "elsewhere.txt")
	os.WriteFile(secret, []byte("keep me"), 0o600)

	for name, c := range map[string]struct {
		plant  func(path string)
		reason string
		wrote  bool
	}{
		"other content":    {func(p string) { os.WriteFile(p, []byte("other"), 0o600) }, ReasonExistsDifferent, false},
		"the same content": {func(p string) { os.WriteFile(p, []byte("content"), 0o600) }, "", false},
		"a link":           {func(p string) { os.Symlink(secret, p) }, ReasonNotRegular, false},
	} {
		file := FileName("acme", "diff", t1, []byte(name), "md")
		path := filepath.Join(w.out, file)
		hooks.beforeLink = func() { c.plant(path) }
		wrote, err := ob.WriteOnce(file, []byte("content"))
		hooks.beforeLink = nil
		if c.reason == "" {
			if err != nil || wrote {
				t.Errorf("%s: %v %v", name, wrote, err)
			}
		} else {
			refusedWith(t, err, c.reason)
		}
		if got, _ := os.ReadFile(secret); string(got) != "keep me" {
			t.Errorf("%s: a link was followed: %q", name, got)
		}
		if got, _ := os.ReadFile(path); name == "other content" && string(got) != "other" {
			t.Errorf("%s: the file was replaced: %q", name, got)
		}
	}
	for _, e := range mustList(t, w.out) {
		if strings.HasPrefix(e, ".") {
			t.Errorf("a temporary file is left: %s", e)
		}
	}
}

func TestOutboxFolderSwappedBeforeItIsOpened(t *testing.T) {
	w := newWorld(t)
	other := filepath.Join(w.root, "other")
	os.Mkdir(other, 0o700)
	hooks.beforeOpenRoot = func() {
		os.Rename(w.out, filepath.Join(w.root, "moved"))
		os.Rename(other, w.out)
	}
	defer func() { hooks.beforeOpenRoot = nil }()
	_, err := w.open(t, w.out)
	refusedWith(t, err, ReasonFolderChanged)
}
