package watch

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func lockDir(t *testing.T) *os.Root {
	t.Helper()
	r, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func TestLockRefusesAnOverlappingRun(t *testing.T) {
	r := lockDir(t)
	first, err := Acquire(r)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := Acquire(r); !errors.Is(err, ErrBusy) || second != nil {
		t.Fatalf("a second run got the lock: %v", err)
	}
	if err := first.Release(); err != nil {
		t.Fatal(err)
	}
	again, err := Acquire(r)
	if err != nil {
		t.Fatalf("the lock was not released: %v", err)
	}
	again.Release()
	if err := again.Release(); err != nil {
		t.Errorf("a second release: %v", err)
	}
}

func TestLockIsPerFolder(t *testing.T) {
	a, b := lockDir(t), lockDir(t)
	la, err := Acquire(a)
	if err != nil {
		t.Fatal(err)
	}
	defer la.Release()
	lb, err := Acquire(b)
	if err != nil {
		t.Fatalf("another tenant's lock is held: %v", err)
	}
	lb.Release()
}

func TestLockFileIsPrivateAndEmpty(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("modes are checked on macOS and Linux")
	}
	r := lockDir(t)
	l, err := Acquire(r)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	fi, err := r.Stat(lockName)
	if err != nil || fi.Mode().Perm() != 0o600 || fi.Size() != 0 {
		t.Errorf("%v %v", fi, err)
	}
}

func TestLockRefusesALinkAndAFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links are checked on macOS and Linux")
	}
	dir := t.TempDir()
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	target := filepath.Join(dir, "target")
	os.WriteFile(target, []byte("keep"), 0o600)
	os.Symlink("target", filepath.Join(dir, lockName))
	if l, err := Acquire(r); err == nil {
		l.Release()
		t.Error("a link was taken as the lock file")
	}
	if got, _ := os.ReadFile(target); string(got) != "keep" {
		t.Errorf("the target of a link now holds %q", got)
	}
	os.Remove(filepath.Join(dir, lockName))
	os.Mkdir(filepath.Join(dir, lockName), 0o700)
	if l, err := Acquire(r); err == nil {
		l.Release()
		t.Error("a folder was taken as the lock file")
	}
}

func TestLockMakesNothingThroughADanglingLink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links are checked on macOS and Linux")
	}
	dir := t.TempDir()
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	os.Symlink("target", filepath.Join(dir, lockName))
	if l, err := Acquire(r); err == nil {
		l.Release()
		t.Error("a dangling link was taken as the lock file")
	}
	if _, err := os.Lstat(filepath.Join(dir, "target")); err == nil {
		t.Error("a file was made at the target of the link")
	}
}

func TestLockRefusesALinkThatAppearsBeforeTheOpen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links are checked on macOS and Linux")
	}
	dir := t.TempDir()
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	os.WriteFile(filepath.Join(dir, "target"), nil, 0o600)
	hooks.beforeLock = func() { os.Symlink("target", filepath.Join(dir, lockName)) }
	defer func() { hooks.beforeLock = nil }()
	if l, err := Acquire(r); err == nil {
		l.Release()
		t.Error("a link that appeared before the open was taken as the lock file")
	}
}
