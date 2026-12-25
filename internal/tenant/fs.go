package tenant

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// checkName splits a slash-separated name relative to a tenant and refuses
// anything that could leave it.
func checkName(name string) ([]string, error) {
	if name == "" || len(name) > 1024 || strings.HasPrefix(name, "/") || strings.ContainsRune(name, 0) {
		return nil, refused(ReasonOutside)
	}
	parts := strings.Split(name, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." || strings.ContainsAny(p, `\:`) {
			return nil, refused(ReasonOutside)
		}
	}
	return parts, nil
}

// lstatChain lstats every component of name under r and refuses a link at
// any of them.
func lstatChain(r *os.Root, name string) (fs.FileInfo, error) {
	parts, err := checkName(name)
	if err != nil {
		return nil, err
	}
	var fi fs.FileInfo
	for i := range parts {
		fi, err = r.Lstat(filepath.Join(parts[:i+1]...))
		if err != nil {
			return nil, err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return nil, refused(ReasonLink)
		}
		if i < len(parts)-1 && !fi.IsDir() {
			return nil, refused(ReasonNotRegular)
		}
	}
	return fi, nil
}

// private refuses a file or directory that group or others can use.
func private(fi fs.FileInfo) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return ErrLooseMode
	}
	return nil
}

// readConfined reads a private regular file of at most max bytes under r.
func readConfined(r *os.Root, name string, max int64) ([]byte, error) {
	lfi, err := lstatChain(r, name)
	if err != nil {
		return nil, err
	}
	if !lfi.Mode().IsRegular() {
		return nil, refused(ReasonNotRegular)
	}
	if err := private(lfi); err != nil {
		return nil, err
	}
	// A second name could be another tenant's file linked in.
	if hardLinked(lfi) {
		return nil, refused(ReasonHardLink)
	}
	if lfi.Size() > max {
		return nil, refused(ReasonTooLarge)
	}
	f, err := r.OpenFile(filepath.FromSlash(name), openFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ofi, err := f.Stat()
	if err != nil || !os.SameFile(lfi, ofi) || !ofi.Mode().IsRegular() {
		return nil, refused(ReasonChanged)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, refused(ReasonTooLarge)
	}
	return data, nil
}

// createOnce creates name under r with mode perm and fails if it exists.
func createOnce(r *os.Root, name string, data []byte, perm fs.FileMode) error {
	if _, err := checkName(name); err != nil {
		return err
	}
	f, err := r.OpenFile(filepath.FromSlash(name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return ErrExists
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		r.Remove(filepath.FromSlash(name))
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// replace writes name under r through a temporary file and a rename, so a
// reader sees the old or the new content, never a mix.
func replace(r *os.Root, name string, data []byte, perm fs.FileMode) error {
	parts, err := checkName(name)
	if err != nil {
		return err
	}
	if fi, err := lstatChain(r, name); err == nil && !fi.Mode().IsRegular() {
		return refused(ReasonNotRegular)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var rnd [6]byte
	rand.Read(rnd[:])
	parts[len(parts)-1] = "." + parts[len(parts)-1] + ".tmp-" + hex.EncodeToString(rnd[:])
	tmp := strings.Join(parts, "/")
	if err := createOnce(r, tmp, data, perm); err != nil {
		return err
	}
	if err := r.Rename(filepath.FromSlash(tmp), filepath.FromSlash(name)); err != nil {
		r.Remove(filepath.FromSlash(tmp))
		return err
	}
	return nil
}

// mkdirPrivate makes a 0700 directory, or checks an existing one is a
// private directory and not a link.
func mkdirPrivate(r *os.Root, name string) error {
	if _, err := checkName(name); err != nil {
		return err
	}
	err := r.Mkdir(filepath.FromSlash(name), 0o700)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := lstatChain(r, name)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return refused(ReasonNotRegular)
	}
	return private(fi)
}
