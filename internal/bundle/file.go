package bundle

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
)

var namePattern = regexp.MustCompile(`^[a-z0-9-]{1,40}-[a-z0-9-]{1,40}-[0-9]{8}T[0-9]{6}Z\.muster\.tgz$`)

// ValidName reports whether name is a bundle file name Name could produce.
func ValidName(name string) bool { return namePattern.MatchString(name) }

// Sidecar returns the .sha256 file body: the digest and the name, in the
// format sha256sum and shasum -c read.
func Sidecar(sum, name string) []byte { return []byte(sum + "  " + name + "\n") }

// Save writes the bundle and its .sha256 into dir with mode 0600. It never
// replaces an existing file.
func Save(dir, name string, tgz []byte, sum string) error {
	if !ValidName(name) {
		return refused(ReasonBadName, -1)
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer r.Close()
	if err := create(r, name, tgz); err != nil {
		return err
	}
	return create(r, name+".sha256", Sidecar(sum, name))
}

func create(r *os.Root, name string, b []byte) error {
	f, err := r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ReadFile reads the bundle at path. It refuses a link or anything but a regular
// file, and when path.sha256 is present it must hold the bundle's digest.
// Checked reports whether a .sha256 file was found and matched.
func ReadFile(path string, lim Limits) (b *Bundle, checked bool, err error) {
	lim = lim.withDefaults()
	data, err := readRegular(path, lim.MaxTotal)
	if err != nil {
		return nil, false, err
	}
	b, err = Read(bytes.NewReader(data), lim)
	if err != nil {
		return nil, false, err
	}
	side, err := readRegular(path+".sha256", 256)
	if errors.Is(err, fs.ErrNotExist) {
		return b, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	want := side
	if i := bytes.IndexAny(side, " \n"); i >= 0 {
		want = side[:i]
	}
	if _, herr := hex.DecodeString(string(want)); herr != nil || len(want) != 64 ||
		string(bytes.ToLower(want)) != b.SHA256 {
		return nil, false, refused(ReasonDigestMismatch, -1)
	}
	return b, true, nil
}

// readRegular reads at most max bytes from a regular file, refusing a link at
// the final component and a file swapped between the lstat and the open.
func readRegular(path string, max int64) ([]byte, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		return nil, refused(ReasonUnreadable, -1)
	}
	if !lfi.Mode().IsRegular() {
		return nil, refused(ReasonNotRegular, -1)
	}
	if lfi.Size() > max {
		return nil, refused(ReasonTotalSize, -1)
	}
	f, err := os.OpenFile(filepath.Clean(path), openFlags, 0)
	if err != nil {
		return nil, refused(ReasonUnreadable, -1)
	}
	defer f.Close()
	ofi, err := f.Stat()
	if err != nil || !os.SameFile(lfi, ofi) || !ofi.Mode().IsRegular() {
		return nil, refused(ReasonNotRegular, -1)
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, refused(ReasonUnreadable, -1)
	}
	if int64(len(data)) > max {
		return nil, refused(ReasonTotalSize, -1)
	}
	return data, nil
}
