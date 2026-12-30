package watch

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

// MaxFile is the largest file a run writes. A diff that is larger is refused
// and says its size; `muster diff --out` writes it anywhere.
const MaxFile = 32 << 20

// Reasons a folder or a file is refused.
const (
	ReasonFolderLink      = "folder-link"
	ReasonFolderNotDir    = "folder-not-directory"
	ReasonFolderLoose     = "folder-loose-mode"
	ReasonOtherTenant     = "folder-in-another-tenants-data"
	ReasonTenantData      = "folder-in-tenant-data"
	ReasonFolderChanged   = "folder-changed"
	ReasonExistsDifferent = "exists-with-other-content"
	ReasonNotRegular      = "not-regular"
	ReasonTooLarge        = "too-large"
	ReasonBadName         = "bad-name"
)

// ErrRefused is wrapped by every refusal; the command maps it to exit 3.
var ErrRefused = errors.New("watch: refused")

// RefusedError names why something was refused; it never carries content.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return "watch: refused: " + e.Reason }
func (e *RefusedError) Unwrap() error { return ErrRefused }

func refused(reason string) error { return &RefusedError{reason} }

// hooks let a test act in the gap between a check and its use.
var hooks struct{ beforeOpenRoot, beforeLink, beforeLock func() }

// Outbox is the folder a run writes its files to.
type Outbox struct{ root *os.Root }

// Close releases the folder.
func (o *Outbox) Close() error { return o.root.Close() }

// OpenOutbox opens dir for writing, creating it with mode 0700 when it is
// absent (its parent must exist). It refuses a folder that is a link, a folder
// that group or others can use, a folder in another tenant's data, and a
// folder in the tenant's own data other than its reports. home is MUSTER_HOME.
func OpenOutbox(dir, home, tenant string) (*Outbox, error) {
	if dir == "" {
		return nil, refused(ReasonFolderNotDir)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return nil, err
	}
	target := filepath.Join(parent, filepath.Base(abs))
	if err := checkPlace(target, home, tenant); err != nil {
		return nil, err
	}
	if err := os.Mkdir(target, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	fi, err := os.Lstat(target)
	if err != nil {
		return nil, err
	}
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		return nil, refused(ReasonFolderLink)
	case !fi.IsDir():
		return nil, refused(ReasonFolderNotDir)
	case runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0:
		return nil, refused(ReasonFolderLoose)
	}
	if hooks.beforeOpenRoot != nil {
		hooks.beforeOpenRoot()
	}
	r, err := os.OpenRoot(target)
	if err != nil {
		return nil, err
	}
	if rfi, err := r.Stat("."); err != nil || !os.SameFile(fi, rfi) {
		r.Close()
		return nil, refused(ReasonFolderChanged)
	}
	return &Outbox{root: r}, nil
}

// checkPlace refuses a folder in MUSTER_HOME/tenants unless it is the
// tenant's own reports folder or below it. It compares files, not spellings,
// so a different case on a case-insensitive file system does not get past it.
func checkPlace(target, home, tenant string) error {
	tenants, err := os.Stat(filepath.Join(home, "tenants"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	own, _ := os.Stat(filepath.Join(home, "tenants", tenant))
	reports, _ := os.Stat(filepath.Join(home, "tenants", tenant, "reports"))
	var chain []string
	for p := target; ; p = filepath.Dir(p) {
		chain = append(chain, p)
		if filepath.Dir(p) == p {
			break
		}
	}
	for i, p := range chain {
		fi, err := os.Stat(p)
		if err != nil || !os.SameFile(fi, tenants) {
			continue
		}
		if i == 0 {
			return refused(ReasonTenantData)
		}
		if tfi, err := os.Stat(chain[i-1]); err != nil || own == nil || !os.SameFile(tfi, own) {
			return refused(ReasonOtherTenant)
		}
		if i == 1 {
			return refused(ReasonTenantData)
		}
		if sfi, err := os.Stat(chain[i-2]); err != nil || reports == nil || !os.SameFile(sfi, reports) {
			return refused(ReasonTenantData)
		}
		return nil
	}
	return nil
}

// WriteOnce writes data under name and reports whether it wrote. It never
// replaces a file and never follows a link: the content goes to a new
// private temporary file, which is then linked to the name, and the link fails
// when the name is taken. A file already there with the same content is
// "nothing new" (false, no error); one with other content is refused.
func (o *Outbox) WriteOnce(name string, data []byte) (bool, error) {
	if !validName(name) {
		return false, refused(ReasonBadName)
	}
	if len(data) > MaxFile {
		return false, refused(ReasonTooLarge)
	}
	if same, err := o.sameAsExisting(name, data); err != nil || same {
		return false, err
	}
	var rnd [6]byte
	rand.Read(rnd[:])
	tmp := ".watch-" + hex.EncodeToString(rnd[:]) + ".tmp"
	f, err := o.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, err
	}
	defer o.root.Remove(tmp)
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		return false, err
	}
	if hooks.beforeLink != nil {
		hooks.beforeLink()
	}
	if err := o.root.Link(tmp, name); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			return false, err
		}
		// Another run took the name after the first look.
		same, err := o.sameAsExisting(name, data)
		if err == nil && !same {
			err = refused(ReasonExistsDifferent)
		}
		return false, err
	}
	return true, nil
}

// sameAsExisting reports whether name is taken by a regular file with this
// content. A name taken by anything else, or by other content, is refused.
func (o *Outbox) sameAsExisting(name string, data []byte) (bool, error) {
	fi, err := o.root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() {
		return false, refused(ReasonNotRegular)
	}
	f, err := o.root.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		return false, err
	}
	defer f.Close()
	if ofi, err := f.Stat(); err != nil || !os.SameFile(fi, ofi) {
		return false, refused(ReasonNotRegular)
	}
	have, err := io.ReadAll(io.LimitReader(f, int64(len(data))+1))
	if err != nil {
		return false, err
	}
	if !bytes.Equal(have, data) {
		return false, refused(ReasonExistsDifferent)
	}
	return true, nil
}
