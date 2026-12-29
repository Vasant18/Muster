// Package walk reads files under one directory without ever following a
// link. Every path component is checked with lstat, every open is checked
// against that lstat, and every limit that stops the walk leaves a note.
package walk

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/muster/internal/model"
)

// Limits bound one walk. A zero field takes the default.
type Limits struct {
	MaxFile    int64 // bytes read from one file
	MaxEntries int   // entries read from one directory
	MaxDepth   int   // directory levels below the start
	MaxPath    int   // bytes in one relative path
}

// DefaultLimits are the limits the collector uses.
func DefaultLimits() Limits {
	return Limits{MaxFile: 2 << 20, MaxEntries: 5000, MaxDepth: 12, MaxPath: 4096}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxFile <= 0 {
		l.MaxFile = d.MaxFile
	}
	if l.MaxEntries <= 0 {
		l.MaxEntries = d.MaxEntries
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = d.MaxDepth
	}
	if l.MaxPath <= 0 {
		l.MaxPath = d.MaxPath
	}
	return l
}

// Type is what an entry is, from lstat.
type Type uint8

const (
	TypeOther Type = iota // FIFO, device, socket or anything else
	TypeRegular
	TypeDir
	TypeLink
)

// Entry describes one path as lstat saw it. UID is -1 when the platform does
// not report an owner.
type Entry struct {
	Path   string // slash-separated, relative to the walker root
	Type   Type
	Mode   fs.FileMode
	Size   int64
	UID    int
	Nlink  uint64
	MTime  time.Time
	Target string // link target, for links only; never followed
}

// Reasons a path is refused or a walk is cut short. Each one is also the
// Reason of the note left behind.
const (
	ReasonLink         = "link"
	ReasonNotRegular   = "not-regular"
	ReasonTooLarge     = "too-large"
	ReasonTooMany      = "too-many"
	ReasonTooDeep      = "too-deep"
	ReasonPathTooLong  = "path-too-long"
	ReasonBadPath      = "bad-path"
	ReasonChanged      = "changed"
	ReasonForeignOwner = "foreign-owner"
	ReasonUnreadable   = "unreadable"
)

// ErrRefused is wrapped by every refusal.
var ErrRefused = errors.New("walk: refused")

// RefusedError names why a path was refused. It never carries the path or
// any file content.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return "walk: refused: " + e.Reason }
func (e *RefusedError) Unwrap() error { return ErrRefused }

// Walker reads under one root. It is safe for use by one goroutine at a time;
// Notes may be read from any goroutine.
type Walker struct {
	root *os.Root
	lim  Limits
	uid  int

	// Owners, when not nil, are the accounts, as Windows SIDs, whose files may
	// be read. It has no use elsewhere, where Open takes the user id.
	Owners []string

	// OnOpen, when set, is called with the relative path of every file or
	// directory the walker opens. Tests use it as an open log.
	OnOpen func(rel string)

	mu    sync.Mutex
	notes []model.Note
}

// Open starts a walker at dir. When expectUID is 0 or more, files owned by
// anyone else are refused; this also refuses a hard link to another user's
// file.
func Open(dir string, lim Limits, expectUID int) (*Walker, error) {
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir() {
		return nil, &RefusedError{Reason: ReasonNotRegular}
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &Walker{root: r, lim: lim.withDefaults(), uid: expectUID}, nil
}

// Owner is the SID that owns the start directory, on Windows.
func (w *Walker) Owner() (string, error) {
	f, err := w.root.Open(".")
	if err != nil {
		return "", err
	}
	defer f.Close()
	return fileOwner(f)
}

// Close releases the root.
func (w *Walker) Close() error { return w.root.Close() }

// Limits returns the limits in force.
func (w *Walker) Limits() Limits { return w.lim }

// List returns the entries of the folder rel, in name order, without following
// a link or leaving a note; complete is false when some could not be listed.
func (w *Walker) List(rel string) (ents []Entry, complete bool) {
	w.mu.Lock()
	before := len(w.notes)
	w.mu.Unlock()
	err := w.Walk(rel, func(e Entry) error {
		ents = append(ents, e)
		if e.Type == TypeDir {
			return SkipDir
		}
		return nil
	})
	w.mu.Lock()
	defer w.mu.Unlock()
	complete = err == nil && len(w.notes) == before
	w.notes = w.notes[:before]
	return ents, complete
}

// Notes returns a copy of the notes left so far.
func (w *Walker) Notes() []model.Note {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.notes)
}

func (w *Walker) refuse(reason, rel string) error {
	rule := "MS-902"
	switch reason {
	case ReasonTooLarge, ReasonTooMany, ReasonTooDeep, ReasonPathTooLong:
		rule = "MS-900"
	}
	w.mu.Lock()
	w.notes = append(w.notes, model.Note{Rule: rule, Reason: reason, Path: model.T(rel)})
	w.mu.Unlock()
	return &RefusedError{Reason: reason}
}

// split checks a slash-separated relative path and returns its components.
// "." is the root itself and has no components.
func (w *Walker) split(rel string) ([]string, error) {
	if len(rel) > w.lim.MaxPath {
		return nil, w.refuse(ReasonPathTooLong, "")
	}
	if rel == "." {
		return nil, nil
	}
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsRune(rel, 0) {
		return nil, w.refuse(ReasonBadPath, "")
	}
	parts := strings.Split(rel, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, w.refuse(ReasonBadPath, "")
		}
		if os.PathSeparator == '\\' && (strings.ContainsAny(p, `\:`)) {
			return nil, w.refuse(ReasonBadPath, "")
		}
	}
	return parts, nil
}

func native(parts []string) string {
	if len(parts) == 0 {
		return "."
	}
	return filepath.Join(parts...)
}

// lstatPath lstats every component of rel and refuses a link anywhere in it.
// The final component may be a link; it is returned, not followed.
func (w *Walker) lstatPath(rel string) (Entry, fs.FileInfo, error) {
	parts, err := w.split(rel)
	if err != nil {
		return Entry{}, nil, err
	}
	for i := 1; i < len(parts); i++ {
		fi, err := w.root.Lstat(native(parts[:i]))
		if err != nil {
			return Entry{}, nil, w.lstatFailed(err, rel)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return Entry{}, nil, w.refuse(ReasonLink, rel)
		}
		if !fi.IsDir() {
			return Entry{}, nil, w.refuse(ReasonNotRegular, rel)
		}
	}
	fi, err := w.root.Lstat(native(parts))
	if err != nil {
		return Entry{}, nil, w.lstatFailed(err, rel)
	}
	return w.entry(rel, fi), fi, nil
}

// An absent path is bare fs.ErrNotExist: no note, and no path in the error.
func (w *Walker) lstatFailed(err error, rel string) error {
	if errors.Is(err, fs.ErrNotExist) {
		return fs.ErrNotExist
	}
	return w.refuse(ReasonUnreadable, rel)
}

func (w *Walker) entry(rel string, fi fs.FileInfo) Entry {
	e := Entry{Path: rel, Mode: fi.Mode(), Size: fi.Size(), MTime: fi.ModTime()}
	e.UID, e.Nlink = owner(fi)
	switch m := fi.Mode(); {
	case m&fs.ModeSymlink != 0:
		e.Type = TypeLink
		if t, err := w.root.Readlink(filepath.FromSlash(rel)); err == nil {
			e.Target = t
		}
	case m.IsRegular():
		e.Type = TypeRegular
	case m.IsDir():
		e.Type = TypeDir
	default:
		e.Type = TypeOther
	}
	return e
}

// Lstat describes rel without following a link at any component.
func (w *Walker) Lstat(rel string) (Entry, error) {
	e, _, err := w.lstatPath(rel)
	return e, err
}

// ReadFile reads a regular file of at most max bytes (the MaxFile limit when
// max is 0 or less). It refuses links, FIFOs, devices, directories, files of
// another owner, files over the limit, and a file that changed between the
// lstat and the open.
func (w *Walker) ReadFile(rel string, max int64) ([]byte, Entry, error) {
	if max <= 0 || max > w.lim.MaxFile {
		max = w.lim.MaxFile
	}
	e, lfi, err := w.lstatPath(rel)
	if err != nil {
		return nil, e, err
	}
	switch e.Type {
	case TypeLink:
		return nil, e, w.refuse(ReasonLink, rel)
	case TypeRegular:
	default:
		return nil, e, w.refuse(ReasonNotRegular, rel)
	}
	if w.uid >= 0 && e.UID >= 0 && e.UID != w.uid {
		return nil, e, w.refuse(ReasonForeignOwner, rel)
	}
	// With Owners, the owner is known only from the open file, and comes first.
	if w.Owners == nil && e.Size > max {
		return nil, e, w.refuse(ReasonTooLarge, rel)
	}
	if w.OnOpen != nil {
		w.OnOpen(rel)
	}
	f, err := w.root.OpenFile(filepath.FromSlash(rel), openFlags, 0)
	if err != nil {
		return nil, e, w.refuse(ReasonUnreadable, rel)
	}
	defer f.Close()
	ofi, err := f.Stat()
	if err != nil {
		return nil, e, w.refuse(ReasonUnreadable, rel)
	}
	// The root follows a link that was swapped in after the lstat; the
	// handle then names another file, and this check refuses it.
	if !os.SameFile(lfi, ofi) || !ofi.Mode().IsRegular() {
		return nil, e, w.refuse(ReasonChanged, rel)
	}
	if w.Owners != nil {
		sid, err := fileOwner(f)
		if err != nil {
			return nil, e, w.refuse(ReasonUnreadable, rel)
		}
		if !slices.Contains(w.Owners, sid) {
			return nil, e, w.refuse(ReasonForeignOwner, rel)
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, e, w.refuse(ReasonUnreadable, rel)
	}
	if int64(len(data)) > max {
		return nil, e, w.refuse(ReasonTooLarge, rel)
	}
	return data, e, nil
}

// SkipDir, returned by a walk function for a directory, skips its contents.
var SkipDir = fs.SkipDir

// Walk calls fn for every entry under rel, in name order, depth first. It
// never descends into a link, stops at the limits with a note, and checks
// each directory it opens against its lstat. A refused entry is noted and
// skipped; an error from fn stops the walk.
func (w *Walker) Walk(rel string, fn func(Entry) error) error {
	e, lfi, err := w.lstatPath(rel)
	if err != nil {
		return err
	}
	if e.Type != TypeDir {
		return w.refuse(ReasonNotRegular, rel)
	}
	return w.walkDir(rel, lfi, 0, fn)
}

func (w *Walker) walkDir(rel string, lfi fs.FileInfo, depth int, fn func(Entry) error) error {
	if w.OnOpen != nil {
		w.OnOpen(rel)
	}
	name := "."
	if rel != "." {
		name = filepath.FromSlash(rel)
	}
	f, err := w.root.OpenFile(name, openFlags, 0)
	if err != nil {
		w.refuse(ReasonUnreadable, rel)
		return nil
	}
	ofi, err := f.Stat()
	if err != nil || !os.SameFile(lfi, ofi) || !ofi.IsDir() {
		f.Close()
		w.refuse(ReasonChanged, rel)
		return nil
	}
	ents, err := w.readDir(f, rel)
	f.Close()
	if err != nil {
		w.refuse(ReasonUnreadable, rel)
		return nil
	}
	for _, de := range ents {
		child := de.Name()
		if rel != "." {
			child = rel + "/" + child
		}
		if len(child) > w.lim.MaxPath {
			w.refuse(ReasonPathTooLong, rel)
			continue
		}
		if strings.ContainsRune(de.Name(), '/') || (os.PathSeparator == '\\' && strings.ContainsAny(de.Name(), `\:`)) {
			w.refuse(ReasonBadPath, rel)
			continue
		}
		fi, err := de.Info()
		if err != nil {
			w.refuse(ReasonUnreadable, child)
			continue
		}
		ce := w.entry(child, fi)
		err = fn(ce)
		if ce.Type == TypeDir && errors.Is(err, SkipDir) {
			continue
		}
		if err != nil {
			return err
		}
		if ce.Type != TypeDir {
			continue
		}
		if depth+1 > w.lim.MaxDepth {
			w.refuse(ReasonTooDeep, child)
			continue
		}
		if err := w.walkDir(child, fi, depth+1, fn); err != nil {
			return err
		}
	}
	return nil
}

// readDir keeps the first MaxEntries names in name order, so a directory over
// the limit gives the same entries on every run. It stops reading after
// scanCap entries.
func (w *Walker) readDir(f *os.File, rel string) ([]fs.DirEntry, error) {
	byName := func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) }
	scanCap := 64 * w.lim.MaxEntries
	var ents []fs.DirEntry
	seen, over := 0, false
	for {
		batch, err := f.ReadDir(1024)
		seen += len(batch)
		ents = append(ents, batch...)
		if len(ents) > w.lim.MaxEntries {
			over = true
			slices.SortFunc(ents, byName)
			ents = ents[:w.lim.MaxEntries]
		}
		if errors.Is(err, io.EOF) || (err == nil && len(batch) == 0) {
			break
		}
		if err != nil {
			return nil, err
		}
		if seen > scanCap {
			break
		}
	}
	if over {
		w.refuse(ReasonTooMany, rel)
	}
	slices.SortFunc(ents, byName)
	return ents, nil
}
