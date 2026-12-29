// Package store keeps a tenant's snapshots. Each snapshot is written once,
// with mode 0400, under a name that carries its time and content digest,
// and is checked against that digest whenever it is read.
package store

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"
	"runtime"
	"slices"
	"time"

	"github.com/Vasant18/muster/internal/model"
)

// SchemaMajor is the newest snapshot major version this build reads.
const SchemaMajor = 1

// Limits on one snapshot.
const (
	MaxCompressed = 64 << 20
	MaxSnapshot   = 512 << 20
)

var namePattern = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}\.json\.gz$`)

// Reasons a snapshot is refused.
const (
	ReasonBadName    = "bad-name"
	ReasonNotRegular = "not-regular"
	ReasonLooseMode  = "loose-mode"
	ReasonTooLarge   = "too-large"
	ReasonCorrupt    = "corrupt"
	ReasonDigest     = "digest-mismatch"
	ReasonInvalid    = "invalid"
	ReasonTenant     = "wrong-tenant"
	ReasonNewer      = "newer-schema"
)

var (
	// ErrRefused is wrapped by every refusal; the command maps it to exit 3.
	ErrRefused = errors.New("store: refused")
	// ErrExists is returned when the snapshot is already stored.
	ErrExists = errors.New("store: snapshot already exists")
)

// RefusedError names why a snapshot was refused; it never carries content.
type RefusedError struct {
	Reason string
	Err    error // model.ErrNewerSchema for a newer major
}

func (e *RefusedError) Error() string {
	if e.Err != nil {
		return "store: refused: " + e.Reason + ": " + e.Err.Error()
	}
	return "store: refused: " + e.Reason
}

func (e *RefusedError) Unwrap() []error {
	if e.Err != nil {
		return []error{ErrRefused, e.Err}
	}
	return []error{ErrRefused}
}

func refused(reason string) error { return &RefusedError{Reason: reason} }

// Store is the snapshots directory of one tenant.
type Store struct {
	root   *os.Root
	tenant string
}

// New returns the store over root (the tenant's snapshots directory, from
// tenant.Sub) for the tenant slug.
func New(root *os.Root, tenant string) *Store { return &Store{root: root, tenant: tenant} }

type head struct {
	Schema  string `json:"schema"`
	Tenant  string `json:"tenant"`
	TakenAt string `json:"taken_at"`
}

func (s *Store) check(snapshot []byte) (head, error) {
	var h head
	// Unknown fields are fine here; the full schema belongs to census.
	// Duplicate names and invalid UTF-8 are not.
	if err := json.Unmarshal(snapshot, &h); err != nil {
		return h, refused(ReasonInvalid)
	}
	if _, err := model.CheckSchema(h.Schema, "snapshot", SchemaMajor); err != nil {
		if errors.Is(err, model.ErrNewerSchema) {
			return h, &RefusedError{Reason: ReasonNewer, Err: err}
		}
		return h, refused(ReasonInvalid)
	}
	if h.Tenant != s.tenant {
		return h, refused(ReasonTenant)
	}
	if _, err := time.Parse(time.RFC3339, h.TakenAt); err != nil {
		return h, refused(ReasonInvalid)
	}
	return h, nil
}

// Name returns the file name a snapshot is stored under.
func Name(takenAt time.Time, snapshot []byte) string {
	sum := sha256.Sum256(snapshot)
	return takenAt.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(sum[:])[:12] + ".json.gz"
}

// Write stores a snapshot and returns its file name. It never replaces a
// stored snapshot: a second write of the same name returns ErrExists.
func (s *Store) Write(snapshot []byte) (string, error) {
	if len(snapshot) > MaxSnapshot {
		return "", refused(ReasonTooLarge)
	}
	h, err := s.check(snapshot)
	if err != nil {
		return "", err
	}
	at, _ := time.Parse(time.RFC3339, h.TakenAt)
	name := Name(at, snapshot)
	var buf bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	gz.Write(snapshot)
	if err := gz.Close(); err != nil {
		return "", err
	}
	// Write a temporary file, then link it to the final name: the link
	// fails if the name exists, and a reader never sees a partial file.
	var rnd [6]byte
	rand.Read(rnd[:])
	tmp := ".tmp-" + hex.EncodeToString(rnd[:])
	f, err := s.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		return "", err
	}
	defer s.root.Remove(tmp)
	_, werr := f.Write(buf.Bytes())
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		return "", err
	}
	if err := s.root.Link(tmp, name); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return "", ErrExists
		}
		return "", err
	}
	return name, nil
}

// List returns the stored snapshot names, oldest first.
func (s *Store) List() ([]string, error) {
	f, err := s.root.OpenFile(".", openFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range names {
		if namePattern.MatchString(n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out, nil
}

// Latest returns the newest snapshot name, or "" when there is none.
func (s *Store) Latest() (string, error) {
	names, err := s.List()
	if err != nil || len(names) == 0 {
		return "", err
	}
	return names[len(names)-1], nil
}

// Read returns the snapshot JSON stored under name after checking that it is
// a private regular file, that its content matches the digest in its name,
// and that it belongs to this tenant.
func (s *Store) Read(name string) ([]byte, error) {
	return s.ReadLimit(name, MaxCompressed, MaxSnapshot)
}

// ReadLimit is Read with lower limits on the stored and the unpacked size, for
// a caller that reads many tenants. A snapshot over either is refused as too
// large.
func (s *Store) ReadLimit(name string, maxCompressed, maxSnapshot int64) ([]byte, error) {
	if !namePattern.MatchString(name) {
		return nil, refused(ReasonBadName)
	}
	lfi, err := s.root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !lfi.Mode().IsRegular() {
		return nil, refused(ReasonNotRegular)
	}
	if runtime.GOOS != "windows" && lfi.Mode().Perm()&0o077 != 0 {
		return nil, refused(ReasonLooseMode)
	}
	if lfi.Size() > min(maxCompressed, MaxCompressed) {
		return nil, refused(ReasonTooLarge)
	}
	f, err := s.root.OpenFile(name, openFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ofi, err := f.Stat()
	if err != nil || !os.SameFile(lfi, ofi) || !ofi.Mode().IsRegular() {
		return nil, refused(ReasonNotRegular)
	}
	gz, err := gzip.NewReader(io.LimitReader(f, min(maxCompressed, MaxCompressed)))
	if err != nil {
		return nil, refused(ReasonCorrupt)
	}
	limit := min(maxSnapshot, MaxSnapshot)
	data, err := io.ReadAll(io.LimitReader(gz, limit+1))
	if err != nil {
		return nil, refused(ReasonCorrupt)
	}
	if int64(len(data)) > limit {
		return nil, refused(ReasonTooLarge)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:])[:12] != name[17:29] {
		return nil, refused(ReasonDigest)
	}
	h, err := s.check(data)
	if err != nil {
		return nil, err
	}
	at, _ := time.Parse(time.RFC3339, h.TakenAt)
	if Name(at, data) != name {
		return nil, refused(ReasonDigest)
	}
	return data, nil
}
