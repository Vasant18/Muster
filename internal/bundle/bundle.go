// Package bundle writes and reads the .muster.tgz a collector produces.
// Reading is bounded: every refusal is a RefusedError that names the reason
// and never carries member content.
package bundle

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/model"
)

const (
	maxFilesSchema = 20000
	maxFileSchema  = 8 << 20
)

// Limits bound a read. A zero field takes the default from formats.md.
type Limits struct {
	MaxMember   int64 // bytes in one member other than the manifest
	MaxMembers  int   // files/ members
	MaxTotal    int64 // decompressed bytes in the whole bundle
	MaxManifest int64 // bytes in bundle.json
	MaxRatio    int64 // decompressed bytes per compressed byte
	RatioFloor  int64 // decompressed bytes before the ratio is checked
}

// DefaultLimits are the limits import uses.
func DefaultLimits() Limits {
	return Limits{
		MaxMember:   maxFileSchema,
		MaxMembers:  maxFilesSchema,
		MaxTotal:    512 << 20,
		MaxManifest: 16 << 20,
		MaxRatio:    100,
		RatioFloor:  1 << 20,
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxMember <= 0 {
		l.MaxMember = d.MaxMember
	}
	if l.MaxMembers <= 0 {
		l.MaxMembers = d.MaxMembers
	}
	if l.MaxTotal <= 0 {
		l.MaxTotal = d.MaxTotal
	}
	if l.MaxManifest <= 0 {
		l.MaxManifest = d.MaxManifest
	}
	if l.MaxRatio <= 0 {
		l.MaxRatio = d.MaxRatio
	}
	if l.RatioFloor <= 0 {
		l.RatioFloor = d.RatioFloor
	}
	return l
}

// Reasons a bundle is refused.
const (
	ReasonNotGzip         = "not-gzip"
	ReasonTrailingData    = "trailing-data"
	ReasonRatio           = "compression-ratio"
	ReasonTotalSize       = "total-size"
	ReasonTooManyMembers  = "too-many-members"
	ReasonMemberType      = "member-not-regular"
	ReasonMemberName      = "unexpected-member"
	ReasonMissingMember   = "missing-member"
	ReasonMemberSize      = "member-size"
	ReasonManifestSize    = "manifest-size"
	ReasonManifestInvalid = "manifest-invalid"
	ReasonNewerSchema     = "newer-schema"
	ReasonFileDigest      = "file-digest"
	ReasonDigestMismatch  = "digest-mismatch"
	ReasonNotRegular      = "not-regular"
	ReasonBadName         = "bad-name"
	ReasonUnreadable      = "unreadable"
)

// ErrRefused is wrapped by every refusal; the command maps it to exit code 3.
var ErrRefused = errors.New("bundle: refused")

// RefusedError says why a bundle was refused. Member is the 0-based member
// position when one is to blame, else -1.
type RefusedError struct {
	Reason string
	Member int
	// Detail is the numbers behind a limit, never a name or content.
	Detail string
	Err    error // model.ErrNewerSchema for a newer major; never content
}

func (e *RefusedError) Error() string {
	s := "bundle: refused: " + e.Reason
	if e.Member >= 0 {
		s += fmt.Sprintf(" (member %d)", e.Member)
	}
	if e.Detail != "" {
		s += " (" + e.Detail + ")"
	}
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}

func (e *RefusedError) Unwrap() []error {
	if e.Err != nil {
		return []error{ErrRefused, e.Err}
	}
	return []error{ErrRefused}
}

func refused(reason string, member int) error {
	return &RefusedError{Reason: reason, Member: member}
}

func refusedAt(reason, format string, args ...any) error {
	return &RefusedError{Reason: reason, Member: -1, Detail: fmt.Sprintf(format, args...)}
}

func memberName(i int) string {
	switch i {
	case 0:
		return "bundle.json"
	case 1:
		return "notes.txt"
	}
	return fmt.Sprintf("files/%06d", i-1)
}

// Write writes a bundle to w and returns the hex SHA-256 of what it wrote.
// It fills in each file's N, SHA256 and Size from files, which holds the
// redacted contents in manifest order. The same input gives the same bytes.
func Write(w io.Writer, m Manifest, notes []byte, files [][]byte) (string, error) {
	return write(w, m, notes, files, false)
}

// WriteReadable is Write for a bundle that Read is sure to accept: it is packed
// less tightly when its ratio would be refused, as very many alike paths make
// it, and nothing is written when a limit is passed.
func WriteReadable(w io.Writer, m Manifest, notes []byte, files [][]byte) (string, error) {
	return writeWithin(w, m, notes, files, DefaultLimits())
}

func writeWithin(w io.Writer, m Manifest, notes []byte, files [][]byte, lim Limits) (string, error) {
	var out bytes.Buffer
	sum, err := write(&out, m, notes, files, true)
	if err != nil {
		return "", err
	}
	if _, err := Read(bytes.NewReader(out.Bytes()), lim); err != nil {
		return "", fmt.Errorf("bundle: import would refuse it: %w", err)
	}
	if _, err := w.Write(out.Bytes()); err != nil {
		return "", err
	}
	return sum, nil
}

func write(w io.Writer, m Manifest, notes []byte, files [][]byte, readable bool) (string, error) {
	if len(files) != len(m.Files) {
		return "", errors.New("bundle: files and manifest entries differ in number")
	}
	if m.Schema == "" {
		m.Schema = Schema
	}
	m.Files = append([]File(nil), m.Files...)
	for i, b := range files {
		sum := sha256.Sum256(b)
		m.Files[i].N = i + 1
		m.Files[i].SHA256 = hex.EncodeToString(sum[:])
		m.Files[i].Size = int64(len(b))
	}
	if m.Files == nil {
		m.Files = []File{}
	}
	if m.Skipped == nil {
		m.Skipped = []Skipped{}
	}
	if !m.check(DefaultLimits()) {
		return "", errors.New("bundle: manifest does not match the schema")
	}
	at, _ := time.Parse(time.RFC3339, m.CollectedAt)
	mj, err := json.Marshal(m, json.Deterministic(true))
	if err != nil {
		return "", err
	}
	// Read refuses a larger one, so it must not be reported as written.
	if int64(len(mj))+1 > DefaultLimits().MaxManifest {
		return "", errors.New("bundle: the manifest is over the size a bundle may have")
	}
	members := append([][]byte{append(mj, '\n'), notes}, files...)
	out, err := packMembers(members, at, gzip.BestCompression)
	if err == nil && readable && packsTooWell(out) {
		out, err = packMembers(members, at, gzip.HuffmanOnly)
	}
	if err != nil {
		return "", err
	}
	if _, err := w.Write(out); err != nil {
		return "", err
	}
	sum := sha256.Sum256(out)
	return hex.EncodeToString(sum[:]), nil
}

// packMembers writes the members, in order, as a gzipped tar.
func packMembers(members [][]byte, at time.Time, level int) ([]byte, error) {
	var out bytes.Buffer
	gz, err := gzip.NewWriterLevel(&out, level)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(gz)
	for i, b := range members {
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     memberName(i),
			Size:     int64(len(b)),
			Mode:     0o400,
			ModTime:  at.UTC().Truncate(time.Second),
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write(b); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// packsTooWell says that Read would refuse the bundle for its ratio.
func packsTooWell(tgz []byte) bool {
	in := &countingHash{r: bytes.NewReader(tgz), h: sha256.New()}
	gz, err := gzip.NewReader(bufio.NewReader(in))
	if err != nil {
		return false
	}
	g := &guard{r: gz, in: in, lim: DefaultLimits()}
	_, err = io.CopyBuffer(struct{ io.Writer }{io.Discard}, g, make([]byte, 512))
	return err != nil
}

// Bundle is a bundle that passed every check.
type Bundle struct {
	Manifest Manifest
	Notes    model.Text
	Files    [][]byte // Files[i] is the content of Manifest.Files[i]
	SHA256   string   // hex digest of the whole .muster.tgz
	// Unknown lists top-level manifest fields this build does not know; only
	// a newer minor version may have them.
	Unknown []model.Text
}

type countingHash struct {
	r io.Reader
	h hash.Hash
	n int64
}

func (c *countingHash) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	c.h.Write(p[:n])
	return n, err
}

// guard counts decompressed bytes and stops at the total and ratio limits.
type guard struct {
	r    io.Reader
	in   *countingHash
	lim  Limits
	n    int64
	fail error
}

func (g *guard) Read(p []byte) (int, error) {
	if g.fail != nil {
		return 0, g.fail
	}
	n, err := g.r.Read(p)
	g.n += int64(n)
	switch {
	case g.n > g.lim.MaxTotal:
		g.fail = refusedAt(ReasonTotalSize, "over %d bytes unpacked, limit %d", g.lim.MaxTotal, g.lim.MaxTotal)
	case g.n > g.lim.RatioFloor && g.n > g.lim.MaxRatio*max(g.in.n, 1):
		g.fail = refusedAt(ReasonRatio, "%d bytes unpacked from %d read, limit %d to 1", g.n, g.in.n, g.lim.MaxRatio)
	}
	if g.fail != nil {
		return 0, g.fail
	}
	return n, err
}

// Read reads and checks a whole bundle from r. It reads r to the end so the
// digest covers every byte.
func Read(r io.Reader, lim Limits) (*Bundle, error) {
	lim = lim.withDefaults()
	in := &countingHash{r: r, h: sha256.New()}
	br := bufio.NewReader(in)
	gz, err := gzip.NewReader(br)
	if err != nil {
		return nil, refused(ReasonNotGzip, -1)
	}
	gz.Multistream(false)
	g := &guard{r: gz, in: in, lim: lim}
	b, err := readTar(tar.NewReader(g), lim)
	if err != nil {
		if g.fail != nil {
			return nil, g.fail
		}
		return nil, err
	}
	// The tar end marker may be followed by zero padding, nothing else.
	if err := zeros(g); err != nil {
		return nil, err
	}
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		return nil, refused(ReasonTrailingData, -1)
	}
	b.SHA256 = hex.EncodeToString(in.h.Sum(nil))
	return b, nil
}

func zeros(g *guard) error {
	buf := make([]byte, 32<<10)
	for {
		n, err := g.Read(buf)
		if bytes.ContainsFunc(buf[:n], func(r rune) bool { return r != 0 }) {
			return refused(ReasonTrailingData, -1)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			if g.fail != nil {
				return g.fail
			}
			return refused(ReasonNotGzip, -1)
		}
	}
}

func readTar(tr *tar.Reader, lim Limits) (*Bundle, error) {
	b := &Bundle{}
	for i := 0; ; i++ {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			if i < 2 || (i-2) < len(b.Manifest.Files) {
				return nil, refused(ReasonMissingMember, i)
			}
			return b, nil
		}
		if err != nil {
			return nil, refused(ReasonNotGzip, i)
		}
		if i >= 2 && i-2 >= len(b.Manifest.Files) {
			if i-2 >= lim.MaxMembers {
				return nil, refused(ReasonTooManyMembers, i)
			}
			return nil, refused(ReasonMemberName, i)
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, refused(ReasonMemberType, i)
		}
		if hdr.Name != memberName(i) {
			return nil, refused(ReasonMemberName, i)
		}
		max := lim.MaxMember
		switch {
		case i == 0:
			max = lim.MaxManifest
		case i >= 2:
			max = min(max, b.Manifest.Files[i-2].Size)
		}
		if hdr.Size < 0 || hdr.Size > max {
			if i == 0 {
				return nil, refused(ReasonManifestSize, i)
			}
			return nil, refused(ReasonMemberSize, i)
		}
		data, err := io.ReadAll(io.LimitReader(tr, hdr.Size))
		if err != nil || int64(len(data)) != hdr.Size {
			return nil, refused(ReasonNotGzip, i)
		}
		switch {
		case i == 0:
			if err := decodeManifest(data, lim, b); err != nil {
				return nil, err
			}
		case i == 1:
			b.Notes = model.T(string(data))
		default:
			f := b.Manifest.Files[i-2]
			sum := sha256.Sum256(data)
			if int64(len(data)) != f.Size || hex.EncodeToString(sum[:]) != f.SHA256 {
				return nil, refused(ReasonFileDigest, i)
			}
			b.Files = append(b.Files, data)
		}
	}
}

func decodeManifest(data []byte, lim Limits, b *Bundle) error {
	// Duplicate names, invalid UTF-8 and trailing values are refused here.
	var top map[string]jsontext.Value
	if err := json.Unmarshal(data, &top); err != nil {
		return refused(ReasonManifestInvalid, 0)
	}
	var head struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(top["schema"], &head.Schema); err != nil {
		return refused(ReasonManifestInvalid, 0)
	}
	sc, err := model.CheckSchema(head.Schema, "bundle", SchemaMajor)
	if errors.Is(err, model.ErrNewerSchema) {
		return &RefusedError{Reason: ReasonNewerSchema, Member: 0, Err: err}
	}
	if err != nil {
		return refused(ReasonManifestInvalid, 0)
	}
	newerMinor := sc.Minor > SchemaMinor
	err = json.Unmarshal(data, &b.Manifest, json.RejectUnknownMembers(!newerMinor))
	if err != nil {
		return refused(ReasonManifestInvalid, 0)
	}
	if !b.Manifest.check(lim) {
		return refused(ReasonManifestInvalid, 0)
	}
	if newerMinor {
		known := knownTop()
		for k := range top {
			if !known[k] {
				b.Unknown = append(b.Unknown, model.T(k))
			}
		}
	}
	return nil
}

func knownTop() map[string]bool {
	var m map[string]jsontext.Value
	full := Manifest{BundleKind: "x", CollectionKeyID: "x", Repo: &Repo{},
		Links: []Link{{}}, CredentialFiles: []CredentialFile{{}}, Processes: []model.Text{model.T("x")}}
	j, _ := json.Marshal(full)
	json.Unmarshal(j, &m)
	known := map[string]bool{}
	for k := range m {
		known[k] = true
	}
	return known
}

// Name returns the file name for a bundle: tenant, a hint built from the
// host name, and the UTC collection time.
func Name(tenant, hostHint string, at time.Time) string {
	var sb strings.Builder
	dash := false
	for _, r := range strings.ToLower(hostHint) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			sb.WriteRune(r)
			dash = false
		} else if !dash && sb.Len() > 0 {
			sb.WriteByte('-')
			dash = true
		}
		if sb.Len() >= 40 {
			break
		}
	}
	hint := strings.Trim(sb.String(), "-")
	if hint == "" {
		hint = "host"
	}
	return tenant + "-" + hint + "-" + at.UTC().Format("20060102T150405Z") + ".muster.tgz"
}
