package store

import (
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/tenant"
)

func open(t *testing.T) (*Store, string) {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	h, err := tenant.OpenHome(home)
	if err != nil {
		t.Fatal(err)
	}
	tn, err := h.Create("acme", "Acme", clock.Fixed{T: time.Unix(0, 0)})
	if err != nil {
		t.Fatal(err)
	}
	r, err := tn.Sub("snapshots")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(); tn.Close(); h.Close() })
	return New(r, "acme"), filepath.Join(home, "tenants", "acme", "snapshots")
}

func snap(tenant, at string) []byte {
	return []byte(`{"schema":"muster.snapshot/1.0","tenant":"` + tenant + `","taken_at":"` + at + `","records":[]}`)
}

func reasonOf(err error) string {
	var re *RefusedError
	if errors.As(err, &re) {
		return re.Reason
	}
	return ""
}

func TestSnapshotWrittenOnce(t *testing.T) {
	s, dir := open(t)
	data := snap("acme", "2027-01-08T10:00:00Z")
	name, err := s.Write(data)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(name, "20270108T100000Z-") {
		t.Errorf("name %q", name)
	}
	fi, _ := os.Lstat(filepath.Join(dir, name))
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o400 {
		t.Errorf("mode %v", fi.Mode())
	}
	if _, err := s.Write(data); !errors.Is(err, ErrExists) {
		t.Errorf("second write: %v", err)
	}
	got, err := s.Read(name)
	if err != nil || !bytes.Equal(got, data) {
		t.Errorf("read back: %v", err)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Errorf("left temporary files: %d entries", len(ents))
	}
}

func TestSnapshotTamperRefused(t *testing.T) {
	s, dir := open(t)
	name, err := s.Write(snap("acme", "2027-01-08T10:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Write(snap("acme", "2027-01-08T10:00:01Z"))
	gz.Close()
	os.Chmod(p, 0o600)
	os.WriteFile(p, buf.Bytes(), 0o600)
	os.Chmod(p, 0o400)
	if _, err := s.Read(name); reasonOf(err) != ReasonDigest {
		t.Errorf("edited snapshot: %v", err)
	}
	os.Chmod(p, 0o600)
	os.WriteFile(p, []byte("not gzip"), 0o600)
	if _, err := s.Read(name); reasonOf(err) != ReasonCorrupt {
		t.Errorf("corrupt snapshot: %v", err)
	}
	if runtime.GOOS != "windows" {
		os.Chmod(p, 0o644)
		if _, err := s.Read(name); reasonOf(err) != ReasonLooseMode {
			t.Errorf("loose snapshot: %v", err)
		}
	}
}

func TestSnapshotRefusals(t *testing.T) {
	s, dir := open(t)
	if _, err := s.Write(snap("other", "2027-01-08T10:00:00Z")); reasonOf(err) != ReasonTenant {
		t.Errorf("other tenant: %v", err)
	}
	_, err := s.Write([]byte(`{"schema":"muster.snapshot/2.0","tenant":"acme","taken_at":"2027-01-08T10:00:00Z"}`))
	if reasonOf(err) != ReasonNewer || !errors.Is(err, model.ErrNewerSchema) {
		t.Errorf("newer major: %v", err)
	}
	for _, bad := range []string{`{}`, `{"schema":"muster.bundle/1.0","tenant":"acme","taken_at":"2027-01-08T10:00:00Z"}`,
		`{"schema":"muster.snapshot/1.0","tenant":"acme","tenant":"acme","taken_at":"2027-01-08T10:00:00Z"}`,
		`{"schema":"muster.snapshot/1.0","tenant":"acme","taken_at":"yesterday"}`} {
		if _, err := s.Write([]byte(bad)); reasonOf(err) != ReasonInvalid {
			t.Errorf("%s: %v", bad, err)
		}
	}
	name, _ := s.Write(snap("acme", "2027-01-08T10:00:00Z"))
	for _, bad := range []string{"../tenant.toml", "/etc/passwd", name + "/x", strings.ToUpper(name)} {
		if _, err := s.Read(bad); reasonOf(err) != ReasonBadName {
			t.Errorf("Read(%q) = %v", bad, err)
		}
	}
	link := "20270109T100000Z-000000000000.json.gz"
	os.Symlink(name, filepath.Join(dir, link))
	if _, err := s.Read(link); reasonOf(err) != ReasonNotRegular {
		t.Errorf("link: %v", err)
	}
	// A snapshot renamed to another time no longer matches its name.
	moved := "20270101T000000Z-" + name[17:]
	os.Link(filepath.Join(dir, name), filepath.Join(dir, moved))
	if _, err := s.Read(moved); reasonOf(err) != ReasonDigest {
		t.Errorf("renamed: %v", err)
	}
}

func TestLatest(t *testing.T) {
	s, _ := open(t)
	if n, err := s.Latest(); n != "" || err != nil {
		t.Errorf("empty store: %q, %v", n, err)
	}
	s.Write(snap("acme", "2027-01-08T10:00:00Z"))
	want, _ := s.Write(snap("acme", "2027-02-08T10:00:00Z"))
	s.Write(snap("acme", "2027-01-20T10:00:00Z"))
	if n, _ := s.Latest(); n != want {
		t.Errorf("latest %q, want %q", n, want)
	}
	if l, _ := s.List(); len(l) != 3 {
		t.Errorf("list %v", l)
	}
}

func TestReadLimitRefusesLargeSnapshot(t *testing.T) {
	s, _ := open(t)
	data := []byte(`{"schema":"muster.snapshot/1.0","tenant":"acme","taken_at":"2027-01-08T10:00:00Z","records":[],"pad":"` +
		strings.Repeat("a", 4096) + `"}`)
	name, err := s.Write(data)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.ReadLimit(name, MaxCompressed, int64(len(data))); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("at the limit: %v", err)
	}
	if _, err := s.ReadLimit(name, MaxCompressed, int64(len(data))-1); reasonOf(err) != ReasonTooLarge {
		t.Errorf("one byte over: %v", err)
	}
	if _, err := s.ReadLimit(name, 10, MaxSnapshot); reasonOf(err) != ReasonTooLarge {
		t.Errorf("compressed over: %v", err)
	}
}
