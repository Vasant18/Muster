package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/schemacheck"
)

func sample() (Manifest, []byte, [][]byte) {
	uid, orig := 501, int64(40)
	m := Manifest{
		Tenant:          "acme",
		BundleKind:      "host",
		Collector:       Collector{Kind: "binary", Version: model.T("0.1.0"), Catalog: model.T("2026.12.1"), Redaction: model.T("textual+structural/1")},
		CollectionKeyID: "9c41a7d03e5b8f21",
		CollectedAt:     "2027-01-08T09:12:44Z",
		Host:            Host{Hostname: model.T("alice-mbp"), OS: "darwin", Arch: model.T("arm64"), Users: model.Texts("alice"), RanAs: model.T("alice")},
		Limits:          ManifestLimits{MaxFile: 2 << 20, MaxFiles: 5000, MaxDepth: 12},
		Files: []File{
			{Path: model.T("~alice/.claude/settings.json"), Kind: "claude-code/settings", Scope: "user", User: model.T("alice"), Mode: "0644", UID: &uid, OrigSize: &orig, MTime: "2027-01-07T16:02:10Z", Redactions: &Redactions{Textual: 1}},
			{Path: model.T("~alice/.cursor/mcp.json"), Kind: "cursor/mcp", Mode: "0600"},
		},
		Links:           []Link{{Path: model.T("~alice/.cursor/mcp.json"), Target: model.T("/Users/shared/mcp.json")}},
		Skipped:         []Skipped{{Path: model.T("~alice/.codex/auth.json"), Reason: model.T("credential-file: metadata only")}},
		CredentialFiles: []CredentialFile{{Path: model.T("~alice/.codex/auth.json"), Mode: "0600", UID: &uid, JSONKeys: model.Texts("OPENAI_API_KEY")}},
	}
	return m, []byte("skipped one credential file\n"), [][]byte{[]byte(`{"model":"x"}`), []byte(`{"mcpServers":{}}`)}
}

func build(t testing.TB) []byte {
	t.Helper()
	m, notes, files := sample()
	var buf bytes.Buffer
	if _, err := Write(&buf, m, notes, files); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type member struct {
	hdr  tar.Header
	data []byte
}

func unpack(t testing.TB, tgz []byte) []member {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var ms []member
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return ms
		}
		if err != nil {
			t.Fatal(err)
		}
		d, _ := io.ReadAll(tr)
		ms = append(ms, member{*h, d})
	}
}

func pack(t testing.TB, ms []member) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, m := range ms {
		h := m.hdr
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(m.data))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		tw.Write(m.data)
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func reasonOf(err error) string {
	var re *RefusedError
	if errors.As(err, &re) {
		return re.Reason
	}
	return ""
}

func wantRefused(t *testing.T, tgz []byte, lim Limits, reason string) {
	t.Helper()
	b, err := Read(bytes.NewReader(tgz), lim)
	if b != nil || reasonOf(err) != reason || !errors.Is(err, ErrRefused) {
		t.Errorf("Read = %v, %v; want refusal %q", b != nil, err, reason)
	}
}

func setManifest(t *testing.T, ms []member, edit func(map[string]any)) {
	t.Helper()
	var m map[string]any
	if err := jsonUnmarshalV1(ms[0].data, &m); err != nil {
		t.Fatal(err)
	}
	edit(m)
	ms[0].data = jsonMarshalV1(m)
}

func TestBundleRoundTrip(t *testing.T) {
	tgz := build(t)
	if !bytes.Equal(tgz, build(t)) {
		t.Error("the same input gave different bytes")
	}
	b, err := Read(bytes.NewReader(tgz), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	m, notes, files := sample()
	if b.Manifest.Tenant != m.Tenant || len(b.Files) != 2 || !bytes.Equal(b.Files[1], files[1]) || !b.Notes.Equal(model.T(string(notes))) {
		t.Errorf("round trip differs: %+v", b.Manifest)
	}
	if b.Manifest.Files[0].N != 1 || *b.Manifest.Files[0].UID != 501 || b.Manifest.Files[1].Size != int64(len(files[1])) {
		t.Errorf("file entries: %+v", b.Manifest.Files)
	}
	var names []string
	for _, m := range unpack(t, tgz) {
		names = append(names, m.hdr.Name)
		if m.hdr.Mode != 0o400 || m.hdr.Uid != 0 || !m.hdr.ModTime.Equal(time.Date(2027, 1, 8, 9, 12, 44, 0, time.UTC)) {
			t.Errorf("header %+v", m.hdr)
		}
	}
	if strings.Join(names, ",") != "bundle.json,notes.txt,files/000001,files/000002" {
		t.Errorf("members %v", names)
	}
}

func TestManifestMatchesSchema(t *testing.T) {
	raw, err := os.ReadFile("../../docs/architecture/formats/bundle-manifest.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := schemacheck.Compile(raw)
	if err != nil {
		t.Fatal(err)
	}
	ms := unpack(t, build(t))
	if err := s.Validate(ms[0].data); err != nil {
		t.Errorf("written manifest fails the schema: %v", err)
	}
	m, notes, _ := sample()
	m.Files, m.Links, m.CredentialFiles, m.BundleKind, m.CollectionKeyID = nil, nil, nil, "", ""
	var buf bytes.Buffer
	if _, err := Write(&buf, m, notes, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(unpack(t, buf.Bytes())[0].data); err != nil {
		t.Errorf("minimal manifest fails the schema: %v", err)
	}
}

func TestTamperedBundleRefused(t *testing.T) {
	ms := unpack(t, build(t))
	ms[3].data = append([]byte(nil), ms[3].data...)
	ms[3].data[0] ^= 1
	wantRefused(t, pack(t, ms), Limits{}, ReasonFileDigest)

	tgz := build(t)
	bad := append([]byte(nil), tgz...)
	bad[len(bad)/2] ^= 0xff
	if _, err := Read(bytes.NewReader(bad), Limits{}); !errors.Is(err, ErrRefused) {
		t.Errorf("flipped compressed byte: %v", err)
	}

	dir := t.TempDir()
	name := Name("acme", "alice-mbp", time.Date(2027, 1, 8, 9, 12, 44, 0, time.UTC))
	if err := Save(dir, name, tgz, strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadFile(filepath.Join(dir, name), Limits{}); reasonOf(err) != ReasonDigestMismatch {
		t.Errorf("sidecar mismatch: %v", err)
	}
}

func TestBundleFileSaveAndRead(t *testing.T) {
	tgz := build(t)
	b, _ := Read(bytes.NewReader(tgz), Limits{})
	dir := t.TempDir()
	name := Name("acme", "Alice's MacBook Pro!", time.Date(2027, 1, 8, 9, 12, 44, 0, time.UTC))
	if name != "acme-alice-s-macbook-pro-20270108T091244Z.muster.tgz" {
		t.Errorf("name %q", name)
	}
	if err := Save(dir, name, tgz, b.SHA256); err != nil {
		t.Fatal(err)
	}
	if err := Save(dir, name, tgz, b.SHA256); err == nil {
		t.Error("Save replaced an existing bundle")
	}
	fi, _ := os.Stat(filepath.Join(dir, name))
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if _, checked, err := ReadFile(filepath.Join(dir, name), Limits{}); err != nil || !checked {
		t.Errorf("ReadFile = %v, %v", checked, err)
	}
	link := filepath.Join(dir, "acme-link-20270108T091244Z.muster.tgz")
	os.Symlink(name, link)
	if _, _, err := ReadFile(link, Limits{}); reasonOf(err) != ReasonNotRegular {
		t.Errorf("link to a bundle: %v", err)
	}
	if err := Save(dir, "../x.muster.tgz", tgz, b.SHA256); reasonOf(err) != ReasonBadName {
		t.Errorf("bad name: %v", err)
	}
}

func TestZipBombRefused(t *testing.T) {
	m, notes, _ := sample()
	var bomb bytes.Buffer
	if _, err := Write(&bomb, m, notes, [][]byte{make([]byte, 8<<20), {}}); err != nil {
		t.Fatal(err)
	}
	wantRefused(t, bomb.Bytes(), Limits{}, ReasonRatio)
	wantRefused(t, bomb.Bytes(), Limits{MaxRatio: 1 << 20, MaxTotal: 4 << 20}, ReasonTotalSize)

	// Zero padding after the tar end marker is allowed, so a bomb can hide
	// there too.
	ms := unpack(t, build(t))
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, m := range ms {
		tw.WriteHeader(&m.hdr)
		tw.Write(m.data)
	}
	tw.Close()
	gz.Write(make([]byte, 64<<20))
	gz.Close()
	wantRefused(t, buf.Bytes(), Limits{}, ReasonRatio)
}

func TestLinkEntryRefused(t *testing.T) {
	for _, tf := range []byte{tar.TypeSymlink, tar.TypeLink, tar.TypeDir, tar.TypeChar, tar.TypeBlock, tar.TypeFifo, tar.TypeXGlobalHeader} {
		ms := unpack(t, build(t))
		ms[2] = member{tar.Header{Typeflag: tf, Name: "files/000001", Linkname: "/etc/passwd", Mode: 0o600}, nil}
		if tf == tar.TypeXGlobalHeader {
			ms[2].hdr = tar.Header{Typeflag: tf, Name: "files/000001", PAXRecords: map[string]string{"path": "x"}}
		}
		wantRefused(t, pack(t, ms), Limits{}, ReasonMemberType)
	}
}

func TestUnexpectedMembersRefused(t *testing.T) {
	for _, name := range []string{"../etc/passwd", "/bundle.json", "files/000002", "files/1", "Files/000001", "files/000001 "} {
		ms := unpack(t, build(t))
		ms[2].hdr.Name = name
		wantRefused(t, pack(t, ms), Limits{}, ReasonMemberName)
	}
	ms := unpack(t, build(t))
	ms[0], ms[1] = ms[1], ms[0]
	wantRefused(t, pack(t, ms), Limits{}, ReasonMemberName)

	ms = unpack(t, build(t))
	extra := ms[3]
	extra.hdr.Name = "files/000003"
	wantRefused(t, pack(t, append(ms, extra)), Limits{}, ReasonMemberName)
	wantRefused(t, pack(t, ms[:3]), Limits{}, ReasonMissingMember)
	wantRefused(t, pack(t, ms[:1]), Limits{}, ReasonMissingMember)
}

func TestMemberSizesRefused(t *testing.T) {
	ms := unpack(t, build(t))
	ms[2].data = append(ms[2].data, ' ')
	wantRefused(t, pack(t, ms), Limits{}, ReasonMemberSize)
	wantRefused(t, build(t), Limits{MaxManifest: 100}, ReasonManifestSize)
	wantRefused(t, build(t), Limits{MaxMember: 10}, ReasonManifestInvalid)
	wantRefused(t, build(t), Limits{MaxMembers: 1}, ReasonManifestInvalid)
}

func TestManifestDecodingStrict(t *testing.T) {
	cases := map[string]func([]member){
		"duplicate key": func(ms []member) {
			ms[0].data = bytes.Replace(ms[0].data, []byte(`"tenant":"acme"`), []byte(`"tenant":"acme","tenant":"other"`), 1)
		},
		"case variant": func(ms []member) {
			ms[0].data = bytes.Replace(ms[0].data, []byte(`"tenant":"acme"`), []byte(`"tenant":"acme","TENANT":"other"`), 1)
		},
		"unknown field": func(ms []member) { setManifest(t, ms, func(m map[string]any) { m["extra"] = 1 }) },
		"bad tenant":    func(ms []member) { setManifest(t, ms, func(m map[string]any) { m["tenant"] = "../x" }) },
		"bad key id":    func(ms []member) { setManifest(t, ms, func(m map[string]any) { m["collection_key_id"] = "xyz" }) },
		"renumbered": func(ms []member) {
			setManifest(t, ms, func(m map[string]any) { m["files"].([]any)[0].(map[string]any)["n"] = 2 })
		},
		"bad utf-8":   func(ms []member) { ms[0].data = bytes.Replace(ms[0].data, []byte("alice-mbp"), []byte("alice\xff"), 1) },
		"two values":  func(ms []member) { ms[0].data = append(ms[0].data, []byte("{}")...) },
		"not schema":  func(ms []member) { setManifest(t, ms, func(m map[string]any) { m["schema"] = "muster.snapshot/1.0" }) },
		"missing tag": func(ms []member) { setManifest(t, ms, func(m map[string]any) { delete(m, "schema") }) },
	}
	for name, edit := range cases {
		ms := unpack(t, build(t))
		edit(ms)
		b, err := Read(bytes.NewReader(pack(t, ms)), Limits{})
		if reasonOf(err) != ReasonManifestInvalid {
			t.Errorf("%s: %v, %v", name, b != nil, err)
		}
	}
}

func TestSchemaVersions(t *testing.T) {
	ms := unpack(t, build(t))
	setManifest(t, ms, func(m map[string]any) { m["schema"] = "muster.bundle/2.0" })
	_, err := Read(bytes.NewReader(pack(t, ms)), Limits{})
	if reasonOf(err) != ReasonNewerSchema || !errors.Is(err, model.ErrNewerSchema) {
		t.Errorf("newer major: %v", err)
	}
	ms = unpack(t, build(t))
	setManifest(t, ms, func(m map[string]any) { m["schema"] = "muster.bundle/1.4"; m["later_field"] = true })
	b, err := Read(bytes.NewReader(pack(t, ms)), Limits{})
	if err != nil || len(b.Unknown) != 1 || !b.Unknown[0].Equal(model.T("later_field")) {
		t.Errorf("newer minor: %v", err)
	}
}

func TestTrailingDataRefused(t *testing.T) {
	tgz := build(t)
	wantRefused(t, append(append([]byte(nil), tgz...), "junk"...), Limits{}, ReasonTrailingData)
	wantRefused(t, append(append([]byte(nil), tgz...), tgz...), Limits{}, ReasonTrailingData)
	ms := unpack(t, build(t))
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, m := range ms {
		tw.WriteHeader(&m.hdr)
		tw.Write(m.data)
	}
	tw.Close()
	gz.Write([]byte("hidden after the end marker"))
	gz.Close()
	wantRefused(t, buf.Bytes(), Limits{}, ReasonTrailingData)
	wantRefused(t, []byte("not a gzip"), Limits{}, ReasonNotGzip)
}

func TestRefusalsCarryNoContent(t *testing.T) {
	ms := unpack(t, build(t))
	ms[2].data = []byte("sk-SECRETVALUE-123")
	ms[2].hdr.Name = "files/SECRETNAME"
	_, err := Read(bytes.NewReader(pack(t, ms)), Limits{})
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("error = %v", err)
	}
	ms = unpack(t, build(t))
	setManifest(t, ms, func(m map[string]any) { m["SECRETFIELD"] = "sk-SECRETVALUE" })
	_, err = Read(bytes.NewReader(pack(t, ms)), Limits{})
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("error = %v", err)
	}
}

func FuzzBundleRead(f *testing.F) {
	tgz := build(f)
	f.Add(tgz)
	f.Add(tgz[:len(tgz)/2])
	f.Add([]byte{0x1f, 0x8b})
	lim := Limits{MaxTotal: 1 << 20, MaxMember: 64 << 10, MaxManifest: 64 << 10, MaxMembers: 50}
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := Read(bytes.NewReader(data), lim)
		if err != nil {
			if !errors.Is(err, ErrRefused) || b != nil {
				t.Fatalf("error not a refusal: %v", err)
			}
			return
		}
		for i, fe := range b.Manifest.Files {
			if int64(len(b.Files[i])) != fe.Size || fe.Size > lim.MaxMember {
				t.Fatalf("accepted file %d over its limits", i)
			}
		}
	})
}

func TestSkillFolderNamesAreBounded(t *testing.T) {
	for name, tc := range map[string]struct {
		siblings []string
		ok       bool
	}{
		"a full list":   {slices.Repeat([]string{"a.sh"}, MaxSiblings), true},
		"one too many":  {slices.Repeat([]string{"a.sh"}, MaxSiblings+1), false},
		"the long name": {[]string{strings.Repeat("n", MaxSiblingName)}, true},
		"a longer name": {[]string{strings.Repeat("n", MaxSiblingName+1)}, false},
		"an empty name": {[]string{""}, false},
	} {
		ms := unpack(t, build(t))
		setManifest(t, ms, func(m map[string]any) {
			m["files"].([]any)[0].(map[string]any)["siblings"] = tc.siblings
		})
		_, err := Read(bytes.NewReader(pack(t, ms)), Limits{})
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What Write accepts, Read must accept.
func TestWriteRefusesAManifestOverTheReadLimit(t *testing.T) {
	m, notes, files := sample()
	for range 20000 {
		m.Skipped = append(m.Skipped, Skipped{Path: model.T(strings.Repeat("p", 1000)), Reason: model.T("r")})
	}
	var buf bytes.Buffer
	if _, err := Write(&buf, m, notes, files); err == nil || buf.Len() != 0 {
		t.Errorf("err %v, %d bytes written", err, buf.Len())
	}
}

// Very many alike paths pack past the ratio Read allows, which would leave the
// host out of the census; such a bundle is packed less tightly.
func TestABundleOfAlikePathsCanStillBeRead(t *testing.T) {
	m, _, files := sample()
	var notes strings.Builder
	for i := range 700 {
		p := "/src/" + strings.Repeat("a/", 1500) + strconv.Itoa(i)
		m.Skipped = append(m.Skipped, Skipped{Path: model.T(p), Reason: model.T("rule-file-limit")})
		notes.WriteString("skipped " + p + ": rule-file-limit\n")
	}
	write := func() []byte {
		var buf bytes.Buffer
		if _, err := WriteReadable(&buf, m, []byte(notes.String()), files); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	tgz := write()
	b, err := Read(bytes.NewReader(tgz), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Manifest.Skipped) != 701 || b.Notes.Raw() != notes.String() {
		t.Errorf("%d skipped", len(b.Manifest.Skipped))
	}
	if !bytes.Equal(tgz, write()) {
		t.Error("the same input gave different bytes")
	}
}

func TestWriteReadableWritesNothingReadWouldRefuse(t *testing.T) {
	m, notes, files := sample()
	var buf bytes.Buffer
	if _, err := WriteReadable(&buf, m, make([]byte, maxFileSchema+1), files); err == nil || buf.Len() != 0 {
		t.Errorf("notes over the member limit: %v, %d bytes written", err, buf.Len())
	}
	if _, err := WriteReadable(&buf, m, notes, [][]byte{make([]byte, maxFileSchema+1), {}}); err == nil || buf.Len() != 0 {
		t.Errorf("a file over the member limit: %v, %d bytes written", err, buf.Len())
	}
	lim := DefaultLimits()
	lim.MaxTotal = 2048
	if _, err := writeWithin(&buf, m, notes, files, lim); err == nil || buf.Len() != 0 {
		t.Errorf("unpacked over the total limit: %v, %d bytes written", err, buf.Len())
	}
}
