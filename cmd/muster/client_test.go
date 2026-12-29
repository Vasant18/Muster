package main

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/model"
)

func clientPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 32, 12))
	for x := range 32 {
		for y := range 12 {
			img.Set(x, y, color.NRGBA{200, uint8(x * 6), 40, 255})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func (o *office) tenantDir() string {
	return filepath.Join(o.ta.env["MUSTER_HOME"], "tenants", o.slug)
}

// brand adds the MSP's name and logo path to tenant.toml.
func (o *office) brand(t *testing.T, name, logo string) {
	t.Helper()
	p := filepath.Join(o.tenantDir(), "tenant.toml")
	b := read(t, p)
	if name != "" {
		b = append(b, "msp_name = \""+name+"\"\n"...)
	}
	if logo != "" {
		b = append(b, "msp_logo = \""+logo+"\"\n"...)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// clientReport runs the command and reads the files it wrote; the office
// has one census to report.
func (o *office) clientReport(t *testing.T) (html, md string) {
	t.Helper()
	o.do(t, "report", "--tenant", o.slug, "--format", "client")
	dirs, _ := filepath.Glob(filepath.Join(o.tenantDir(), "reports", "*"))
	if len(dirs) != 1 {
		t.Fatalf("report directories: %v", dirs)
	}
	return string(read(t, filepath.Join(dirs[0], "client-report.html"))), string(read(t, filepath.Join(dirs[0], "client-report.md")))
}

func TestClientReportCommand(t *testing.T) {
	o := officeWorld(t, 2)
	o.brand(t, "Northwind IT", "branding/logo.png")
	write(t, filepath.Join(o.tenantDir(), "branding", "logo.png"), string(clientPNG(t)))
	o.do(t, "report", "--format", "client")
	dir := o.reportDir()
	if got := files(t, dir); !slices.Equal(got, []string{"client-report.html", "client-report.md"}) {
		t.Fatalf("wrote %v", got)
	}
	for _, name := range []string{"client-report.html", "client-report.md"} {
		if !strings.Contains(o.ta.out.String(), filepath.Join(dir, name)) {
			t.Errorf("stdout does not name %s", name)
		}
	}
	html, md := string(read(t, filepath.Join(dir, "client-report.html"))), string(read(t, filepath.Join(dir, "client-report.md")))
	if !strings.Contains(html, `<img class="logo" src="data:image/png;base64,`) || !strings.Contains(html, "Prepared by <span>Northwind IT</span>") {
		t.Error("the HTML has no logo or MSP name")
	}
	if !strings.Contains(md, "Prepared by Northwind IT.") || !strings.Contains(md, "Compared with the check of") ||
		!strings.Contains(md, "Overall, ") {
		t.Errorf("the Markdown misses the MSP name or the trend:\n%s", md)
	}
	if strings.Contains(o.ta.err.String(), "logo") {
		t.Errorf("stderr: %s", o.ta.err.String())
	}
	if got := string(read(t, filepath.Join(dir, "client-report.html"))); strings.Contains(got, "<script") {
		t.Error("script in the client report")
	}
	// the formats combine, and the default still writes no client report
	os.RemoveAll(dir)
	o.do(t, "report", "--format", "csv,client")
	if got := files(t, dir); !slices.Equal(got, []string{"audit.csv", "client-report.html", "client-report.md"}) {
		t.Errorf("csv,client wrote %v", got)
	}
	os.RemoveAll(dir)
	o.do(t, "report")
	if got := files(t, dir); slices.Contains(got, "client-report.html") {
		t.Errorf("the default format wrote %v", got)
	}
	for _, args := range [][]string{{"report", "--format", "client,pdf"}, {"report", "--format", "Client"}} {
		if c := o.ta.do(args...); c != exitUsage {
			t.Errorf("%v: exit %d", args, c)
		}
	}
	if c := o.ta.do("report", "--format", "client", "--fail-on", "info"); c != exitFindings {
		t.Errorf("--fail-on: exit %d", c)
	}
}

func TestClientReportOfAFirstCensus(t *testing.T) {
	o := officeWorld(t, 1)
	o.do(t, "report", "--format", "client")
	dir := filepath.Join(o.tenantDir(), "reports", "20270108T091244Z")
	md := string(read(t, filepath.Join(dir, "client-report.md")))
	if !strings.Contains(md, "This is the first check for your company") || strings.Contains(md, "Compared with") {
		t.Errorf("first check:\n%s", md)
	}
	if strings.Contains(md, "Prepared by") {
		t.Error("an MSP line without an MSP name")
	}
}

func TestClientReportTrendCountsTheEarlierCensus(t *testing.T) {
	o := officeWorld(t, 2)
	o.do(t, "report", "--format", "client")
	md := string(read(t, filepath.Join(o.reportDir(), "client-report.md")))
	m := regexp.MustCompile(`Urgent problems: ([0-9]+) before, ([0-9]+) now\.`).FindStringSubmatch(md)
	if m == nil {
		t.Fatalf("no counts:\n%s", md)
	}
	// the same count is in the glance table, which is the second census
	if !strings.Contains(md, "| Urgent problems | "+m[2]+" |") {
		t.Errorf("the 'now' count is not the table's:\n%s", md)
	}
	// and 'before' is what the first census held
	var first int
	o.ta.withSnapshots(o.slug, func(s stored) int {
		snap, code := o.ta.readCensus(s, s.names[0])
		if code != exitOK {
			t.Fatal("cannot read the first snapshot")
		}
		for _, f := range snap.Findings {
			if (f.State == model.StateOpen || f.State == "") && f.Severity == model.Critical {
				first++
			}
		}
		return exitOK
	})
	if m[1] != strconv.Itoa(first) {
		t.Errorf("before = %s, the first census had %d urgent open findings", m[1], first)
	}
}

// TestReportDiffCountsTheEarlierOpenFindings: the counts the trend starts
// from are the earlier census's open findings, by severity, and no other.
func TestReportDiffCountsTheEarlierOpenFindings(t *testing.T) {
	finding := func(rule string, sev model.Severity, state model.FindingState) model.Finding {
		return model.Finding{Common: model.Common{ID: model.FindingID("acme", rule, "", nil), Tenant: "acme"},
			Rule: rule, Severity: sev, State: state}
	}
	old := &census.Snapshot{Tenant: "acme", Findings: []model.Finding{
		finding("MS-001", model.Critical, model.StateOpen), finding("MS-002", model.Critical, model.StateOpen),
		finding("MS-003", model.High, model.StateAccepted), finding("MS-004", model.Medium, ""),
		finding("MS-005", model.Low, model.StateFixed)}}
	next := &census.Snapshot{Tenant: "acme", Findings: []model.Finding{finding("MS-001", model.Critical, model.StateOpen)}}
	d, err := census.Compare(old, next)
	if err != nil {
		t.Fatal(err)
	}
	got := reportDiff(old, next, d).OpenBefore
	if got[model.Critical] != 2 || got[model.Medium] != 1 || got[model.High] != 0 || got[model.Low] != 0 || len(got) != 2 {
		t.Errorf("open before: %v", got)
	}
}

// pngWithHugeDeclaredSize declares 60000 x 60000 pixels with correct checksums.
func pngWithHugeDeclaredSize() []byte {
	chunk := func(kind string, body []byte) []byte {
		var b bytes.Buffer
		binary.Write(&b, binary.BigEndian, uint32(len(body)))
		b.WriteString(kind)
		b.Write(body)
		binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(append([]byte(kind), body...)))
		return b.Bytes()
	}
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr, 60000)
	binary.BigEndian.PutUint32(ihdr[4:], 60000)
	ihdr[8], ihdr[9] = 8, 6
	b := append([]byte("\x89PNG\r\n\x1a\n"), chunk("IHDR", ihdr)...)
	b = append(b, chunk("IDAT", []byte{0x78, 0x9c, 0x03, 0x00, 0, 0, 0, 1})...)
	return append(b, chunk("IEND", nil)...)
}

// resetBranding undoes what one logo case left in the office.
func (o *office) resetBranding(t *testing.T, toml []byte) {
	t.Helper()
	home := o.ta.env["MUSTER_HOME"]
	for _, p := range []string{filepath.Join(o.tenantDir(), "logo.svg"), filepath.Join(o.tenantDir(), "logo.png"),
		filepath.Join(o.tenantDir(), "branding"), filepath.Join(home, "outside.png"), filepath.Join(home, "tenants", "beta"),
		filepath.Join(o.ta.dir, "elsewhere.png"), filepath.Join(o.ta.dir, "elsewhere")} {
		if err := os.RemoveAll(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(o.tenantDir(), "tenant.toml"), toml, 0o600); err != nil {
		t.Fatal(err)
	}
	o.ta.err.Reset()
}

func TestClientReportRefusesBadLogos(t *testing.T) {
	good := clientPNG(t)
	o := officeWorld(t, 1)
	original := read(t, filepath.Join(o.tenantDir(), "tenant.toml"))
	for name, c := range map[string]struct {
		setup func(t *testing.T, o *office) string // returns the msp_logo value
		note  string
		code  string
	}{
		"svg": {func(t *testing.T, o *office) string {
			write(t, filepath.Join(o.tenantDir(), "logo.svg"), `<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)
			return "logo.svg"
		}, "SVG logos are not accepted", "svg"},
		"svg named png": {func(t *testing.T, o *office) string {
			write(t, filepath.Join(o.tenantDir(), "logo.png"), `<svg onload="alert(1)"></svg>`)
			return "logo.png"
		}, "SVG logos are not accepted", "svg"},
		"polyglot": {func(t *testing.T, o *office) string {
			write(t, filepath.Join(o.tenantDir(), "logo.png"), string(good)+"<html><script>alert(1)</script></html>")
			return "logo.png"
		}, "extra data after the image", "trailing-data"},
		"oversize": {func(t *testing.T, o *office) string {
			write(t, filepath.Join(o.tenantDir(), "logo.png"), string(good)+strings.Repeat("a", 300<<10))
			return "logo.png"
		}, "larger than 256 KiB", "too-large"},
		"huge declared size": {func(t *testing.T, o *office) string {
			write(t, filepath.Join(o.tenantDir(), "logo.png"), string(pngWithHugeDeclaredSize()))
			return "logo.png"
		}, "wider or taller than 1024 pixels", "too-many-pixels"},
		"missing": {func(t *testing.T, o *office) string { return "branding/nothing.png" }, "file was not found", "missing"},
		"parent directory": {func(t *testing.T, o *office) string {
			write(t, filepath.Join(o.ta.env["MUSTER_HOME"], "outside.png"), string(good))
			return "../../outside.png"
		}, "outside the tenant folder", "outside-tenant"},
		"absolute path": {func(t *testing.T, o *office) string {
			p := filepath.Join(o.ta.dir, "elsewhere.png")
			write(t, p, string(good))
			return p
		}, "outside the tenant folder", "outside-tenant"},
		"symlink": {func(t *testing.T, o *office) string {
			target := filepath.Join(o.ta.dir, "elsewhere.png")
			write(t, target, string(good))
			if err := os.Symlink(target, filepath.Join(o.tenantDir(), "logo.png")); err != nil {
				t.Skip("no symlinks here")
			}
			return "logo.png"
		}, "goes through a link", "link"},
		"symlinked folder": {func(t *testing.T, o *office) string {
			dir := filepath.Join(o.ta.dir, "elsewhere")
			write(t, filepath.Join(dir, "logo.png"), string(good))
			if err := os.Symlink(dir, filepath.Join(o.tenantDir(), "branding")); err != nil {
				t.Skip("no symlinks here")
			}
			return "branding/logo.png"
		}, "goes through a link", "link"},
		"a folder": {func(t *testing.T, o *office) string {
			os.Mkdir(filepath.Join(o.tenantDir(), "logo.png"), 0o700)
			return "logo.png"
		}, "could not be used", "unreadable"},
		"the collection key": {func(t *testing.T, o *office) string { return "keys/collection.key" }, "not a PNG or JPEG", "not-png-or-jpeg"},
		"another tenant's logo": {func(t *testing.T, o *office) string {
			write(t, filepath.Join(o.ta.env["MUSTER_HOME"], "tenants", "beta", "logo.png"), string(good))
			return "../beta/logo.png"
		}, "outside the tenant folder", "outside-tenant"},
	} {
		t.Run(name, func(t *testing.T) {
			o.resetBranding(t, original)
			logo := c.setup(t, o)
			o.brand(t, "Northwind IT", logo)
			html, md := o.clientReport(t)
			if strings.Contains(html, "<img ") || strings.Contains(html, "base64") {
				t.Error("an image in a report with a refused logo")
			}
			for _, got := range []string{html, md} {
				if !strings.Contains(got, "The logo was not used: ") || !strings.Contains(got, c.note) {
					t.Errorf("the report does not say why the logo was not used (%q)", c.note)
				}
				if strings.Contains(got, "alert(1)") {
					t.Error("the refused file's content is in the report")
				}
			}
			if !strings.Contains(html, "Prepared by <span>Northwind IT</span>") {
				t.Error("the MSP name is gone with the logo")
			}
			if e := o.ta.err.String(); !strings.Contains(e, "logo not used: "+c.code) || strings.Contains(e, "alert(1)") {
				t.Errorf("stderr: %q", e)
			}
		})
	}
}

func TestClientReportRefusesALogoOthersCanRead(t *testing.T) {
	o := officeWorld(t, 1)
	p := filepath.Join(o.tenantDir(), "logo.png")
	write(t, p, string(clientPNG(t)))
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	o.brand(t, "Northwind IT", "logo.png")
	html, _ := o.clientReport(t)
	if strings.Contains(html, "<img ") || !strings.Contains(html, "The logo was not used: ") {
		t.Error("a logo that others can read was used")
	}
	if !strings.Contains(o.ta.err.String(), "loose-mode") {
		t.Errorf("stderr: %s", o.ta.err.String())
	}
}

func TestClientReportWithoutAMSPName(t *testing.T) {
	o := officeWorld(t, 1)
	write(t, filepath.Join(o.tenantDir(), "logo.png"), string(clientPNG(t)))
	o.brand(t, "", "logo.png")
	html, md := o.clientReport(t)
	if !strings.Contains(html, "<img") || strings.Contains(html, "Prepared by") || strings.Contains(md, "Prepared by") {
		t.Error("a logo alone must show the logo and no name")
	}
}

func TestClientReportRefusesABadMSPName(t *testing.T) {
	for _, name := range []string{strings.Repeat("a", 101), `North\u001b[2Jwind`, `North\u202ewind`, "   "} {
		o := officeWorld(t, 1)
		o.brand(t, name, "")
		if c := o.ta.do("report", "--format", "client"); c != exitRefused {
			t.Errorf("name %.12q: exit %d", name, c)
		}
		if files, _ := filepath.Glob(filepath.Join(o.tenantDir(), "reports", "*", "client-report.*")); len(files) != 0 {
			t.Errorf("wrote %v", files)
		}
	}
}

func TestClientReportHostileMSPName(t *testing.T) {
	o := officeWorld(t, 1)
	o.brand(t, `<script>alert(1)</script> <img src=x onerror=alert(2)>`, "")
	html, md := o.clientReport(t)
	if strings.Contains(html, "<script") || strings.Contains(html, "<img") || strings.Contains(html, "onerror=alert(2)>") {
		t.Errorf("the MSP name is active in the HTML")
	}
	if !strings.Contains(html, "&lt;script&gt;alert(1)&lt;/script&gt;") || strings.Contains(md, "<script>") {
		t.Error("the MSP name is not escaped")
	}
}
