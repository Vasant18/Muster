package network

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
)

var testNow = time.Date(2027, 1, 8, 12, 0, 0, 0, time.UTC)

func builtinList(t testing.TB) *catalog.AIList {
	t.Helper()
	c, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return c.AIList
}

func testScope(t testing.TB) Scope {
	t.Helper()
	s, err := NewScope([]string{"10.20.0.0/16", "2001:db8:20::/48", ".corp.acme.example"}, []string{"10.20.0.53"})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func opts(t testing.TB, source string) Options {
	return Options{Tenant: "acme", Source: source, Now: testNow, Scope: testScope(t), List: builtinList(t)}
}

// epoch gives Zeek's time field for 2027-01-07 at h:m:s UTC.
func epoch(h, m, s int) string {
	return fmt.Sprintf("%d.000000", time.Date(2027, 1, 7, h, m, s, 0, time.UTC).Unix())
}

func iso(h, m, s int) string { return time.Date(2027, 1, 7, h, m, s, 0, time.UTC).Format(time.RFC3339) }

func memFile(kind Kind, name string, data []byte) File {
	return File{Name: name, Kind: kind, Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }}
}

func textFile(kind Kind, content string) File {
	return memFile(kind, string(kind)+".log", []byte(content))
}

func gz(t testing.TB, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const tsvHead = "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\t%s\n#open\t2027-01-07-10-00-00\n#fields\t%s\n#types\tx\n"

const dnsFields = "ts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\ttrans_id\tquery\trcode_name\tanswers\tTTLs\trejected"
const connFields = "ts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\torig_bytes\tresp_bytes"

// dnsTSV builds a complete Zeek dns.log; each row is ts, client, query, rcode, answers, ttls.
func dnsTSV(rows ...[6]string) string {
	var b strings.Builder
	fmt.Fprintf(&b, tsvHead, "dns", dnsFields)
	for _, r := range rows {
		fmt.Fprintf(&b, "%s\tCx1\t%s\t5353\t10.20.0.53\t53\tudp\t1\t%s\t%s\t%s\t%s\tF\n", r[0], r[1], r[2], r[3], r[4], r[5])
	}
	b.WriteString("#close\t2027-01-07-11-00-00\n")
	return b.String()
}

// connTSV builds a complete Zeek conn.log; each row is ts, client, responder, bytes out, bytes in.
func connTSV(rows ...[5]string) string {
	var b strings.Builder
	fmt.Fprintf(&b, tsvHead, "conn", connFields)
	for _, r := range rows {
		fmt.Fprintf(&b, "%s\tCx1\t%s\t40000\t%s\t443\ttcp\t%s\t%s\n", r[0], r[1], r[2], r[3], r[4])
	}
	b.WriteString("#close\t2027-01-07-11-00-00\n")
	return b.String()
}

func mustRead(t testing.TB, files []File, opt Options) (*Import, []string) {
	t.Helper()
	imp, notices, err := Read(files, opt)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	return imp, notices
}

func refusedWith(t testing.TB, files []File, opt Options, code string) *RefusedError {
	t.Helper()
	_, _, err := Read(files, opt)
	re, ok := err.(*RefusedError)
	if !ok || re.Code != code {
		t.Fatalf("want a refusal with code %s, got %v", code, err)
	}
	return re
}

func clientByKey(imp *Import, key string) (int, *Client) {
	for i := range imp.Clients {
		if imp.Clients[i].Key == key {
			return i, &imp.Clients[i]
		}
	}
	return -1, nil
}

func usageOf(imp *Import, key, entry, via string) *Usage {
	i, _ := clientByKey(imp, key)
	for j := range imp.Usage {
		u := &imp.Usage[j]
		if u.Client == i && u.Entry == entry && u.Via == via {
			return u
		}
	}
	return nil
}

type timeT = time.Time

func timeDate(y, mo, d, h, mi, s int) time.Time {
	return time.Date(y, time.Month(mo), d, h, mi, s, 0, time.UTC)
}

func marshal(imp *Import) ([]byte, error) { return json.Marshal(imp) }
