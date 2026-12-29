package cloud

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"github.com/Vasant18/muster/internal/testkit/schemacheck"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// A provCase tells the generic tests how to build and spoil a set of one
// provider. Each provider's test file adds its own in init.
type provCase struct {
	name     string
	provider Provider
	account  string
	set      func(testing.TB) []File
	// hostKind is a kind whose first document is a JSON object: the tests
	// add members to it.
	hostKind Kind
	// foreign changes one account value of the set to another account.
	foreign func(testing.TB, []File) []File
	// partial leaves a page marker open and returns the changed set.
	partial func(testing.TB, []File) []File
	// wrongKind gives a read member the wrong kind of value (a number where
	// text is read) in an element that must survive.
	wrongKind func(testing.TB, []File) []File
	// elementName is text that the surviving element of wrongKind has.
	elementName string
	// errorBody is a vendor error response for the hostKind.
	errorBody string
}

var provCases []provCase

// inject adds a member to the first JSON object of a kind's file.
func inject(t testing.TB, files []File, kind Kind, member string) []File {
	t.Helper()
	out := append([]File(nil), files...)
	for i, f := range out {
		if f.Kind != kind {
			continue
		}
		d := bytes.TrimLeft(f.Data, " \t\r\n")
		if len(d) == 0 || d[0] != '{' {
			t.Fatalf("%s does not start with an object", kind)
		}
		out[i].Data = append([]byte("{"+member+","), d[1:]...)
		return out
	}
	t.Fatalf("no %s file", kind)
	return nil
}

func eachProvider(t *testing.T, fn func(t *testing.T, c provCase)) {
	if len(provCases) == 0 {
		t.Skip("no provider")
	}
	for _, c := range provCases {
		t.Run(c.name, func(t *testing.T) { fn(t, c) })
	}
}

func (c provCase) opts(t testing.TB) Options { return opts(t, c.provider, c.account) }

func (c provCase) read(t testing.TB, files []File) (*Import, []string, error) {
	return Read(files, c.opts(t))
}

func stored(t testing.TB, c provCase, imp *Import) []byte {
	t.Helper()
	gz, _, err := Encode(imp, testEngine(t), testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCloudImportKeepsOnlyReadFields(t *testing.T) {
	eachProvider(t, func(t *testing.T, c provCase) {
		secret := secretValue()
		files := inject(t, c.set(t), c.hostKind, `"zz_extra":{"`+secret+`":"x","note":"`+secret+`"},"`+secret+`":1`)
		imp, _, err := c.read(t, files)
		if err != nil {
			t.Fatal(err)
		}
		raw := stored(t, c, imp)
		if bytes.Contains(raw, []byte(secret)) || bytes.Contains(raw, []byte(secret[:20])) {
			t.Error("a secret in an unread member or map key is in the stored import")
		}
		var names []string
		for _, f := range imp.Files {
			names = append(names, f.UnknownFields...)
		}
		if !strings.Contains(strings.Join(names, " "), "zz_extra") {
			t.Errorf("the unread member is not named: %v", names)
		}
	})
}

func TestCloudEnvValuesNeverStored(t *testing.T) {
	eachProvider(t, func(t *testing.T, c provCase) {
		imp, _, err := c.read(t, c.set(t))
		if err != nil {
			t.Fatal(err)
		}
		raw := stored(t, c, imp)
		secret := secretValue()
		for _, part := range []string{secret, secret[:12], secret[len(secret)-12:]} {
			if bytes.Contains(raw, []byte(part)) {
				t.Errorf("part of a secret value is stored: %q", part[:4]+"...")
			}
		}
		if len(imp.Rows.Secrets) == 0 {
			t.Error("the set has no secret row")
		}
		for _, s := range imp.Rows.Secrets {
			if s.Fingerprint == "" || s.LengthClass == "" || s.KeyName == "" || s.Agent == "" {
				t.Errorf("%+v", s)
			}
		}
	})
}

func TestCloudWrongAccountRefused(t *testing.T) {
	eachProvider(t, func(t *testing.T, c provCase) {
		_, _, err := c.read(t, c.foreign(t, c.set(t)))
		refusedWith(t, err, CodeAccount)
	})
}

func TestCloudPartialRefused(t *testing.T) {
	eachProvider(t, func(t *testing.T, c provCase) {
		files := c.partial(t, c.set(t))
		_, _, err := c.read(t, files)
		refusedWith(t, err, CodePartial)
		o := c.opts(t)
		o.Partial = true
		imp, _, err := Read(files, o)
		if err != nil || !imp.Partial {
			t.Fatalf("--partial: %v %v", imp, err)
		}
		open := 0
		for _, f := range imp.Files {
			if f.Partial {
				open++
			}
		}
		if open == 0 {
			t.Error("no file is marked partial")
		}
	})
}

func TestCloudMalformedRefused(t *testing.T) {
	eachProvider(t, func(t *testing.T, c provCase) {
		good := c.set(t)
		put := func(data []byte) []File {
			out := append([]File(nil), good...)
			for i := range out {
				if out[i].Kind == c.hostKind {
					out[i].Data = data
				}
			}
			return out
		}
		utf16 := []byte{0xFF, 0xFE, '{', 0, '}', 0}
		cases := map[string]struct {
			data []byte
			code string
		}{
			"cut short":        {[]byte(`{"a": [1, 2`), CodeMalformed},
			"not json":         {[]byte("kind: Deployment\nname: x\n"), CodeMalformed},
			"empty":            {nil, CodeMalformed},
			"utf-16":           {utf16, CodeEncoding},
			"latin-1":          {[]byte("{\"a\":\"caf\xe9\"}"), CodeEncoding},
			"html":             {[]byte("<html><body>Sign in</body></html>"), CodeNotExport},
			"zip":              {[]byte("PK\x03\x04\x14\x00\x00\x00"), CodeNotExport},
			"gzip":             {[]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0}, CodeNotExport},
			"duplicate member": {[]byte(`{"a":1,"a":2}`), CodeMalformed},
			"text after":       {[]byte(`{"a":1} trailing`), CodeMalformed},
		}
		if c.errorBody != "" {
			cases["error response"] = struct {
				data []byte
				code string
			}{[]byte(c.errorBody), CodeNotExport}
		}
		for name, tc := range cases {
			_, _, err := c.read(t, put(tc.data))
			if err == nil {
				t.Errorf("%s: accepted", name)
				continue
			}
			var re *RefusedError
			if !strings.Contains(err.Error(), tc.code) || !asRefused(err, &re) || re.File == "" {
				t.Errorf("%s: %v", name, err)
			}
		}
	})
}

func asRefused(err error, re **RefusedError) bool {
	r, ok := err.(*RefusedError)
	*re = r
	return ok
}

func TestCloudLimitsRefused(t *testing.T) {
	eachProvider(t, func(t *testing.T, c provCase) {
		good := c.set(t)
		withHost := func(data []byte) []File {
			out := append([]File(nil), good...)
			for i := range out {
				if out[i].Kind == c.hostKind {
					out[i].Data = data
				}
			}
			return out
		}
		_, _, err := c.read(t, withHost(bytes.Repeat([]byte(" "), MaxFileBytes+1)))
		refusedWith(t, err, CodeTooLarge)
		if !strings.Contains(err.Error(), fmt.Sprint(MaxFileBytes+1)) || !strings.Contains(err.Error(), fmt.Sprint(MaxFileBytes)) {
			t.Errorf("the refusal gives no count: %v", err)
		}
		// More documents than the limit.
		docs := strings.Repeat("{}\n", MaxDocuments+1)
		_, _, err = c.read(t, withHost([]byte(docs)))
		refusedWith(t, err, CodeTooLarge)
		if !strings.Contains(err.Error(), fmt.Sprint(MaxDocuments)) {
			t.Errorf("the refusal gives no count: %v", err)
		}
		// More values than the limit, in a file under the byte limit.
		vals := "[" + strings.Repeat("0,", MaxJSONNodes) + "0]"
		_, _, err = c.read(t, withHost([]byte(vals)))
		refusedWith(t, err, CodeTooLarge)
		if !strings.Contains(err.Error(), fmt.Sprint(MaxJSONNodes)) {
			t.Errorf("the refusal gives no count: %v", err)
		}
		// Too many files.
		many := append([]File(nil), good...)
		for len(many) <= MaxFiles {
			f := good[0]
			f.Data = append([]byte(nil), f.Data...)
			many = append(many, f)
		}
		_, _, err = c.read(t, many)
		refusedWith(t, err, CodeTooLarge)
		if !strings.Contains(err.Error(), fmt.Sprint(len(many))) {
			t.Errorf("the refusal gives no count: %v", err)
		}
	})
}

func TestCloudHostileInventoryBounded(t *testing.T) {
	eachProvider(t, func(t *testing.T, c provCase) {
		start := time.Now()
		deep := strings.Repeat("[", 5000) + strings.Repeat("]", 5000)
		_, _, err := c.read(t, inject(t, c.set(t), c.hostKind, `"zz_deep":`+deep))
		refusedWith(t, err, CodeTooLarge)
		// A string over the limit is dropped, and the element it is in is kept.
		long := strings.Repeat("x", MaxString+10)
		imp, notices, err := c.read(t, inject(t, c.set(t), c.hostKind, `"zz_long":"`+long+`"`))
		if err != nil {
			t.Fatalf("a long unread string refused the set: %v", err)
		}
		if !strings.Contains(strings.Join(notices, "\n"), "over 65536 bytes were dropped") {
			t.Errorf("a long string is not noted: %v", notices)
		}
		if len(imp.Rows.Agents) == 0 {
			t.Error("the elements were lost")
		}
		// A huge key set is bounded: 100 names are listed and the rest counted.
		var keys strings.Builder
		for i := 0; i < 5000; i++ {
			fmt.Fprintf(&keys, `"zz_key_%d":%d,`, i, i)
		}
		imp, notices, err = c.read(t, inject(t, c.set(t), c.hostKind, strings.TrimSuffix(keys.String(), ",")))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range imp.Files {
			if len(f.UnknownFields) > MaxUnknown {
				t.Errorf("%d unknown names are listed", len(f.UnknownFields))
			}
		}
		if !strings.Contains(strings.Join(notices, "\n"), "further unread field names are not listed") {
			t.Errorf("the dropped names are not counted: %v", notices)
		}
		if time.Since(start) > 30*time.Second {
			t.Error("a hostile set took too long")
		}
	})
}

func TestCloudWrongKindKeepsElement(t *testing.T) {
	eachProvider(t, func(t *testing.T, c provCase) {
		files := c.wrongKind(t, c.set(t))
		imp, _, err := c.read(t, files)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, a := range imp.Rows.Agents {
			if len(a.Unreadable) > 0 {
				found = true
			}
		}
		for _, tl := range imp.Rows.Tools {
			if len(tl.Unreadable) > 0 {
				found = true
			}
		}
		if !found {
			t.Error("no row names the member it could not read")
		}
		base, _, _ := c.read(t, c.set(t))
		if len(imp.Rows.Agents) < len(base.Rows.Agents) {
			t.Errorf("an element was hidden: %d agents, was %d", len(imp.Rows.Agents), len(base.Rows.Agents))
		}
	})
}

func TestCloudOrderIndependent(t *testing.T) {
	eachProvider(t, func(t *testing.T, c provCase) {
		a, _, err := c.read(t, c.set(t))
		if err != nil {
			t.Fatal(err)
		}
		files := c.set(t)
		for i, j := 0, len(files)-1; i < j; i, j = i+1, j-1 {
			files[i], files[j] = files[j], files[i]
		}
		b, _, err := c.read(t, files)
		if err != nil {
			t.Fatal(err)
		}
		if !equalImports(a, b) {
			t.Error("the order of files changed the import")
		}
	})
}

func TestCloudKindMustBelongToProvider(t *testing.T) {
	eachProvider(t, func(t *testing.T, c provCase) {
		other := AWSAgents
		if c.provider == AWS {
			other = K8sWorkloads
		}
		_, _, err := c.read(t, append(c.set(t), File{Name: "x.json", Kind: other, Data: []byte(`{}`)}))
		refusedWith(t, err, CodeSet)
		_, _, err = c.read(t, append(c.set(t), File{Name: "x.json", Kind: "bogus", Data: []byte(`{}`)}))
		refusedWith(t, err, CodeSet)
	})
}

func TestCloudRoundTrip(t *testing.T) {
	eachProvider(t, func(t *testing.T, c provCase) {
		imp, _, err := c.read(t, c.set(t))
		if err != nil {
			t.Fatal(err)
		}
		gz, _, err := Encode(imp, testEngine(t), testKey(t))
		if err != nil {
			t.Fatal(err)
		}
		back, err := Decode(gz)
		if err != nil {
			t.Fatal(err)
		}
		if back.Account != imp.Account || len(back.Rows.Agents) != len(imp.Rows.Agents) || back.FileName() != imp.FileName() {
			t.Error("the stored import differs from the one read")
		}
	})
}

func TestCloudStoredFollowsItsSchema(t *testing.T) {
	sb, err := os.ReadFile("../../docs/architecture/formats/cloud-import.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := schemacheck.Compile(sb)
	if err != nil {
		t.Fatal(err)
	}
	eachProvider(t, func(t *testing.T, c provCase) {
		imp, _, err := c.read(t, c.set(t))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Validate(stored(t, c, imp)); err != nil {
			t.Fatal(err)
		}
	})
}
